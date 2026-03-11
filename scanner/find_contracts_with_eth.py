"""Optimized scanner: find contracts that hold ETH.

Instead of scanning for contract-creation transactions (expensive),
this module iterates blocks and collects ALL unique destination addresses,
then batch-checks which ones are contracts, then batch-checks balances,
and only performs deep bytecode analysis on contracts above the threshold.

Pipeline per batch:
    get_block (full_transactions=True)
    → collect unique "to" addresses
    → dedup against DB cache
    → batch eth_getCode  (1 RPC per 20 addresses)
    → filter contracts only
    → batch eth_getBalance (1 RPC per 20 addresses)
    → filter balance > threshold
    → fetch bytecode + analyse patterns (only for funded contracts)
    → store results

This drastically reduces RPC calls compared to the creation-tx approach.
"""

import logging

from web3 import Web3

from config.rpc_config import MIN_ANALYSIS_ETH
from scanner.scan_blocks import (
    _retry_rpc,
    batch_get_codes,
    batch_get_balances,
    iter_block_batches,
)
from analysis.bytecode_patterns import detect_patterns, score_contract
from database.storage import get_known_addresses, upsert_contract

logger = logging.getLogger(__name__)


def scan_batch_for_funded_contracts(
    w3: Web3,
    start_block: int,
    end_block: int,
    known: set[str],
) -> tuple[int, int]:
    """Scan a batch of blocks using the optimized funded-contract pipeline.

    *known* is a set of addresses already in the DB (skipped to save RPC calls).
    New addresses found are added to *known* in-place.

    Returns (new_contracts_stored, rpc_calls_made).
    """
    rpc_calls = 0

    # ── Step 1: Collect unique destination addresses ──────────────────
    unique_addrs: set[str] = set()
    for block_num in range(start_block, end_block + 1):
        block = _retry_rpc(w3.eth.get_block, block_num, True)
        rpc_calls += 1
        for tx in block.transactions:
            to = tx.get("to")
            if to is not None:
                addr = Web3.to_checksum_address(to)
                if addr not in known:
                    unique_addrs.add(addr)

    if not unique_addrs:
        return 0, rpc_calls

    addr_list = list(unique_addrs)
    logger.debug("Batch %d-%d: %d unique new addresses", start_block, end_block, len(addr_list))

    # ── Step 2: Batch getCode → keep only contracts ──────────────────
    codes = batch_get_codes(addr_list)
    rpc_calls += (len(addr_list) + 19) // 20  # roughly 1 RPC per 20

    contracts = [addr for addr, code in codes.items() if code not in ("0x", "0x0", "")]
    if not contracts:
        known.update(unique_addrs)
        return 0, rpc_calls

    logger.debug("  %d are contracts", len(contracts))

    # ── Step 3: Batch getBalance → keep funded contracts ──────────────
    balances = batch_get_balances(contracts)
    rpc_calls += (len(contracts) + 19) // 20

    min_wei = Web3.to_wei(MIN_ANALYSIS_ETH, "ether")
    funded = {addr: bal for addr, bal in balances.items() if bal >= min_wei}

    # Store zero-balance contracts with minimal info (no bytecode analysis)
    for addr in contracts:
        if addr not in funded:
            bal = balances.get(addr, 0)
            upsert_contract(
                address=addr,
                balance_wei=bal,
                balance_eth=float(Web3.from_wei(bal, "ether")),
            )

    if not funded:
        known.update(unique_addrs)
        return len(contracts), rpc_calls

    logger.info("  %d contract(s) with >= %.2f ETH — analysing bytecode", len(funded), MIN_ANALYSIS_ETH)

    # ── Step 4: Deep analysis only for funded contracts ───────────────
    for addr, balance_wei in funded.items():
        code_hex = codes.get(addr, "")
        patterns = detect_patterns(code_hex)
        risk = score_contract(patterns)
        balance_eth = float(Web3.from_wei(balance_wei, "ether"))

        upsert_contract(
            address=addr,
            balance_wei=balance_wei,
            balance_eth=balance_eth,
            bytecode=code_hex,
            patterns=patterns,
            risk_score=risk,
        )

        if risk > 0:
            logger.info(
                "    ★ %s  %.4f ETH  score=%d  patterns=%s",
                addr, balance_eth, risk, list(patterns.keys()),
            )

    known.update(unique_addrs)
    return len(contracts), rpc_calls
