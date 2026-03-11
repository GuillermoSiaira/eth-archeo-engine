"""Ethereum Contract Archaeology Engine

Scan Ethereum blocks for contracts holding ETH and analyse their bytecode.

Modes:
    funded   (default) — Optimised: scans tx destinations, batch-checks code
                         and balance, only analyses bytecode above threshold.
    creation           — Original: detects contract-creation txs via receipts.

Usage:
    python main.py --start 0 --end 500000                    # funded mode
    python main.py --start 0 --end 500000 --mode creation    # creation mode
    python main.py --resume --end 4000000                    # continue
"""

import argparse
import logging
import os
import sys
import time

from config.rpc_config import CHECKPOINT_PATH, MIN_ANALYSIS_ETH
from scanner.scan_blocks import get_web3, scan_block_range, iter_block_batches
from scanner.detect_contracts import filter_funded_contracts
from scanner.find_contracts_with_eth import scan_batch_for_funded_contracts
from analysis.bytecode_patterns import fetch_bytecode, detect_patterns, score_contract
from database.storage import init_db, upsert_contract, count_contracts, get_known_addresses

logger = logging.getLogger(__name__)


# ── Checkpoint helpers ───────────────────────────────────────────────────

def save_checkpoint(block_number: int) -> None:
    """Persist the last fully-scanned block to disk."""
    with open(CHECKPOINT_PATH, "w") as f:
        f.write(str(block_number))


def load_checkpoint() -> int | None:
    """Return the last checkpointed block, or None if no checkpoint exists."""
    if not os.path.exists(CHECKPOINT_PATH):
        return None
    with open(CHECKPOINT_PATH) as f:
        text = f.read().strip()
    return int(text) if text.isdigit() else None


# ── Funded mode (optimised) ───────────────────────────────────────────

def run_funded_scan(start_block: int, end_block: int) -> None:
    """Optimised pipeline: find contracts with ETH via batch RPC."""
    w3 = get_web3()
    init_db()

    latest = w3.eth.block_number
    if end_block > latest:
        end_block = latest
        logger.info("Clamping end block to latest: %d", latest)

    total_blocks = end_block - start_block + 1
    scanned = 0
    total_contracts = 0
    total_rpc = 0
    t0 = time.monotonic()

    # Load known addresses for dedup (cache)
    known = get_known_addresses()
    logger.info(
        "Scanning blocks %d → %d  (%d blocks) — funded mode  "
        "(threshold %.2f ETH, %d cached addresses)",
        start_block, end_block, total_blocks, MIN_ANALYSIS_ETH, len(known),
    )

    for batch_start, batch_end in iter_block_batches(w3, start_block, end_block):
        batch_t0 = time.monotonic()

        new_count, rpc_count = scan_batch_for_funded_contracts(
            w3, batch_start, batch_end, known
        )

        scanned += batch_end - batch_start + 1
        total_contracts += new_count
        total_rpc += rpc_count
        pct = scanned / total_blocks * 100
        elapsed = time.monotonic() - t0
        bps = scanned / elapsed if elapsed > 0 else 0
        eta_h = ((total_blocks - scanned) / bps / 3600) if bps > 0 else 0
        batch_time = time.monotonic() - batch_t0

        logger.info(
            "Batch %d-%d | %d contract(s) | %.1f%% | %.1f blk/s | "
            "ETA %.1fh | %d RPCs | batch %.1fs",
            batch_start, batch_end, new_count,
            pct, bps, eta_h, rpc_count, batch_time,
        )

        save_checkpoint(batch_end)

    logger.info(
        "Scan complete. %d blocks, %d contracts, %d total RPCs, %d in DB.",
        scanned, total_contracts, total_rpc, count_contracts(),
    )


# ── Creation mode (original) ─────────────────────────────────────────

def run_creation_scan(start_block: int, end_block: int) -> None:
    """Original pipeline: detect contract-creation txs."""
    w3 = get_web3()
    init_db()

    latest = w3.eth.block_number
    if end_block > latest:
        end_block = latest
        logger.info("Clamping end block to latest: %d", latest)

    total_blocks = end_block - start_block + 1
    scanned = 0
    total_contracts = 0
    t0 = time.monotonic()

    logger.info("Scanning blocks %d → %d  (%d blocks) — creation mode", start_block, end_block, total_blocks)

    for batch_start, batch_end in iter_block_batches(w3, start_block, end_block):
        batch_t0 = time.monotonic()

        new_contracts = scan_block_range(w3, batch_start, batch_end)
        addresses = [c["contract_address"] for c in new_contracts]

        funded = filter_funded_contracts(w3, addresses)
        funded_lookup = {f["address"]: f for f in funded}

        for c in new_contracts:
            addr = c["contract_address"]
            bytecode = fetch_bytecode(w3, addr)
            patterns = detect_patterns(bytecode)
            risk = score_contract(patterns)

            balance_info = funded_lookup.get(addr, {})
            upsert_contract(
                address=addr,
                block_number=c["block_number"],
                tx_hash=c["tx_hash"],
                balance_wei=balance_info.get("balance_wei"),
                balance_eth=balance_info.get("balance_eth"),
                bytecode=bytecode,
                patterns=patterns,
                risk_score=risk,
            )

        scanned += batch_end - batch_start + 1
        total_contracts += len(new_contracts)
        pct = scanned / total_blocks * 100
        elapsed = time.monotonic() - t0
        bps = scanned / elapsed if elapsed > 0 else 0
        eta_h = ((total_blocks - scanned) / bps / 3600) if bps > 0 else 0
        batch_time = time.monotonic() - batch_t0

        logger.info(
            "Batch %d-%d | %d contract(s) (%d with ETH) | "
            "%.1f%% | %.1f blk/s | ETA %.1fh | batch %.1fs",
            batch_start, batch_end, len(new_contracts), len(funded),
            pct, bps, eta_h, batch_time,
        )

        save_checkpoint(batch_end)

    logger.info(
        "Scan complete. %d blocks scanned, %d contracts found, %d total in DB.",
        scanned, total_contracts, count_contracts(),
    )


# ── CLI ───────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Ethereum Contract Archaeology Engine – scanner"
    )
    parser.add_argument("--start", type=int, help="Start block number")
    parser.add_argument("--end", type=int, help="End block number")
    parser.add_argument(
        "--resume", action="store_true",
        help="Resume from the last checkpoint",
    )
    parser.add_argument(
        "--mode", choices=["funded", "creation"], default="funded",
        help="Scan mode: 'funded' (optimised, default) or 'creation' (original)",
    )

    args = parser.parse_args(argv)

    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
        datefmt="%H:%M:%S",
    )

    if args.resume:
        cp = load_checkpoint()
        if cp is None:
            logger.error("No checkpoint found. Use --start and --end for the first run.")
            sys.exit(1)
        start = cp + 1
        if args.end is None:
            logger.error("--end is required when using --resume")
            sys.exit(1)
        end = args.end
        logger.info("Resuming from checkpoint block %d", start)
    else:
        if args.start is None or args.end is None:
            parser.print_help()
            sys.exit(1)
        start = args.start
        end = args.end

    if start > end:
        logger.info("Start (%d) > end (%d) — nothing to scan (already done?)", start, end)
        sys.exit(0)

    if args.mode == "funded":
        run_funded_scan(start, end)
    else:
        run_creation_scan(start, end)


if __name__ == "__main__":
    main()
