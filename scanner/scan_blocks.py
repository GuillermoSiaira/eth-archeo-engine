import json
import logging
import time

import requests
from web3 import Web3
from web3.exceptions import BlockNotFound, TransactionNotFound

from config.rpc_config import RPC_URL, BATCH_SIZE, RPC_DELAY, BATCH_RPC_SIZE

logger = logging.getLogger(__name__)

# Maximum retries for transient RPC errors
_MAX_RETRIES = 5
_RETRY_DELAY = 3  # seconds

# Track when the last RPC call was made for rate limiting
_last_rpc_call = 0.0


def _rate_limit():
    """Sleep if necessary to respect RPC_DELAY between calls."""
    global _last_rpc_call
    now = time.monotonic()
    elapsed = now - _last_rpc_call
    if elapsed < RPC_DELAY:
        time.sleep(RPC_DELAY - elapsed)
    _last_rpc_call = time.monotonic()


def get_web3() -> Web3:
    """Return a connected Web3 instance."""
    w3 = Web3(Web3.HTTPProvider(RPC_URL, request_kwargs={"timeout": 30}))
    if not w3.is_connected():
        raise ConnectionError(f"Cannot connect to Ethereum node at {RPC_URL}")
    logger.info("Connected to %s  (chain id %s)", RPC_URL, w3.eth.chain_id)
    return w3


def _retry_rpc(fn, *args, **kwargs):
    """Call *fn* with rate limiting and retries on transient errors."""
    for attempt in range(1, _MAX_RETRIES + 1):
        _rate_limit()
        try:
            return fn(*args, **kwargs)
        except (ConnectionError, TimeoutError, BlockNotFound, TransactionNotFound) as exc:
            if attempt == _MAX_RETRIES:
                raise
            logger.warning("RPC error (attempt %d/%d): %s", attempt, _MAX_RETRIES, exc)
            time.sleep(_RETRY_DELAY * attempt)
        except Exception as exc:
            # Catch Alchemy rate-limit 429 errors
            if "429" in str(exc) or "Too Many Requests" in str(exc):
                wait = _RETRY_DELAY * attempt * 2
                logger.warning("Rate limited (attempt %d/%d), waiting %ds", attempt, _MAX_RETRIES, wait)
                time.sleep(wait)
            else:
                raise


# ── Batch JSON-RPC ───────────────────────────────────────────────────────

def batch_rpc(calls: list[tuple[str, list]], rpc_url: str = RPC_URL) -> list:
    """Send multiple JSON-RPC calls in a single HTTP request.

    *calls* is a list of (method, params) tuples.
    Returns a list of result values in the same order.
    Raises on HTTP or rate-limit errors with retries.

    Example::

        results = batch_rpc([
            ("eth_getCode", ["0xABC...", "latest"]),
            ("eth_getBalance", ["0xABC...", "latest"]),
        ])
    """
    payload = [
        {"jsonrpc": "2.0", "id": i, "method": method, "params": params}
        for i, (method, params) in enumerate(calls)
    ]

    for attempt in range(1, _MAX_RETRIES + 1):
        _rate_limit()
        try:
            resp = requests.post(
                rpc_url,
                json=payload,
                headers={"Content-Type": "application/json"},
                timeout=60,
            )
            if resp.status_code == 429:
                wait = _RETRY_DELAY * attempt * 2
                logger.warning("Batch rate limited (attempt %d/%d), waiting %ds", attempt, _MAX_RETRIES, wait)
                time.sleep(wait)
                continue
            resp.raise_for_status()
            break
        except (requests.ConnectionError, requests.Timeout) as exc:
            if attempt == _MAX_RETRIES:
                raise ConnectionError(f"Batch RPC failed after {_MAX_RETRIES} retries: {exc}")
            logger.warning("Batch RPC error (attempt %d/%d): %s", attempt, _MAX_RETRIES, exc)
            time.sleep(_RETRY_DELAY * attempt)

    responses = resp.json()
    # Sort by id to match input order
    if isinstance(responses, list):
        responses.sort(key=lambda r: r.get("id", 0))
    else:
        responses = [responses]

    results = []
    for r in responses:
        if "error" in r:
            logger.debug("Batch RPC error in call %d: %s", r.get("id"), r["error"])
            results.append(None)
        else:
            results.append(r.get("result"))
    return results


def batch_get_codes(addresses: list[str], rpc_url: str = RPC_URL) -> dict[str, str]:
    """Batch-fetch eth_getCode for multiple addresses. Returns {address: code_hex}."""
    result_map: dict[str, str] = {}
    for i in range(0, len(addresses), BATCH_RPC_SIZE):
        chunk = addresses[i : i + BATCH_RPC_SIZE]
        calls = [("eth_getCode", [addr, "latest"]) for addr in chunk]
        results = batch_rpc(calls, rpc_url)
        for addr, code in zip(chunk, results):
            result_map[addr] = code if code else "0x"
    return result_map


def batch_get_balances(addresses: list[str], rpc_url: str = RPC_URL) -> dict[str, int]:
    """Batch-fetch eth_getBalance for multiple addresses. Returns {address: balance_wei}."""
    result_map: dict[str, int] = {}
    for i in range(0, len(addresses), BATCH_RPC_SIZE):
        chunk = addresses[i : i + BATCH_RPC_SIZE]
        calls = [("eth_getBalance", [addr, "latest"]) for addr in chunk]
        results = batch_rpc(calls, rpc_url)
        for addr, bal in zip(chunk, results):
            result_map[addr] = int(bal, 16) if bal else 0
    return result_map


def scan_block_range(w3: Web3, start_block: int, end_block: int) -> list[dict]:
    """Scan a range of blocks and return contract-creation transaction metadata.

    A contract-creation transaction has ``to == None``; the deployed address
    is recorded in the transaction receipt's ``contractAddress`` field.

    Returns a list of dicts with keys:
        block_number, tx_hash, contract_address, deployer
    """
    results: list[dict] = []

    for block_num in range(start_block, end_block + 1):
        block = _retry_rpc(w3.eth.get_block, block_num, True)

        for tx in block.transactions:
            # Contract creation: 'to' is None
            if tx.get("to") is not None:
                continue

            receipt = _retry_rpc(w3.eth.get_transaction_receipt, tx["hash"])
            contract_addr = receipt.get("contractAddress")
            if not contract_addr:
                continue

            # Check the receipt status (post-Byzantium); skip reverted deploys
            status = receipt.get("status")
            if status is not None and status != 1:
                logger.debug(
                    "Skipping reverted deploy tx %s in block %d",
                    tx["hash"].hex(),
                    block_num,
                )
                continue

            results.append(
                {
                    "block_number": block_num,
                    "tx_hash": tx["hash"].hex(),
                    "contract_address": contract_addr,
                    "deployer": tx["from"],
                }
            )

        logger.debug("Block %d: %d contract creation(s) so far", block_num, len(results))

    return results


def scan_block_range_by_traces(w3: Web3, start_block: int, end_block: int) -> list[dict]:
    """Detect contract creations (including internal CREATE/CREATE2) via
    ``trace_filter``.  Requires a node that supports the ``trace`` module
    (e.g. Erigon, OpenEthereum).

    Falls back to :func:`scan_block_range` if ``trace_filter`` is unavailable.
    """
    try:
        traces = _retry_rpc(
            w3.provider.make_request,
            "trace_filter",
            [
                {
                    "fromBlock": hex(start_block),
                    "toBlock": hex(end_block),
                    "after": 0,
                    "count": 10_000,
                }
            ],
        )
    except Exception:
        logger.info("trace_filter not supported; falling back to tx-receipt scanning")
        return scan_block_range(w3, start_block, end_block)

    results: list[dict] = []
    for trace in traces.get("result", []):
        action = trace.get("action", {})
        result = trace.get("result", {})
        if trace.get("type") in ("create", "create2") and result.get("address"):
            # Only include successful creates
            if trace.get("error"):
                continue
            results.append(
                {
                    "block_number": trace["blockNumber"],
                    "tx_hash": trace["transactionHash"],
                    "contract_address": Web3.to_checksum_address(result["address"]),
                    "deployer": Web3.to_checksum_address(action.get("from", "")),
                }
            )

    return results


def iter_block_batches(w3: Web3, start_block: int, end_block: int):
    """Yield (batch_start, batch_end) tuples of size BATCH_SIZE."""
    current = start_block
    while current <= end_block:
        batch_end = min(current + BATCH_SIZE - 1, end_block)
        yield current, batch_end
        current = batch_end + 1


def get_latest_block(w3: Web3) -> int:
    """Return the latest block number known to the node."""
    return w3.eth.block_number
