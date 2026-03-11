"""Detect suspicious opcode patterns in EVM runtime bytecode.

Targeted patterns:
- SELFDESTRUCT – can drain all ETH to an arbitrary address
- CALL          – external call that may forward ETH
- DELEGATECALL  – runs foreign code in the contract's storage context
- CALLCODE      – deprecated variant of DELEGATECALL
- STATICCALL    – read-only external call (low risk, tracked for completeness)
- BALANCE_DIV   – balance followed by DIV (possible ETH-splitting logic)
- PROXY_PATTERN – DELEGATECALL preceded by SLOAD (EIP-1967 style proxy)
- GUARDED_SELFDESTRUCT – SELFDESTRUCT preceded by CALLER/ORIGIN check
"""

import logging

from web3 import Web3

from analysis.opcode_detector import disassemble

logger = logging.getLogger(__name__)

# ── Risk weights ─────────────────────────────────────────────────────────────
PATTERN_WEIGHTS: dict[str, int] = {
    "SELFDESTRUCT": 10,
    "GUARDED_SELFDESTRUCT": 6,
    "DELEGATECALL": 7,
    "CALLCODE": 8,
    "CALL": 3,
    "STATICCALL": 1,
    "BALANCE_DIV": 5,
    "PROXY_PATTERN": 4,
}

# How many instructions around a match to include when extracting context
_CONTEXT_WINDOW = 5


# ── Bytecode fetching ────────────────────────────────────────────────────────

def fetch_bytecode(w3: Web3, address: str) -> str:
    """Return the runtime bytecode of *address* as a hex string."""
    code = w3.eth.get_code(Web3.to_checksum_address(address))
    return code.hex()


# ── Pattern detection ────────────────────────────────────────────────────────

def detect_patterns(bytecode_hex: str) -> dict[str, list[int]]:
    """Scan disassembled bytecode for suspicious opcode patterns.

    Returns ``{pattern_name: [offset, ...]}``.
    """
    instructions = disassemble(bytecode_hex)
    if not instructions:
        return {}

    found: dict[str, list[int]] = {}

    for idx, (offset, _op, name) in enumerate(instructions):
        # ── SELFDESTRUCT ─────────────────────────────────────────────────
        if name == "SELFDESTRUCT":
            if _is_guarded(instructions, idx):
                found.setdefault("GUARDED_SELFDESTRUCT", []).append(offset)
            else:
                found.setdefault("SELFDESTRUCT", []).append(offset)

        # ── DELEGATECALL ─────────────────────────────────────────────────
        elif name == "DELEGATECALL":
            found.setdefault("DELEGATECALL", []).append(offset)
            # Proxy heuristic: SLOAD within the preceding window
            if _preceded_by(instructions, idx, "SLOAD", window=8):
                found.setdefault("PROXY_PATTERN", []).append(offset)

        # ── CALLCODE ─────────────────────────────────────────────────────
        elif name == "CALLCODE":
            found.setdefault("CALLCODE", []).append(offset)

        # ── CALL ─────────────────────────────────────────────────────────
        elif name == "CALL":
            found.setdefault("CALL", []).append(offset)

        # ── STATICCALL ───────────────────────────────────────────────────
        elif name == "STATICCALL":
            found.setdefault("STATICCALL", []).append(offset)

        # ── Balance-division heuristic ───────────────────────────────────
        elif name in ("BALANCE", "SELFBALANCE"):
            for lookahead in instructions[idx + 1 : idx + 6]:
                if lookahead[2] == "DIV":
                    found.setdefault("BALANCE_DIV", []).append(offset)
                    break

    return found


# ── Helpers ──────────────────────────────────────────────────────────────────

def _is_guarded(instructions: list, idx: int) -> bool:
    """Return True if the opcode at *idx* is preceded by an access-control
    check (CALLER or ORIGIN compared via EQ)."""
    window = instructions[max(0, idx - 10) : idx]
    mnemonics = [inst[2] for inst in window]
    has_caller_or_origin = "CALLER" in mnemonics or "ORIGIN" in mnemonics
    has_eq = "EQ" in mnemonics
    return has_caller_or_origin and has_eq


def _preceded_by(instructions: list, idx: int, target: str, window: int = 5) -> bool:
    """Return True if *target* mnemonic appears within *window* instructions
    before index *idx*."""
    start = max(0, idx - window)
    return any(inst[2] == target for inst in instructions[start:idx])


def get_pattern_context(
    bytecode_hex: str, pattern_offsets: dict[str, list[int]]
) -> dict[str, list[list[tuple[int, int, str]]]]:
    """Return surrounding instructions for every flagged offset.

    Useful for manual review of what happens around each suspicious opcode.
    """
    instructions = disassemble(bytecode_hex)
    offset_to_idx = {inst[0]: i for i, inst in enumerate(instructions)}

    context: dict[str, list[list[tuple[int, int, str]]]] = {}
    for pattern, offsets in pattern_offsets.items():
        snippets: list[list[tuple[int, int, str]]] = []
        for off in offsets:
            center = offset_to_idx.get(off)
            if center is None:
                continue
            start = max(0, center - _CONTEXT_WINDOW)
            end = min(len(instructions), center + _CONTEXT_WINDOW + 1)
            snippets.append(instructions[start:end])
        context[pattern] = snippets
    return context


# ── Scoring ──────────────────────────────────────────────────────────────────

def score_contract(patterns: dict[str, list[int]]) -> int:
    """Compute a risk score from detected patterns."""
    total = 0
    for pattern, offsets in patterns.items():
        weight = PATTERN_WEIGHTS.get(pattern, 1)
        total += weight * len(offsets)
    return total


def summarize_patterns(patterns: dict[str, list[int]]) -> str:
    """Return a human-readable one-line summary of detected patterns."""
    if not patterns:
        return "No suspicious patterns detected."
    parts = [f"{name}(x{len(offs)})" for name, offs in sorted(patterns.items())]
    return ", ".join(parts)
