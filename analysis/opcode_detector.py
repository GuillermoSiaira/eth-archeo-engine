"""Minimal EVM disassembler for opcode-level bytecode analysis."""

import logging

logger = logging.getLogger(__name__)

# ── Full opcode table (relevant subset) ──────────────────────────────────────
# Reference: https://www.evm.codes/
OPCODES: dict[int, str] = {
    # Arithmetic
    0x01: "ADD",
    0x02: "MUL",
    0x03: "SUB",
    0x04: "DIV",
    0x05: "SDIV",
    0x06: "MOD",
    0x07: "SMOD",
    0x0A: "EXP",
    # Comparison / bitwise
    0x10: "LT",
    0x11: "GT",
    0x14: "EQ",
    0x15: "ISZERO",
    0x16: "AND",
    0x17: "OR",
    0x19: "NOT",
    # Environment
    0x30: "ADDRESS",
    0x31: "BALANCE",
    0x32: "ORIGIN",
    0x33: "CALLER",
    0x34: "CALLVALUE",
    0x35: "CALLDATALOAD",
    0x36: "CALLDATASIZE",
    0x37: "CALLDATACOPY",
    0x38: "CODESIZE",
    0x3B: "EXTCODESIZE",
    0x3C: "EXTCODECOPY",
    0x3F: "EXTCODEHASH",
    0x47: "SELFBALANCE",
    # Storage
    0x54: "SLOAD",
    0x55: "SSTORE",
    # Flow
    0x56: "JUMP",
    0x57: "JUMPI",
    0x5B: "JUMPDEST",
    # Stack / memory
    0x50: "POP",
    0x51: "MLOAD",
    0x52: "MSTORE",
    # Logging
    0xA0: "LOG0",
    0xA1: "LOG1",
    0xA2: "LOG2",
    0xA3: "LOG3",
    0xA4: "LOG4",
    # System
    0xF0: "CREATE",
    0xF1: "CALL",
    0xF2: "CALLCODE",
    0xF3: "RETURN",
    0xF4: "DELEGATECALL",
    0xF5: "CREATE2",
    0xFA: "STATICCALL",
    0xFD: "REVERT",
    0xFE: "INVALID",
    0xFF: "SELFDESTRUCT",
}


def disassemble(bytecode_hex: str) -> list[tuple[int, int, str]]:
    """Disassemble raw bytecode into a list of (offset, opcode_byte, mnemonic).

    PUSH1–PUSH32 immediates are correctly skipped so that embedded data bytes
    are not misinterpreted as opcodes.
    """
    bytecode_hex = bytecode_hex.removeprefix("0x")
    if not bytecode_hex:
        return []

    try:
        raw = bytes.fromhex(bytecode_hex)
    except ValueError:
        logger.warning("Invalid hex in bytecode, returning empty disassembly")
        return []

    instructions: list[tuple[int, int, str]] = []
    i = 0
    while i < len(raw):
        op = raw[i]
        name = OPCODES.get(op, f"0x{op:02X}")
        instructions.append((i, op, name))
        # PUSH1 (0x60) .. PUSH32 (0x7F) — skip the immediate operand bytes
        if 0x60 <= op <= 0x7F:
            push_size = op - 0x5F
            i += push_size
        i += 1
    return instructions


def opcode_histogram(bytecode_hex: str) -> dict[str, int]:
    """Return a frequency count of every opcode mnemonic in the bytecode."""
    counts: dict[str, int] = {}
    for _, _, name in disassemble(bytecode_hex):
        counts[name] = counts.get(name, 0) + 1
    return counts
