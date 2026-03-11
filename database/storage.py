"""Simple SQLite storage for scanned Ethereum contracts.

Stores contract address, balance, bytecode, block number, detected patterns
and a computed risk score.  All public functions accept an optional *db_path*
so the caller can override the default from ``config.rpc_config``.
"""

import json
import sqlite3
from contextlib import contextmanager

from config.rpc_config import DB_PATH


# ── Connection helper ────────────────────────────────────────────────────

@contextmanager
def _connect(db_path: str = DB_PATH):
    """Yield a sqlite3 connection with row-factory enabled.

    The connection is committed on clean exit and always closed.
    """
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ── Schema ───────────────────────────────────────────────────────────────

def init_db(db_path: str = DB_PATH) -> None:
    """Create the ``contracts`` table (and indices) if they don't exist."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS contracts (
                address        TEXT PRIMARY KEY,
                block_number   INTEGER,
                tx_hash        TEXT,
                balance_wei    TEXT,
                balance_eth    REAL,
                bytecode       TEXT,
                patterns       TEXT,
                risk_score     INTEGER DEFAULT 0,
                scanned_at     TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_balance ON contracts (balance_eth DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_block ON contracts (block_number)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_score ON contracts (risk_score DESC)"
        )


# ── Write operations ─────────────────────────────────────────────────────

def upsert_contract(
    address: str,
    block_number: int | None = None,
    tx_hash: str | None = None,
    balance_wei: int | None = None,
    balance_eth: float | None = None,
    bytecode: str | None = None,
    patterns: dict | None = None,
    risk_score: int | None = None,
    db_path: str = DB_PATH,
) -> None:
    """Insert a contract row or update it if *address* already exists."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO contracts (address, block_number, tx_hash, balance_wei,
                                   balance_eth, bytecode, patterns, risk_score)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(address) DO UPDATE SET
                block_number = COALESCE(excluded.block_number, contracts.block_number),
                tx_hash      = COALESCE(excluded.tx_hash, contracts.tx_hash),
                balance_wei  = COALESCE(excluded.balance_wei, contracts.balance_wei),
                balance_eth  = COALESCE(excluded.balance_eth, contracts.balance_eth),
                bytecode     = COALESCE(excluded.bytecode, contracts.bytecode),
                patterns     = COALESCE(excluded.patterns, contracts.patterns),
                risk_score   = COALESCE(excluded.risk_score, contracts.risk_score),
                scanned_at   = CURRENT_TIMESTAMP
            """,
            (
                address,
                block_number,
                tx_hash,
                str(balance_wei) if balance_wei is not None else None,
                float(balance_eth) if balance_eth is not None else None,
                bytecode,
                json.dumps(patterns) if patterns is not None else None,
                risk_score,
            ),
        )


def delete_contract(address: str, db_path: str = DB_PATH) -> bool:
    """Delete a contract row by address.  Returns True if a row was removed."""
    with _connect(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM contracts WHERE address = ?", (address,)
        )
        return cursor.rowcount > 0


# ── Read operations ──────────────────────────────────────────────────────

def get_contract(address: str, db_path: str = DB_PATH) -> dict | None:
    """Return the full row for *address*, or None."""
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM contracts WHERE address = ?", (address,)
        ).fetchone()
    return dict(row) if row else None


def get_top_contracts(limit: int = 20, db_path: str = DB_PATH) -> list[dict]:
    """Return contracts ordered by risk score (desc), then balance (desc)."""
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT address, balance_wei, balance_eth, patterns, risk_score
            FROM contracts
            ORDER BY risk_score DESC, balance_eth DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_contracts_by_balance(
    min_eth: float = 0.0, limit: int = 50, db_path: str = DB_PATH
) -> list[dict]:
    """Return contracts with at least *min_eth* ETH, ordered by balance."""
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT address, balance_wei, balance_eth, risk_score
            FROM contracts
            WHERE balance_eth >= ?
            ORDER BY balance_eth DESC
            LIMIT ?
            """,
            (min_eth, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def get_contracts_in_block_range(
    start_block: int, end_block: int, db_path: str = DB_PATH
) -> list[dict]:
    """Return contracts deployed between *start_block* and *end_block*."""
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT address, block_number, balance_eth, risk_score
            FROM contracts
            WHERE block_number BETWEEN ? AND ?
            ORDER BY block_number
            """,
            (start_block, end_block),
        ).fetchall()
    return [dict(r) for r in rows]


def count_contracts(db_path: str = DB_PATH) -> int:
    """Return the total number of stored contracts."""
    with _connect(db_path) as conn:
        (count,) = conn.execute("SELECT COUNT(*) FROM contracts").fetchone()
    return count


def address_exists(address: str, db_path: str = DB_PATH) -> bool:
    """Return True if *address* is already in the database (cache check)."""
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT 1 FROM contracts WHERE address = ? LIMIT 1", (address,)
        ).fetchone()
    return row is not None


def get_known_addresses(db_path: str = DB_PATH) -> set[str]:
    """Return the full set of addresses already stored (for bulk dedup)."""
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT address FROM contracts").fetchall()
    return {r["address"] for r in rows}
