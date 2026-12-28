"""WAL-mode SQLite transactional state store with BEGIN IMMEDIATE atomic locking."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import cast

from mcp_transact.store.base import AcquireResult, IdempotencyRecord, IdempotencyStatus

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS idempotency_keys (
    tool_name TEXT NOT NULL,
    idem_key TEXT NOT NULL,
    args_sha256 TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('IN_FLIGHT', 'COMPLETED')),
    receipt_json TEXT,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY (tool_name, idem_key)
);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys (expires_at);
CREATE TABLE IF NOT EXISTS consumed_tokens (
    token_digest TEXT PRIMARY KEY,
    consumed_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
"""


class SQLiteTransactStore:
    """Thread-safe WAL SQLite store using BEGIN IMMEDIATE for atomic reservations."""

    def __init__(self, db_path: str | Path = ":memory:", *, busy_timeout_ms: int = 5000) -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self._db_path,
            timeout=busy_timeout_ms / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute(f"PRAGMA busy_timeout = {busy_timeout_ms}")
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = NORMAL")
            self._conn.executescript(_SCHEMA_SQL)

    @contextmanager
    def _immediate_tx(self) -> Generator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def acquire_idempotency(
        self, *, key: str, tool_name: str, args_sha256: str, now: float, ttl_seconds: int
    ) -> AcquireResult:
        with self._immediate_tx() as conn:
            conn.execute(
                "DELETE FROM idempotency_keys WHERE tool_name = ? AND idem_key = ? "
                "AND expires_at <= ?",
                (tool_name, key, now),
            )
            row = conn.execute(
                "SELECT * FROM idempotency_keys WHERE tool_name = ? AND idem_key = ?",
                (tool_name, key),
            ).fetchone()
            if row is not None:
                return AcquireResult(acquired=False, existing=self._row_to_record(row))
            conn.execute(
                "INSERT INTO idempotency_keys (tool_name, idem_key, args_sha256, status, "
                "receipt_json, created_at, expires_at) VALUES (?, ?, ?, 'IN_FLIGHT', NULL, ?, ?)",
                (tool_name, key, args_sha256, now, now + ttl_seconds),
            )
            return AcquireResult(acquired=True)

    def complete_idempotency(
        self, *, key: str, tool_name: str, receipt_json: str, now: float, ttl_seconds: int
    ) -> None:
        with self._immediate_tx() as conn:
            conn.execute(
                "UPDATE idempotency_keys SET status = 'COMPLETED', receipt_json = ?, "
                "expires_at = ? WHERE tool_name = ? AND idem_key = ?",
                (receipt_json, now + ttl_seconds, tool_name, key),
            )

    def release_idempotency(self, *, key: str, tool_name: str) -> None:
        with self._immediate_tx() as conn:
            conn.execute(
                "DELETE FROM idempotency_keys "
                "WHERE tool_name = ? AND idem_key = ? AND status = 'IN_FLIGHT'",
                (tool_name, key),
            )

    def consume_confirm_token(self, *, token_digest: str, now: float, expires_at: float) -> bool:
        with self._immediate_tx() as conn:
            conn.execute("DELETE FROM consumed_tokens WHERE expires_at <= ?", (now,))
            existing = conn.execute(
                "SELECT 1 FROM consumed_tokens WHERE token_digest = ?", (token_digest,)
            ).fetchone()
            if existing is not None:
                return False
            conn.execute(
                "INSERT INTO consumed_tokens (token_digest, consumed_at, expires_at) "
                "VALUES (?, ?, ?)",
                (token_digest, now, expires_at),
            )
            return True

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> IdempotencyRecord:
        return IdempotencyRecord(
            key=str(row["idem_key"]),
            tool_name=str(row["tool_name"]),
            args_sha256=str(row["args_sha256"]),
            status=cast(IdempotencyStatus, str(row["status"])),
            receipt_json=str(row["receipt_json"]) if row["receipt_json"] is not None else None,
            created_at=float(row["created_at"]),
            expires_at=float(row["expires_at"]),
        )
