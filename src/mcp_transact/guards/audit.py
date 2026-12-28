"""Tamper-evident SHA-256 hash-chained audit ledger."""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from mcp_transact.core.errors import AuditChainCorruptedError
from mcp_transact.core.hashing import sha256_hex

GENESIS_HASH: str = "0" * 64

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_ledger (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    prev_hash TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    args_sha256 TEXT NOT NULL,
    outcome TEXT NOT NULL,
    diff_sha256 TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""


@dataclass(frozen=True, slots=True)
class AuditEntry:
    seq: int
    prev_hash: str
    timestamp: str
    actor_id: str
    tool_name: str
    args_sha256: str
    outcome: str
    diff_sha256: str
    entry_hash: str


def compute_entry_hash(
    prev_hash: str,
    timestamp: str,
    actor_id: str,
    tool_name: str,
    args_sha256: str,
    outcome: str,
    diff_sha256: str,
) -> str:
    return sha256_hex(
        "|".join([prev_hash, timestamp, actor_id, tool_name, args_sha256, outcome, diff_sha256])
    )


class AuditLedger:
    """Append-only SHA-256 hash-chained audit ledger backed by SQLite."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        lock: threading.RLock | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._conn = conn
        self._lock = lock or threading.RLock()
        self._clock = clock
        with self._lock:
            self._conn.executescript(_SCHEMA_SQL)

    def append(
        self,
        *,
        actor_id: str,
        tool_name: str,
        args_sha256: str,
        outcome: str,
        diff_sha256: str = "",
    ) -> AuditEntry:
        ts = f"{self._clock():.6f}"
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                last = self._conn.execute(
                    "SELECT entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev = str(last[0]) if last is not None else GENESIS_HASH
                eh = compute_entry_hash(
                    prev, ts, actor_id, tool_name, args_sha256, outcome, diff_sha256
                )
                cur = self._conn.execute(
                    "INSERT INTO audit_ledger (prev_hash, timestamp, actor_id, tool_name, "
                    "args_sha256, outcome, diff_sha256, entry_hash) VALUES (?,?,?,?,?,?,?,?)",
                    (prev, ts, actor_id, tool_name, args_sha256, outcome, diff_sha256, eh),
                )
                seq = int(cur.lastrowid or 0)
                self._conn.execute("COMMIT")
                return AuditEntry(
                    seq, prev, ts, actor_id, tool_name, args_sha256, outcome, diff_sha256, eh
                )
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def list_entries(self) -> list[AuditEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, prev_hash, timestamp, actor_id, tool_name, args_sha256, "
                "outcome, diff_sha256, entry_hash FROM audit_ledger ORDER BY seq ASC"
            ).fetchall()
        return [AuditEntry(int(r[0]), *(str(x) for x in r[1:])) for r in rows]

    def verify_chain(self) -> int:
        expected_prev = GENESIS_HASH
        entries = self.list_entries()
        for e in entries:
            if e.prev_hash != expected_prev:
                raise AuditChainCorruptedError(f"Broken prev_hash link at seq={e.seq}")
            recomputed = compute_entry_hash(
                e.prev_hash,
                e.timestamp,
                e.actor_id,
                e.tool_name,
                e.args_sha256,
                e.outcome,
                e.diff_sha256,
            )
            if recomputed != e.entry_hash:
                raise AuditChainCorruptedError(f"Tampered audit entry at seq={e.seq}")
            expected_prev = e.entry_hash
        return len(entries)
