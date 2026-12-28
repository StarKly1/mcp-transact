"""Sliding-window blast-radius circuit breaker for mutating MCP tool calls."""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable
from typing import Literal

from mcp_transact.core.errors import BlastRadiusExceededError, CircuitBreakerOpenError

type BreakerState = Literal["CLOSED", "OPEN"]

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS breaker_state (
    session_id TEXT PRIMARY KEY,
    state TEXT NOT NULL CHECK (state IN ('CLOSED', 'OPEN')),
    tripped_at REAL,
    reason TEXT
);
CREATE TABLE IF NOT EXISTS mutation_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    units INTEGER NOT NULL,
    recorded_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mut_events_session_time
    ON mutation_events (session_id, recorded_at);
"""


class BlastRadiusBreaker:
    """Enforces per-session sliding-window mutation unit budgets with CLOSED/OPEN latching."""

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

    def get_state(self, session_id: str) -> BreakerState:
        with self._lock:
            row = self._conn.execute(
                "SELECT state FROM breaker_state WHERE session_id = ?", (session_id,)
            ).fetchone()
            return "OPEN" if row is not None and row[0] == "OPEN" else "CLOSED"

    def check_and_record(
        self,
        *,
        session_id: str,
        tool_name: str,
        units: int,
        max_units: int,
        window_seconds: int = 60,
    ) -> int:
        if units < 0:
            raise ValueError("Mutation units must be non-negative")
        now = self._clock()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT state, reason FROM breaker_state WHERE session_id = ?", (session_id,)
                ).fetchone()
                if row is not None and row[0] == "OPEN":
                    self._conn.execute("COMMIT")
                    raise CircuitBreakerOpenError(
                        f"Circuit breaker OPEN for session '{session_id}': {row[1] or 'tripped'}",
                        details={"session_id": session_id},
                    )
                self._conn.execute(
                    "DELETE FROM mutation_events WHERE session_id = ? AND recorded_at < ?",
                    (session_id, now - window_seconds),
                )
                used_row = self._conn.execute(
                    "SELECT COALESCE(SUM(units), 0) FROM mutation_events WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
                used = int(used_row[0]) if used_row is not None else 0
                if used + units > max_units:
                    reason = (
                        f"Budget exceeded ({used}+{units} > {max_units} units/{window_seconds}s)"
                    )
                    self._conn.execute(
                        "INSERT INTO breaker_state (session_id, state, tripped_at, reason) "
                        "VALUES (?, 'OPEN', ?, ?) ON CONFLICT(session_id) DO UPDATE SET "
                        "state='OPEN', tripped_at=excluded.tripped_at, reason=excluded.reason",
                        (session_id, now, reason),
                    )
                    self._conn.execute("COMMIT")
                    raise BlastRadiusExceededError(
                        reason,
                        details={"session_id": session_id, "used": used, "max_units": max_units},
                    )
                self._conn.execute(
                    "INSERT INTO mutation_events (session_id, tool_name, units, recorded_at) "
                    "VALUES (?, ?, ?, ?)",
                    (session_id, tool_name, units, now),
                )
                self._conn.execute("COMMIT")
                return max_units - (used + units)
            except (CircuitBreakerOpenError, BlastRadiusExceededError):
                raise
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def reset_breaker(self, session_id: str) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO breaker_state (session_id, state, tripped_at, reason) "
                    "VALUES (?, 'CLOSED', NULL, NULL) ON CONFLICT(session_id) DO UPDATE SET "
                    "state='CLOSED', tripped_at=NULL, reason=NULL",
                    (session_id,),
                )
                self._conn.execute(
                    "DELETE FROM mutation_events WHERE session_id = ?", (session_id,)
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
