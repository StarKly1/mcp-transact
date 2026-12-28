"""Unit tests for BlastRadiusBreaker and tamper-evident hash-chained AuditLedger."""

from __future__ import annotations

import sqlite3

import pytest

from mcp_transact.core.errors import (
    AuditChainCorruptedError,
    BlastRadiusExceededError,
    CircuitBreakerOpenError,
)
from mcp_transact.guards.audit import GENESIS_HASH, AuditLedger
from mcp_transact.guards.blast_radius import BlastRadiusBreaker


def _mem_conn() -> sqlite3.Connection:
    return sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)


def test_runaway_loop_trips_breaker_at_budget_and_blocks_until_reset() -> None:
    conn = _mem_conn()
    breaker = BlastRadiusBreaker(conn, clock=lambda: 5_000.0)
    for i in range(5):
        rem = breaker.check_and_record(session_id="s1", tool_name="dispose", units=1, max_units=5)
        assert rem == 4 - i
    with pytest.raises(BlastRadiusExceededError):
        breaker.check_and_record(session_id="s1", tool_name="dispose", units=1, max_units=5)
    assert breaker.get_state("s1") == "OPEN"
    with pytest.raises(CircuitBreakerOpenError):
        breaker.check_and_record(session_id="s1", tool_name="transfer", units=1, max_units=5)
    breaker.reset_breaker("s1")
    assert breaker.get_state("s1") == "CLOSED"
    assert breaker.check_and_record(session_id="s1", tool_name="dispose", units=2, max_units=5) == 3
    conn.close()


def test_sliding_window_expires_old_mutations() -> None:
    now = 1_000.0
    conn = _mem_conn()
    breaker = BlastRadiusBreaker(conn, clock=lambda: now)
    breaker.check_and_record(session_id="s2", tool_name="dispose", units=4, max_units=5)
    now = 1_061.0
    assert breaker.check_and_record(session_id="s2", tool_name="dispose", units=4, max_units=5) == 1
    conn.close()


def test_audit_ledger_verifies_valid_chain_and_detects_post_hoc_tampering() -> None:
    now = 2_000.0
    conn = _mem_conn()
    ledger = AuditLedger(conn, clock=lambda: now)
    e1 = ledger.append(actor_id="t1", tool_name="dispose", args_sha256="a" * 64, outcome="PREVIEW")
    now = 2_005.0
    e2 = ledger.append(
        actor_id="t1", tool_name="dispose", args_sha256="a" * 64, outcome="COMMITTED"
    )
    assert e1.prev_hash == GENESIS_HASH and e2.prev_hash == e1.entry_hash
    assert ledger.verify_chain() == 2
    conn.execute("UPDATE audit_ledger SET outcome = 'TAMPERED' WHERE seq = ?", (e1.seq,))
    with pytest.raises(AuditChainCorruptedError, match="Tampered"):
        ledger.verify_chain()
    conn.close()
