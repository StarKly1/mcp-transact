"""Unit tests for WAL SQLite store and Stripe-grade IdempotencyGuard."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from mcp_transact.core.errors import IdempotencyInFlightError, IdempotencyPayloadMismatch
from mcp_transact.guards.idempotency import IdempotencyGuard
from mcp_transact.store.sqlite import SQLiteTransactStore


def test_retry_storm_replays_cached_receipt_with_single_execution(tmp_path: Path) -> None:
    store = SQLiteTransactStore(tmp_path / "tx.db")
    guard = IdempotencyGuard(store)
    calls = 0

    def handler() -> dict[str, int]:
        nonlocal calls
        calls += 1
        return {"thaw_count": calls}

    first = guard.execute_sync(
        tool_name="thaw", idempotency_key="k0", args={"id": "A10", "v": 250.0}, fn=handler
    )
    assert not first.replayed and first.result == {"thaw_count": 1}
    for _ in range(4):
        rep = guard.execute_sync(
            tool_name="thaw", idempotency_key="k0", args={"v": 250, "id": "A10"}, fn=handler
        )
        assert rep.replayed and rep.result == {"thaw_count": 1}
    assert calls == 1
    store.close()


def test_payload_mismatch_rejects_reused_key_with_altered_args() -> None:
    store = SQLiteTransactStore()
    guard = IdempotencyGuard(store)
    guard.execute_sync(tool_name="tx", idempotency_key="k1", args={"to": "F-A"}, fn=lambda: 1)
    with pytest.raises(IdempotencyPayloadMismatch):
        guard.execute_sync(tool_name="tx", idempotency_key="k1", args={"to": "F-B"}, fn=lambda: 1)
    store.close()


def test_handler_crash_releases_in_flight_lock_for_recovery_retry() -> None:
    store = SQLiteTransactStore()
    guard = IdempotencyGuard(store)

    def flaky() -> dict[str, str]:
        raise RuntimeError("transient sqlite busy")

    with pytest.raises(RuntimeError, match="transient"):
        guard.execute_sync(tool_name="tx", idempotency_key="k2", args={"a": 1}, fn=flaky)
    rec = guard.execute_sync(tool_name="tx", idempotency_key="k2", args={"a": 1}, fn=lambda: "OK")
    assert not rec.replayed and rec.result == "OK"
    store.close()


async def test_concurrent_in_flight_call_rejected_while_first_running() -> None:
    store = SQLiteTransactStore()
    guard = IdempotencyGuard(store)
    started, release = asyncio.Event(), asyncio.Event()

    async def slow() -> bool:
        started.set()
        await release.wait()
        return True

    task = asyncio.create_task(
        guard.execute_async(tool_name="thaw", idempotency_key="c1", args={"id": "A9"}, fn=slow)
    )
    await started.wait()
    with pytest.raises(IdempotencyInFlightError):
        await guard.execute_async(
            tool_name="thaw", idempotency_key="c1", args={"id": "A9"}, fn=slow
        )
    release.set()
    assert not (await task).replayed
    store.close()


def test_expired_key_allows_fresh_execution() -> None:
    now = 1_000.0
    store = SQLiteTransactStore()
    guard = IdempotencyGuard(store, ttl_seconds=60, clock=lambda: now)
    r1 = guard.execute_sync(tool_name="thaw", idempotency_key="t1", args={"id": "A5"}, fn=lambda: 1)
    assert r1.result == 1
    now = 1_061.0
    r2 = guard.execute_sync(tool_name="thaw", idempotency_key="t1", args={"id": "A5"}, fn=lambda: 2)
    assert not r2.replayed and r2.result == 2
    store.close()
