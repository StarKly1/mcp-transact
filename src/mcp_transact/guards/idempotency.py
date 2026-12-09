"""Stripe-grade atomic idempotency guard with IN_FLIGHT lock and replay."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from mcp_transact.core.errors import IdempotencyInFlightError, IdempotencyPayloadMismatch
from mcp_transact.core.hashing import fingerprint_args
from mcp_transact.core.models import CommitReceipt
from mcp_transact.store.base import TransactStore


class IdempotencyGuard:
    """Enforces at-most-once execution per (tool_name, idempotency_key)."""

    def __init__(
        self,
        store: TransactStore,
        *,
        ttl_seconds: int = 86_400,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._store = store
        self._ttl_seconds = ttl_seconds
        self._clock = clock

    def _begin(self, tool_name: str, key: str, args_sha256: str) -> CommitReceipt | None:
        res = self._store.acquire_idempotency(
            key=key,
            tool_name=tool_name,
            args_sha256=args_sha256,
            now=self._clock(),
            ttl_seconds=self._ttl_seconds,
        )
        if res.acquired:
            return None
        existing = res.existing
        if existing is not None and existing.args_sha256 != args_sha256:
            raise IdempotencyPayloadMismatch(
                f"Idempotency key '{key}' already used with different arguments",
                details={"idempotency_key": key, "expected_sha256": existing.args_sha256},
            )
        if existing is None or existing.status == "IN_FLIGHT" or existing.receipt_json is None:
            raise IdempotencyInFlightError(
                f"Idempotency key '{key}' is currently executing",
                details={"idempotency_key": key},
            )
        return CommitReceipt.model_validate_json(existing.receipt_json).model_copy(
            update={"replayed": True}
        )

    def _finish(self, tool_name: str, key: str, args_sha256: str, result: Any) -> CommitReceipt:
        receipt = CommitReceipt(
            tool_name=tool_name, idempotency_key=key, args_sha256=args_sha256, result=result
        )
        self._store.complete_idempotency(
            key=key,
            tool_name=tool_name,
            receipt_json=receipt.model_dump_json(),
            now=self._clock(),
            ttl_seconds=self._ttl_seconds,
        )
        return receipt

    def execute_sync(
        self,
        *,
        tool_name: str,
        idempotency_key: str,
        args: Mapping[str, Any],
        fn: Callable[[], Any],
    ) -> CommitReceipt:
        args_sha256 = fingerprint_args(args)
        if (replayed := self._begin(tool_name, idempotency_key, args_sha256)) is not None:
            return replayed
        try:
            result = fn()
        except BaseException:
            self._store.release_idempotency(key=idempotency_key, tool_name=tool_name)
            raise
        return self._finish(tool_name, idempotency_key, args_sha256, result)

    async def execute_async(
        self,
        *,
        tool_name: str,
        idempotency_key: str,
        args: Mapping[str, Any],
        fn: Callable[[], Awaitable[Any]],
    ) -> CommitReceipt:
        args_sha256 = fingerprint_args(args)
        if (replayed := self._begin(tool_name, idempotency_key, args_sha256)) is not None:
            return replayed
        try:
            result = await fn()
        except BaseException:
            self._store.release_idempotency(key=idempotency_key, tool_name=tool_name)
            raise
        return self._finish(tool_name, idempotency_key, args_sha256, result)
