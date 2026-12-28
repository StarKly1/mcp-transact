"""Transactional state storage protocol and value records."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

type IdempotencyStatus = Literal["IN_FLIGHT", "COMPLETED"]


@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    key: str
    tool_name: str
    args_sha256: str
    status: IdempotencyStatus
    receipt_json: str | None
    created_at: float
    expires_at: float


@dataclass(frozen=True, slots=True)
class AcquireResult:
    acquired: bool
    existing: IdempotencyRecord | None = None


class TransactStore(Protocol):
    def acquire_idempotency(
        self, *, key: str, tool_name: str, args_sha256: str, now: float, ttl_seconds: int
    ) -> AcquireResult: ...

    def complete_idempotency(
        self, *, key: str, tool_name: str, receipt_json: str, now: float, ttl_seconds: int
    ) -> None: ...

    def release_idempotency(self, *, key: str, tool_name: str) -> None: ...

    def consume_confirm_token(
        self, *, token_digest: str, now: float, expires_at: float
    ) -> bool: ...

    def close(self) -> None: ...
