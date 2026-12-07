"""Typed Pydantic v2 envelopes and policy models for transactional MCP execution."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ErrorCode(StrEnum):
    IDEMPOTENCY_IN_FLIGHT = "IDEMPOTENCY_IN_FLIGHT"
    IDEMPOTENCY_PAYLOAD_MISMATCH = "IDEMPOTENCY_PAYLOAD_MISMATCH"
    INVALID_CONFIRM_TOKEN = "INVALID_CONFIRM_TOKEN"
    EXPIRED_CONFIRM_TOKEN = "EXPIRED_CONFIRM_TOKEN"
    CONSUMED_CONFIRM_TOKEN = "CONSUMED_CONFIRM_TOKEN"
    TOKEN_ARGUMENT_MISMATCH = "TOKEN_ARGUMENT_MISMATCH"
    STALE_RESOURCE_VERSION = "STALE_RESOURCE_VERSION"
    BLAST_RADIUS_EXCEEDED = "BLAST_RADIUS_EXCEEDED"
    CIRCUIT_BREAKER_OPEN = "CIRCUIT_BREAKER_OPEN"
    AUDIT_CHAIN_CORRUPTED = "AUDIT_CHAIN_CORRUPTED"


class _FrozenModel(BaseModel):
    model_config = ConfigDict(frozen=True)


class TransactPolicy(_FrozenModel):
    tier: Literal["standard", "critical"] = "standard"
    idempotent: bool = True
    two_phase: bool = False
    token_ttl_seconds: int = Field(default=120, ge=5, le=3600)
    max_units_per_window: int | None = Field(default=None, ge=1)
    window_seconds: int = Field(default=60, ge=1)


class FieldDiff(_FrozenModel):
    path: str
    before: Any
    after: Any


class PreviewDiff(_FrozenModel):
    resource_id: str
    resource_version: str
    affected_units: int = Field(default=1, ge=0)
    changes: tuple[FieldDiff, ...] = ()
    summary: str = ""


class PreviewRequired(_FrozenModel):
    status: Literal["PREVIEW_REQUIRED"] = "PREVIEW_REQUIRED"
    tool_name: str
    args_sha256: str
    diff: PreviewDiff
    confirm_token: str
    expires_at: datetime


class CommitReceipt(_FrozenModel):
    status: Literal["COMMITTED"] = "COMMITTED"
    tool_name: str
    idempotency_key: str | None = None
    args_sha256: str
    replayed: bool = False
    affected_units: int = Field(default=1, ge=0)
    audit_entry_hash: str | None = None
    result: Any


class TxRejected(_FrozenModel):
    status: Literal["REJECTED"] = "REJECTED"
    tool_name: str
    error_code: ErrorCode
    message: str
    retryable: bool = False
    details: dict[str, Any] = Field(default_factory=dict)


type TransactEnvelope = PreviewRequired | CommitReceipt | TxRejected
