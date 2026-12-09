"""Typed transactional domain exceptions mapped to structured MCP envelopes."""

from __future__ import annotations

from typing import Any

from mcp_transact.core.models import ErrorCode, TxRejected


class TransactError(Exception):
    error_code: ErrorCode
    retryable: bool = False

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details: dict[str, Any] = details or {}

    def to_envelope(self, tool_name: str) -> TxRejected:
        return TxRejected(
            tool_name=tool_name,
            error_code=self.error_code,
            message=self.message,
            retryable=self.retryable,
            details=self.details,
        )


class IdempotencyInFlightError(TransactError):
    error_code = ErrorCode.IDEMPOTENCY_IN_FLIGHT
    retryable = True


class IdempotencyPayloadMismatch(TransactError):
    error_code = ErrorCode.IDEMPOTENCY_PAYLOAD_MISMATCH


class InvalidConfirmTokenError(TransactError):
    error_code = ErrorCode.INVALID_CONFIRM_TOKEN


class ExpiredConfirmTokenError(TransactError):
    error_code = ErrorCode.EXPIRED_CONFIRM_TOKEN


class ConsumedConfirmTokenError(TransactError):
    error_code = ErrorCode.CONSUMED_CONFIRM_TOKEN


class TokenArgumentMismatch(TransactError):
    error_code = ErrorCode.TOKEN_ARGUMENT_MISMATCH


class StaleResourceVersion(TransactError):
    error_code = ErrorCode.STALE_RESOURCE_VERSION


class BlastRadiusExceededError(TransactError):
    error_code = ErrorCode.BLAST_RADIUS_EXCEEDED


class CircuitBreakerOpenError(TransactError):
    error_code = ErrorCode.CIRCUIT_BREAKER_OPEN


class AuditChainCorruptedError(TransactError):
    error_code = ErrorCode.AUDIT_CHAIN_CORRUPTED
