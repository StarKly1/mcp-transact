"""Unit tests for TwoPhaseCommitGuard (dry-run diff, HMAC binding, TOCTOU, single-use)."""

from __future__ import annotations

import pytest

from mcp_transact.core.errors import (
    ConsumedConfirmTokenError,
    ExpiredConfirmTokenError,
    InvalidConfirmTokenError,
    StaleResourceVersion,
    TokenArgumentMismatch,
)
from mcp_transact.core.models import FieldDiff, PreviewDiff
from mcp_transact.guards.two_phase import TwoPhaseCommitGuard
from mcp_transact.store.sqlite import SQLiteTransactStore


def _sample_diff(version: str = "v1") -> PreviewDiff:
    return PreviewDiff(
        resource_id="batch:expired",
        resource_version=version,
        affected_units=1,
        changes=(FieldDiff(path="status", before="ACTIVE", after="DISPOSED"),),
        summary="Dispose 1 expired aliquot",
    )


def test_valid_two_phase_commit_and_single_use_replay_block() -> None:
    store = SQLiteTransactStore()
    guard = TwoPhaseCommitGuard(store, secret_key="biobank-hmac-secret", clock=lambda: 10_000.0)
    args = {"aliquot_ids": ["ALQ-01"], "reason": "expired"}

    preview = guard.issue_preview(
        tool_name="dispose_expired_aliquots", actor_id="tech-1", args=args, diff=_sample_diff("v3")
    )
    assert preview.status == "PREVIEW_REQUIRED"

    verified = guard.verify_and_consume(
        token=preview.confirm_token,
        tool_name="dispose_expired_aliquots",
        actor_id="tech-1",
        args={
            "reason": "expired",
            "aliquot_ids": ["ALQ-01"],
            "confirm_token": preview.confirm_token,
        },
        current_resource_version="v3",
    )
    assert verified.resource_version == "v3"

    with pytest.raises(ConsumedConfirmTokenError):
        guard.verify_and_consume(
            token=preview.confirm_token,
            tool_name="dispose_expired_aliquots",
            actor_id="tech-1",
            args=args,
            current_resource_version="v3",
        )
    store.close()


def test_bait_and_switch_parameter_tampering_rejected() -> None:
    store = SQLiteTransactStore()
    guard = TwoPhaseCommitGuard(store, secret_key="biobank-hmac-secret", clock=lambda: 10_000.0)
    preview = guard.issue_preview(
        tool_name="dispose_expired_aliquots",
        actor_id="tech-1",
        args={"aliquot_ids": ["ALQ-01"]},
        diff=_sample_diff("v1"),
    )
    with pytest.raises(TokenArgumentMismatch):
        guard.verify_and_consume(
            token=preview.confirm_token,
            tool_name="dispose_expired_aliquots",
            actor_id="tech-1",
            args={"aliquot_ids": [f"ALQ-{i:02d}" for i in range(1, 21)]},
            current_resource_version="v1",
        )
    store.close()


def test_toctou_stale_resource_version_rejected() -> None:
    store = SQLiteTransactStore()
    guard = TwoPhaseCommitGuard(store, secret_key="biobank-hmac-secret", clock=lambda: 10_000.0)
    args = {"aliquot_ids": ["ALQ-01"]}
    preview = guard.issue_preview(
        tool_name="dispose_expired_aliquots", actor_id="tech-1", args=args, diff=_sample_diff("v1")
    )
    with pytest.raises(StaleResourceVersion):
        guard.verify_and_consume(
            token=preview.confirm_token,
            tool_name="dispose_expired_aliquots",
            actor_id="tech-1",
            args=args,
            current_resource_version="v2",
        )
    store.close()


def test_expired_forged_and_cross_actor_tokens_rejected() -> None:
    now = 10_000.0
    store = SQLiteTransactStore()
    guard = TwoPhaseCommitGuard(store, secret_key="biobank-hmac-secret", clock=lambda: now)
    args = {"aliquot_ids": ["ALQ-01"]}
    preview = guard.issue_preview(
        tool_name="dispose_expired_aliquots",
        actor_id="tech-1",
        args=args,
        diff=_sample_diff("v1"),
        ttl_seconds=60,
    )

    with pytest.raises(InvalidConfirmTokenError):
        guard.verify_and_consume(
            token=preview.confirm_token[:-4] + "0000",
            tool_name="dispose_expired_aliquots",
            actor_id="tech-1",
            args=args,
            current_resource_version="v1",
        )

    with pytest.raises(InvalidConfirmTokenError):
        guard.verify_and_consume(
            token=preview.confirm_token,
            tool_name="dispose_expired_aliquots",
            actor_id="tech-2",
            args=args,
            current_resource_version="v1",
        )

    now = 10_061.0
    with pytest.raises(ExpiredConfirmTokenError):
        guard.verify_and_consume(
            token=preview.confirm_token,
            tool_name="dispose_expired_aliquots",
            actor_id="tech-1",
            args=args,
            current_resource_version="v1",
        )
    store.close()
