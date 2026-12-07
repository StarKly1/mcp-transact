"""Unit tests for canonical payload hashing, typed envelopes, and domain errors."""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal

import pytest
from pydantic import ValidationError

from mcp_transact.core import errors as err
from mcp_transact.core import models as mdl
from mcp_transact.core.hashing import canonical_json, fingerprint_args


def test_canonical_json_key_ordering_and_numeric_normalization() -> None:
    a = {"aliquot_ids": ["ALQ-02", "ALQ-01"], "freezer_id": "FRZ-LN2-01", "meta": {"b": 2, "a": 1}}
    b = {"meta": {"a": 1, "b": 2}, "freezer_id": "FRZ-LN2-01", "aliquot_ids": ["ALQ-02", "ALQ-01"]}
    assert canonical_json(a) == canonical_json(b)
    expected = '{"concentration":1.25,"delta":0,"volume_ul":250}'
    assert canonical_json({"volume_ul": 250.0, "concentration": 1.25, "delta": -0.0}) == expected
    dec = {"volume_ul": Decimal("250.00"), "concentration": Decimal("1.250"), "delta": Decimal("0")}
    assert (
        canonical_json(dec)
        == canonical_json({"volume_ul": 250, "concentration": 1.25, "delta": 0})
        == expected
    )


def test_unicode_nfc_normalization_matches_decomposed_strings() -> None:
    composed = {"note": "Cryopreservation \u00e9chantillon -80\u00b0C"}
    decomposed = {"note": "Cryopreservation e\u0301chantillon -80\u00b0C"}
    assert composed["note"] != decomposed["note"]
    assert fingerprint_args(composed) == fingerprint_args(decomposed)


def test_fingerprint_strips_protocol_control_fields() -> None:
    phase1 = {"aliquot_ids": ["A1"], "reason": "expired", "idempotency_key": "k1", "actor_id": "t1"}
    phase2 = {"reason": "expired", "aliquot_ids": ["A1"], "confirm_token": "hmac-tok"}
    tampered = {"aliquot_ids": ["A1", "A2"], "reason": "expired", "confirm_token": "hmac-tok"}
    assert fingerprint_args(phase1) == fingerprint_args(phase2)
    assert fingerprint_args(phase1) != fingerprint_args(tampered)


def test_non_finite_numbers_and_non_string_keys_rejected() -> None:
    with pytest.raises(ValueError, match="Non-finite"):
        canonical_json({"ratio": float("nan")})
    with pytest.raises(ValueError, match="Non-finite"):
        canonical_json({"ratio": Decimal("Infinity")})
    with pytest.raises(TypeError, match="keys must be strings"):
        canonical_json({1: "invalid"})  # type: ignore[dict-item]


def test_envelopes_and_policy_validation() -> None:
    assert mdl.TransactPolicy(tier="critical", two_phase=True, max_units_per_window=5).idempotent
    with pytest.raises(ValidationError):
        mdl.TransactPolicy(token_ttl_seconds=1)
    diff = mdl.PreviewDiff(
        resource_id="batch:expired",
        resource_version="v4",
        affected_units=2,
        changes=(mdl.FieldDiff(path="status", before="ACTIVE", after="DISPOSED"),),
    )
    preview = mdl.PreviewRequired(
        tool_name="dispose_expired_aliquots",
        args_sha256="a" * 64,
        diff=diff,
        confirm_token="tok_123",
        expires_at=datetime(2026, 12, 7, 16, 0, tzinfo=UTC),
    )
    assert preview.status == "PREVIEW_REQUIRED" and preview.diff.affected_units == 2
    receipt = mdl.CommitReceipt(
        tool_name="record_thaw_cycle", args_sha256="b" * 64, replayed=True, result={"ok": True}
    )
    assert receipt.status == "COMMITTED" and receipt.replayed is True


def test_domain_errors_map_cleanly_to_tx_rejected_envelopes() -> None:
    rejected = err.TokenArgumentMismatch("Mismatch", details={"sha": "abc"}).to_envelope("dispose")
    assert rejected.error_code == mdl.ErrorCode.TOKEN_ARGUMENT_MISMATCH
    assert not rejected.retryable and rejected.details["sha"] == "abc"
    assert err.IdempotencyInFlightError("Busy").to_envelope("transfer").retryable is True
    assert err.StaleResourceVersion("Stale").to_envelope("tx").error_code == (
        mdl.ErrorCode.STALE_RESOURCE_VERSION
    )
    assert err.IdempotencyPayloadMismatch("Dup").to_envelope("tx").error_code == (
        mdl.ErrorCode.IDEMPOTENCY_PAYLOAD_MISMATCH
    )
