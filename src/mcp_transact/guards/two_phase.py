"""Two-phase dry-run preview and constant-time HMAC-SHA256 confirmation token guard."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from mcp_transact.core.errors import (
    ConsumedConfirmTokenError,
    ExpiredConfirmTokenError,
    InvalidConfirmTokenError,
    StaleResourceVersion,
    TokenArgumentMismatch,
)
from mcp_transact.core.hashing import fingerprint_args, sha256_hex
from mcp_transact.core.models import PreviewDiff, PreviewRequired
from mcp_transact.store.base import TransactStore


@dataclass(frozen=True, slots=True)
class VerifiedToken:
    tool_name: str
    actor_id: str
    args_sha256: str
    resource_version: str
    expires_at: int
    nonce: str


class TwoPhaseCommitGuard:
    """Binds Phase-1 dry-run diffs to single-use HMAC-SHA256 confirmation tokens."""

    def __init__(
        self,
        store: TransactStore,
        *,
        secret_key: bytes | str | None = None,
        default_ttl_seconds: int = 120,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if secret_key is None:
            self._secret = secrets.token_bytes(32)
        elif isinstance(secret_key, str):
            self._secret = secret_key.encode("utf-8")
        else:
            self._secret = secret_key
        self._store = store
        self._default_ttl = default_ttl_seconds
        self._clock = clock

    def _sign(self, payload: str) -> str:
        return hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    @staticmethod
    def _encode_field(value: str) -> str:
        return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii")

    @staticmethod
    def _decode_field(value: str) -> str:
        try:
            return base64.urlsafe_b64decode(value.encode("ascii")).decode("utf-8")
        except Exception as exc:
            raise InvalidConfirmTokenError("Malformed confirmation token encoding") from exc

    def issue_preview(
        self,
        *,
        tool_name: str,
        actor_id: str,
        args: Mapping[str, Any],
        diff: PreviewDiff,
        ttl_seconds: int | None = None,
    ) -> PreviewRequired:
        ttl = self._default_ttl if ttl_seconds is None else ttl_seconds
        args_sha256 = fingerprint_args(args)
        expires_unix = int(self._clock()) + ttl
        nonce = secrets.token_hex(8)
        payload = ":".join(
            [
                self._encode_field(tool_name),
                self._encode_field(actor_id),
                args_sha256,
                self._encode_field(diff.resource_version),
                str(expires_unix),
                nonce,
            ]
        )
        token = f"{payload}.{self._sign(payload)}"
        return PreviewRequired(
            tool_name=tool_name,
            args_sha256=args_sha256,
            diff=diff,
            confirm_token=token,
            expires_at=datetime.fromtimestamp(expires_unix, tz=UTC),
        )

    def _parse_and_verify_signature(self, token: str) -> VerifiedToken:
        parts = token.rsplit(".", 1)
        if len(parts) != 2:
            raise InvalidConfirmTokenError("Confirmation token missing HMAC signature")
        payload, sig = parts
        if not hmac.compare_digest(self._sign(payload), sig):
            raise InvalidConfirmTokenError("Confirmation token HMAC signature invalid")
        fields = payload.split(":")
        if len(fields) != 6:
            raise InvalidConfirmTokenError("Confirmation token payload malformed")
        try:
            expires_at = int(fields[4])
        except ValueError as exc:
            raise InvalidConfirmTokenError("Confirmation token expiry malformed") from exc
        return VerifiedToken(
            tool_name=self._decode_field(fields[0]),
            actor_id=self._decode_field(fields[1]),
            args_sha256=fields[2],
            resource_version=self._decode_field(fields[3]),
            expires_at=expires_at,
            nonce=fields[5],
        )

    def verify_and_consume(
        self,
        *,
        token: str,
        tool_name: str,
        actor_id: str,
        args: Mapping[str, Any],
        current_resource_version: str,
    ) -> VerifiedToken:
        parsed = self._parse_and_verify_signature(token)
        now = self._clock()
        if parsed.tool_name != tool_name or parsed.actor_id != actor_id:
            raise InvalidConfirmTokenError(
                "Confirmation token bound to a different tool or actor",
                details={"expected_tool": parsed.tool_name, "actual_tool": tool_name},
            )
        if now > parsed.expires_at:
            raise ExpiredConfirmTokenError(
                "Confirmation token has expired; request a fresh preview",
                details={"expires_at": parsed.expires_at},
            )
        actual_sha = fingerprint_args(args)
        if not hmac.compare_digest(parsed.args_sha256, actual_sha):
            raise TokenArgumentMismatch(
                "Phase-2 arguments do not match Phase-1 previewed payload",
                details={"expected_sha256": parsed.args_sha256, "actual_sha256": actual_sha},
            )
        if parsed.resource_version != current_resource_version:
            raise StaleResourceVersion(
                "Resource modified between Phase-1 preview and Phase-2 commit",
                details={
                    "preview_version": parsed.resource_version,
                    "current_version": current_resource_version,
                },
            )
        if not self._store.consume_confirm_token(
            token_digest=sha256_hex(token), now=now, expires_at=float(parsed.expires_at)
        ):
            raise ConsumedConfirmTokenError("Confirmation token has already been used")
        return parsed
