"""Canonical payload fingerprinting and deterministic SHA-256 hashing."""

from __future__ import annotations

import hashlib
import json
import math
import unicodedata
from collections.abc import Mapping, Sequence
from decimal import Decimal
from enum import Enum
from typing import Any, cast

from pydantic import BaseModel

PROTOCOL_CONTROL_FIELDS: frozenset[str] = frozenset(
    {"confirm_token", "idempotency_key", "actor_id", "session_id"}
)
type CanonicalValue = (
    bool | int | Decimal | str | list[CanonicalValue] | dict[str, CanonicalValue] | None
)


def strip_protocol_fields(
    payload: Mapping[str, Any], *, extra_excluded: frozenset[str] = frozenset()
) -> dict[str, Any]:
    excluded = PROTOCOL_CONTROL_FIELDS | extra_excluded
    return {k: v for k, v in payload.items() if k not in excluded}


def _format_decimal(value: Decimal) -> str:
    if not value.is_finite():
        raise ValueError(f"Non-finite numeric value: {value!r}")
    normalized = value.normalize()
    if normalized == 0:
        return "0"
    exp = normalized.as_tuple().exponent
    if isinstance(exp, int) and exp >= 0:
        return str(int(normalized))
    text = format(normalized, "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


def _normalize_value(value: Any) -> CanonicalValue:
    if value is None or isinstance(value, (bool, int, Decimal)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float: {value!r}")
        return 0 if value == 0.0 else Decimal(str(value))
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, Enum):
        return _normalize_value(value.value)
    if isinstance(value, BaseModel):
        return _normalize_value(value.model_dump(mode="python"))
    if isinstance(value, Mapping):
        items: list[tuple[str, CanonicalValue]] = []
        for raw_key, raw_val in cast(Mapping[object, Any], value).items():
            if not isinstance(raw_key, str):
                raise TypeError(
                    f"Canonical JSON keys must be strings, got {type(raw_key).__name__}"
                )
            items.append((unicodedata.normalize("NFC", raw_key), _normalize_value(raw_val)))
        items.sort(key=lambda pair: pair[0].encode("utf-16-be"))
        return dict(items)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [_normalize_value(item) for item in cast(Sequence[Any], value)]
    raise TypeError(f"Unsupported canonical JSON type: {type(value).__name__}")


def _encode_canonical(value: CanonicalValue) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, Decimal):
        return _format_decimal(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, list):
        return "[" + ",".join(_encode_canonical(item) for item in value) + "]"
    sep = (",", ":")
    members = [
        f"{json.dumps(k, ensure_ascii=False, separators=sep)}:{_encode_canonical(v)}"
        for k, v in value.items()
    ]
    return "{" + ",".join(members) + "}"


def canonical_json(value: Any) -> str:
    return _encode_canonical(_normalize_value(value))


def sha256_hex(data: str | bytes) -> str:
    return hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else data).hexdigest()


def fingerprint_args(
    args: Mapping[str, Any], *, extra_excluded: frozenset[str] = frozenset()
) -> str:
    return sha256_hex(canonical_json(strip_protocol_fields(args, extra_excluded=extra_excluded)))
