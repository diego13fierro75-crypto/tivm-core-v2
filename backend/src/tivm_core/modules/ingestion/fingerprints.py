"""Fingerprints estables de comandos y registros, sin conservar payloads completos."""

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from uuid import UUID


def _json_default(value: object) -> object:
    if isinstance(value, (UUID, date, datetime, Decimal, Enum)):
        return str(value)
    raise TypeError(f"unsupported fingerprint value: {type(value).__name__}")


def canonical_json_bytes(value: Mapping[str, object] | Sequence[object]) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=_json_default,
    ).encode("utf-8")


def fingerprint_payload(value: Mapping[str, object] | Sequence[object]) -> bytes:
    return hashlib.sha256(canonical_json_bytes(value)).digest()


def require_sha256(value: bytes, *, field_name: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError(f"{field_name} must contain exactly 32 bytes")
    return value
