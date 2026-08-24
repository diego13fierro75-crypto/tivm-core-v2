"""Saneamiento conservador de evidencia libre antes de construir staging V2."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from ipaddress import ip_address
from urllib.parse import urlsplit

from tivm_core.modules.ingestion.contracts import (
    DescriptionPolicy,
    EvidenceSensitivityFlagsV2,
)

INLINE_LIMIT = 4_096
ARTIFACT_ONLY_LIMIT = 16_384
DETAIL_LIMIT = 512

_CREDENTIAL = re.compile(
    r"(?i)\b(?:password|passwd|pwd|username|user\s*name|credential|login|secret|token|"
    r"api[_ -]?key)\b"
)
_COMMAND = re.compile(
    r"(?i)(?:\bcommand(?:\s+output)?\b|\bshell\s+output\b|\bstdout\b|\bstderr\b|"
    r"^[ \t]*(?:[$#>]|powershell>|cmd(?:\.exe)?>)\s+)"
)
_BANNER = re.compile(
    r"(?i)(?:\b(?:raw\s+response|response\s+body|server\s+banner|service\s+banner)\b|"
    r"^(?:HTTP/\d(?:\.\d)?|SSH-\d|220[- ]|SMTP|FTP))"
)
_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"']+")
_WINDOWS_PATH = re.compile(r"(?i)(?:[a-z]:\\|\\\\)[^\s<>\"']+")
_UNIX_PATH = re.compile(r"(?<![\w:])/(?:etc|home|root|var|opt|srv|usr|tmp|mnt)/[^\s<>\"']*")


@dataclass(frozen=True, slots=True)
class SanitizedText:
    value: str
    flags: EvidenceSensitivityFlagsV2
    policy: DescriptionPolicy
    original_character_count: int
    affected_resource_fingerprint: bytes | None = None
    affected_resource_count: int = 0


def _url_is_sensitive(value: str) -> bool:
    try:
        parsed = urlsplit(value)
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            return True
        if not parsed.hostname:
            return True
        try:
            address = ip_address(parsed.hostname)
        except ValueError:
            hostname = parsed.hostname.rstrip(".").lower()
            return hostname == "localhost" or hostname.endswith((".local", ".internal", ".lan"))
        return (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or address.is_unspecified
        )
    except ValueError:
        return True


def _canonical_sensitive_url(value: str) -> str | None:
    """Canoniza un recurso afectado sin conservar query, fragmento ni credenciales."""
    candidate = value.rstrip(".,;)]}")
    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        if not hostname:
            return None
        scheme = parsed.scheme.lower()
        normalized_host = hostname.rstrip(".").lower()
        if ":" in normalized_host:
            normalized_host = f"[{normalized_host}]"
        port = parsed.port
    except ValueError:
        return None
    if port == {"http": 80, "https": 443, "ftp": 21}.get(scheme):
        port = None
    authority = normalized_host if port is None else f"{normalized_host}:{port}"
    path = parsed.path or "/"
    path = re.sub(r"%[0-9a-fA-F]{2}", lambda match: match.group().upper(), path)
    return f"{scheme}://{authority}{path}"


def _resource_set_fingerprint(resources: set[str]) -> bytes | None:
    if not resources:
        return None
    individual = sorted(
        hashlib.sha256(f"tivm:affected-web-resource:v1\0{resource}".encode()).hexdigest()
        for resource in resources
    )
    material = "tivm:affected-web-resource-set:v1\0" + "\0".join(individual)
    return hashlib.sha256(material.encode()).digest()


def _redact_lines(value: str) -> tuple[str, dict[str, bool], bytes | None, int]:
    detected = {
        "credentials": False,
        "command_output": False,
        "long_banner_or_raw_response": False,
        "internal_url": False,
        "internal_path": False,
    }
    output: list[str] = []
    affected_resources: set[str] = set()
    sensitive_block: str | None = None
    for line in value.splitlines():
        sensitive_urls = [
            match for match in _URL.finditer(line) if _url_is_sensitive(match.group())
        ]
        for match in sensitive_urls:
            canonical = _canonical_sensitive_url(match.group())
            if canonical is not None:
                affected_resources.add(canonical)
        if sensitive_block is not None:
            if not line.strip():
                sensitive_block = None
                output.append("")
            else:
                detected["credentials"] |= _CREDENTIAL.search(line) is not None
                detected["command_output"] |= _COMMAND.search(line) is not None
                detected["long_banner_or_raw_response"] |= (
                    _BANNER.search(line) is not None or len(line) > DETAIL_LIMIT
                )
            continue
        if _CREDENTIAL.search(line):
            detected["credentials"] = True
            output.append("[REDACTED_CREDENTIAL_EVIDENCE]")
            sensitive_block = "credentials"
            continue
        if _COMMAND.search(line):
            detected["command_output"] = True
            output.append("[REDACTED_COMMAND_OUTPUT]")
            sensitive_block = "command_output"
            continue
        if _BANNER.search(line) or len(line) > DETAIL_LIMIT:
            detected["long_banner_or_raw_response"] = True
            output.append("[REDACTED_BANNER_OR_RAW_RESPONSE]")
            sensitive_block = "banner_or_raw_response"
            continue
        if sensitive_urls:
            detected["internal_url"] = True
            for match in reversed(sensitive_urls):
                line = line[: match.start()] + "[REDACTED_URL]" + line[match.end() :]
        if _WINDOWS_PATH.search(line) or _UNIX_PATH.search(line):
            detected["internal_path"] = True
            line = _WINDOWS_PATH.sub("[REDACTED_PATH]", line)
            line = _UNIX_PATH.sub("[REDACTED_PATH]", line)
        output.append(line)
    return (
        "\n".join(output).strip(),
        detected,
        _resource_set_fingerprint(affected_resources),
        len(affected_resources),
    )


def sanitize_description(value: str | None) -> SanitizedText:
    raw = value or ""
    count = len(raw)
    if not raw.strip():
        return SanitizedText(
            "",
            EvidenceSensitivityFlagsV2(),
            DescriptionPolicy.EMPTY,
            count,
        )
    sanitized, detected, resource_fingerprint, resource_count = _redact_lines(raw)
    long_description = count > INLINE_LIMIT
    redacted = any(detected.values()) or sanitized != raw.strip()
    flags = EvidenceSensitivityFlagsV2(
        **detected,
        long_description=long_description,
        redaction_applied=redacted or long_description,
    )
    if count > ARTIFACT_ONLY_LIMIT:
        return SanitizedText(
            "",
            flags,
            DescriptionPolicy.ARTIFACT_ONLY,
            count,
            resource_fingerprint,
            resource_count,
        )
    if count > INLINE_LIMIT:
        if len(sanitized) > INLINE_LIMIT:
            sanitized = sanitized[: INLINE_LIMIT - 1].rstrip() + "…"
        return SanitizedText(
            sanitized,
            flags,
            DescriptionPolicy.SANITIZED_TRUNCATED,
            count,
            resource_fingerprint,
            resource_count,
        )
    return SanitizedText(
        sanitized,
        flags,
        DescriptionPolicy.SANITIZED_INLINE,
        count,
        resource_fingerprint,
        resource_count,
    )


def sanitize_bounded_text(value: str | None, *, limit: int = DETAIL_LIMIT) -> str:
    """Sanea solución o detalle y devuelve solo texto acotado apto para JSONB interno."""
    if not value:
        return ""
    sanitized, _, _, _ = _redact_lines(value)
    if len(sanitized) > limit:
        return sanitized[: limit - 1].rstrip() + "…"
    return sanitized


def merge_sensitivity_flags(
    *items: EvidenceSensitivityFlagsV2,
) -> EvidenceSensitivityFlagsV2:
    return EvidenceSensitivityFlagsV2(
        credentials=any(item.credentials for item in items),
        command_output=any(item.command_output for item in items),
        long_banner_or_raw_response=any(item.long_banner_or_raw_response for item in items),
        internal_url=any(item.internal_url for item in items),
        internal_path=any(item.internal_path for item in items),
        long_description=any(item.long_description for item in items),
        redaction_applied=any(item.redaction_applied for item in items),
    )
