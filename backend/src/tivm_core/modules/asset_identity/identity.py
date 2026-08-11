"""Normalización explícita de identificadores observados de activos."""

import ipaddress
import re

from tivm_core.modules.asset_identity.models import AssetIdentifierType

_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class InvalidAssetIdentifier(ValueError):
    """El identificador no cumple el contrato de su tipo."""


def _normalized_dns(value: str, *, fqdn: bool) -> str:
    normalized = value.strip().lower()
    if normalized.endswith("."):
        normalized = normalized[:-1]
    if not normalized or len(normalized) > 253:
        raise InvalidAssetIdentifier("invalid DNS identifier")
    labels = normalized.split(".")
    if fqdn and len(labels) < 2:
        raise InvalidAssetIdentifier("FQDN must contain at least two labels")
    if any(not _DNS_LABEL.fullmatch(label) for label in labels):
        raise InvalidAssetIdentifier("invalid DNS identifier")
    return normalized


def normalize_identifier(identifier_type: AssetIdentifierType | str, raw_value: str) -> str:
    """Devuelve la representación canónica sin decidir identidad de activo."""
    try:
        parsed_type = AssetIdentifierType(identifier_type)
    except ValueError as exc:
        raise InvalidAssetIdentifier("unsupported identifier type") from exc
    if not isinstance(raw_value, str):
        raise InvalidAssetIdentifier("identifier value must be text")

    if parsed_type is AssetIdentifierType.IP_ADDRESS:
        try:
            return ipaddress.ip_address(raw_value.strip()).compressed.lower()
        except ValueError as exc:
            raise InvalidAssetIdentifier("invalid IP address") from exc
    if parsed_type is AssetIdentifierType.HOSTNAME:
        return _normalized_dns(raw_value, fqdn=False)
    if parsed_type is AssetIdentifierType.FQDN:
        return _normalized_dns(raw_value, fqdn=True)

    normalized = raw_value.strip()
    if not normalized or len(normalized) > 1024:
        raise InvalidAssetIdentifier("invalid source asset identifier")
    return normalized
