"""Contrato normalizado interno v1, independiente de parsers y del tenant."""

from datetime import datetime
from enum import StrEnum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class PresenceState(StrEnum):
    PRESENT = "PRESENT"
    PRESENT_EMPTY = "PRESENT_EMPTY"
    ABSENT = "ABSENT"
    UNKNOWN = "UNKNOWN"
    UNSUPPORTED = "UNSUPPORTED"


class FieldPresence(BaseModel):
    """Distingue valor, vacío, ausencia, desconocido y limitación del contrato."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    state: PresenceState
    value: object | None = None

    @model_validator(mode="after")
    def validate_state_and_value(self) -> Self:
        if self.state == PresenceState.PRESENT and self.value is None:
            raise ValueError("PRESENT requires a non-null value")
        if self.state != PresenceState.PRESENT and self.value is not None:
            raise ValueError("value is only permitted for PRESENT")
        return self


class FindingTypeCandidate(StrEnum):
    ACTIONABLE = "ACTIONABLE"
    INFORMATIONAL = "INFORMATIONAL"


class TechnicalSeverityCandidate(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ObservedAssetIdentifier(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    identifier_type: str = Field(min_length=1, max_length=64)
    value: FieldPresence


class ExternalReference(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    identifier_type: str = Field(min_length=1, max_length=32)
    namespace: str | None = Field(default=None, max_length=128)
    value: str = Field(min_length=1, max_length=500)


class ServiceContext(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    port: FieldPresence = Field(default_factory=lambda: FieldPresence(state=PresenceState.ABSENT))
    protocol: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    service: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )


def absent() -> FieldPresence:
    return FieldPresence(state=PresenceState.ABSENT)


class NormalizedRecordV1(BaseModel):
    """Envelope construido por un futuro parser; nunca contiene tenant como autoridad."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_system: str = Field(min_length=1, max_length=64)
    source_namespace: str = Field(min_length=1, max_length=128)
    source_record_id: FieldPresence = Field(default_factory=absent)
    source_occurrence_id: FieldPresence = Field(default_factory=absent)
    source_asset_id: FieldPresence = Field(default_factory=absent)
    observed_asset_identifiers: tuple[ObservedAssetIdentifier, ...] = ()
    observed_at: FieldPresence = Field(default_factory=absent)
    source_first_seen_at: FieldPresence = Field(default_factory=absent)
    source_last_seen_at: FieldPresence = Field(default_factory=absent)
    plugin_namespace: FieldPresence = Field(default_factory=absent)
    plugin_id: FieldPresence = Field(default_factory=absent)
    plugin_name: FieldPresence = Field(default_factory=absent)
    reported_title: FieldPresence = Field(default_factory=absent)
    reported_severity: FieldPresence = Field(default_factory=absent)
    normalized_technical_severity_candidate: TechnicalSeverityCandidate | None = None
    finding_type_candidate: FindingTypeCandidate | None = None
    references: tuple[ExternalReference, ...] = ()
    service_context: ServiceContext = Field(default_factory=ServiceContext)
    evidence_payload: FieldPresence = Field(default_factory=absent)
    evidence_reference: FieldPresence = Field(default_factory=absent)
    evidence_sha256: bytes | str
    raw_locator: dict[str, object]
    parser_key: str = Field(min_length=1, max_length=128)
    parser_version: str = Field(min_length=1, max_length=64)
    mapping_version: int = Field(ge=1)
    normalized_contract_version: int = Field(ge=1)


DatetimePresenceValue = datetime
