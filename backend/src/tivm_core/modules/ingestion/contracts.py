"""Contrato normalizado interno v1, independiente de parsers y del tenant."""

from datetime import datetime
from enum import StrEnum
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class PresenceState(StrEnum):
    PRESENT = "PRESENT"
    PRESENT_EMPTY = "PRESENT_EMPTY"
    ABSENT = "ABSENT"
    UNKNOWN = "UNKNOWN"
    UNSUPPORTED = "UNSUPPORTED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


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


class DescriptionPolicy(StrEnum):
    EMPTY = "EMPTY"
    SANITIZED_INLINE = "SANITIZED_INLINE"
    SANITIZED_TRUNCATED = "SANITIZED_TRUNCATED"
    ARTIFACT_ONLY = "ARTIFACT_ONLY"


class SolutionTypeCandidate(StrEnum):
    VENDOR_FIX = "VendorFix"
    MITIGATION = "Mitigation"
    WORKAROUND = "Workaround"
    WILL_NOT_FIX = "WillNotFix"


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


class ScannerSeverityRaw(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    threat: FieldPresence = Field(default_factory=lambda: FieldPresence(state=PresenceState.ABSENT))
    severity: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    original_threat: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    original_severity: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )


class ScannerMetadataV2(BaseModel):
    """Metadata acotada del reporte; no admite payload libre del scanner."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    report_id: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    task_id: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    task_name: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    report_format: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    gmp_version: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    scan_run_status: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    scan_nvt_version: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    qod_threshold: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    hosts_count_reported: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    result_count_full: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    result_count_filtered: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    vulns_count_reported: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    source_reference_count: int = Field(default=0, ge=0, le=512)
    promoted_reference_count: int = Field(default=0, ge=0, le=128)
    omitted_reference_count: int = Field(default=0, ge=0, le=512)
    reference_type_counts: dict[str, int] = Field(default_factory=dict)
    detection_detail_count: int = Field(default=0, ge=0, le=256)
    description_character_count: int = Field(default=0, ge=0)


class DetectionDetailV2(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=128)
    value_sanitized: FieldPresence = Field(
        default_factory=lambda: FieldPresence(state=PresenceState.ABSENT)
    )
    source: FieldPresence = Field(default_factory=lambda: FieldPresence(state=PresenceState.ABSENT))


class EvidenceSensitivityFlagsV2(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    credentials: bool = False
    command_output: bool = False
    long_banner_or_raw_response: bool = False
    internal_url: bool = False
    internal_path: bool = False
    long_description: bool = False
    redaction_applied: bool = False
    sanitizer_version: str = Field(default="1.0.0", min_length=1, max_length=32)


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


class AffectedResourceContextV2(BaseModel):
    """Contexto web no reversible; nunca conserva URL, path, query o credenciales."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["WEB_RESOURCE_SET_SHA256"] = "WEB_RESOURCE_SET_SHA256"
    normalization_version: Literal[1] = 1
    fingerprint_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    resource_count: int = Field(ge=1)


class SourceIdentityContextV2(BaseModel):
    """Extensión cerrada de identidad definida por un contrato de fuente."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["SOURCE_REFERENCE_SET"] = "SOURCE_REFERENCE_SET"
    policy_key: str = Field(pattern=r"^[A-Z][A-Z0-9_]{0,99}$")
    normalization_version: Literal[1] = 1
    references: tuple[ExternalReference, ...] = Field(default=(), max_length=8)
    evidence_aggregation: Literal["WITHIN_FINDING", "HISTORICAL_OCCURRENCES"] = "WITHIN_FINDING"


class NormalizedRecordV2(NormalizedRecordV1):
    """Contrato aditivo para scanners reales; V1 conserva su semántica y fingerprint."""

    schema_version: Literal[2] = 2
    normalized_contract_version: Literal[2] = 2
    plugin_family: FieldPresence = Field(default_factory=absent)
    scanner_severity_raw: ScannerSeverityRaw = Field(default_factory=ScannerSeverityRaw)
    cvss_base_score: FieldPresence = Field(default_factory=absent)
    cvss_vector: FieldPresence = Field(default_factory=absent)
    cvss_version: FieldPresence = Field(default_factory=absent)
    cvss_source: FieldPresence = Field(default_factory=absent)
    qod_value: FieldPresence = Field(default_factory=absent)
    qod_type: FieldPresence = Field(default_factory=absent)
    solution: FieldPresence = Field(default_factory=absent)
    solution_type: FieldPresence = Field(default_factory=absent)
    scanner_metadata: ScannerMetadataV2 = Field(default_factory=ScannerMetadataV2)
    detection_details: tuple[DetectionDetailV2, ...] = ()
    evidence_summary_sanitized: FieldPresence = Field(default_factory=absent)
    evidence_locator: dict[str, object] = Field(default_factory=dict)
    evidence_sensitivity_flags: EvidenceSensitivityFlagsV2 = Field(
        default_factory=EvidenceSensitivityFlagsV2
    )
    affected_resource_context: AffectedResourceContextV2 | None = None
    source_identity_context: SourceIdentityContextV2 | None = None
    description_policy: DescriptionPolicy
    source_observed_at: FieldPresence = Field(default_factory=absent)
    source_creation_time: FieldPresence = Field(default_factory=absent)
    source_modification_time: FieldPresence = Field(default_factory=absent)


DatetimePresenceValue = datetime
