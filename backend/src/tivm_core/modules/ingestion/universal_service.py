"""Frontera tipada cerrada para CanonicalSecurityObservationV1."""

from __future__ import annotations

import json
import re
from hashlib import sha256
from ipaddress import ip_address
from typing import Annotated, Literal
from uuid import UUID

import sqlalchemy as sa
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.iam.tenant_context import get_tenant_context, set_tenant_context
from tivm_core.modules.ingestion.states import (
    UNIVERSAL_PROCESSABILITY_BASIS_CODES,
    UniversalIssueCode,
)
from tivm_core.modules.ingestion.universal_contract import (
    INLINE_EVIDENCE_MAX_BYTES,
    PRIVATE_EVIDENCE_MAX_BYTES,
    SEMANTIC_DEFINITION_MAX_BYTES,
    IdentityStrength,
    PresenceState,
    canonical_envelope,
    canonical_json_bytes,
    require_canonical_set,
)

CLASSIFICATION_NOT_EVALUATED_BYTES = (
    b'{"domain":"TIVM/CLASSIFICATION_RESULT_MANIFEST",'
    b'"evaluation_result":"NOT_EVALUATED","result_contract_version":1}'
)
CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]+$")
HASH_PATTERN = r"^[0-9a-f]{64}$"


def _utf8_length(value: str) -> int:
    return len(value.encode("utf-8", errors="strict"))


class StrictFrozenModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


class TextFieldValueV1(StrictFrozenModel):
    state: PresenceState
    value: StrictStr | None = None

    @model_validator(mode="after")
    def shape(self) -> TextFieldValueV1:
        if (self.state is PresenceState.PRESENT) != (self.value is not None):
            raise ValueError("presence state/value mismatch")
        if self.value is not None and _utf8_length(self.value) > 16_384:
            raise ValueError("semantic text exceeds 16,384 UTF-8 bytes")
        return self


class IntegerFieldValueV1(StrictFrozenModel):
    state: PresenceState
    value: StrictInt | None = None

    @model_validator(mode="after")
    def shape(self) -> IntegerFieldValueV1:
        if (self.state is PresenceState.PRESENT) != (self.value is not None):
            raise ValueError("presence state/value mismatch")
        return self


class BooleanFieldValueV1(StrictFrozenModel):
    state: PresenceState
    value: StrictBool | None = None

    @model_validator(mode="after")
    def shape(self) -> BooleanFieldValueV1:
        if (self.state is PresenceState.PRESENT) != (self.value is not None):
            raise ValueError("presence state/value mismatch")
        return self


class PortFieldValueV1(IntegerFieldValueV1):
    @model_validator(mode="after")
    def port_range(self) -> PortFieldValueV1:
        if self.value is not None and not 0 <= self.value <= 65_535:
            raise ValueError("port is outside its uint16 contract")
        return self


class HashFieldValueV1(StrictFrozenModel):
    state: PresenceState
    value: Annotated[StrictStr, Field(pattern=HASH_PATTERN)] | None = None

    @model_validator(mode="after")
    def shape(self) -> HashFieldValueV1:
        if (self.state is PresenceState.PRESENT) != (self.value is not None):
            raise ValueError("presence state/value mismatch")
        return self


class CanonicalEvidencePayloadV1(StrictFrozenModel):
    """Schema inline cerrado del descriptor Qualys candidato V1."""

    text: StrictStr


class EvidencePayloadFieldValueV1(StrictFrozenModel):
    state: PresenceState
    value: CanonicalEvidencePayloadV1 | None = None

    @model_validator(mode="after")
    def shape(self) -> EvidencePayloadFieldValueV1:
        if (self.state is PresenceState.PRESENT) != (self.value is not None):
            raise ValueError("presence state/value mismatch")
        return self


class CveCollectionFieldValueV1(StrictFrozenModel):
    state: PresenceState
    value: tuple[StrictStr, ...] | None = None

    @field_validator("value", mode="before")
    @classmethod
    def normalize(cls, value: object) -> object:
        if value is None:
            return None
        if not isinstance(value, (tuple, list)) or any(not isinstance(item, str) for item in value):
            raise ValueError("CVE collection must contain strings")
        normalized = tuple(sorted({item.upper() for item in value}, key=lambda item: item.encode()))
        if len(normalized) > 64:
            raise ValueError("CVE collection exceeds 64 entries")
        if any(CVE_PATTERN.fullmatch(item) is None for item in normalized):
            raise ValueError("CVE collection contains an invalid identifier")
        return normalized

    @model_validator(mode="after")
    def shape(self) -> CveCollectionFieldValueV1:
        if self.state is PresenceState.PRESENT:
            if not self.value:
                raise ValueError("PRESENT CVE collection cannot be empty")
        elif self.value is not None:
            raise ValueError("non-PRESENT CVE collection forbids a value")
        return self


class ReportedSeverityFieldValueV1(StrictFrozenModel):
    state: PresenceState
    value: StrictStr | None = None

    @field_validator("value", mode="before")
    @classmethod
    def normalize(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("reported severity must be a Qualys token 1..5")
        if isinstance(value, int):
            value = str(value)
        if value is not None and (
            not isinstance(value, str) or value not in {"1", "2", "3", "4", "5"}
        ):
            raise ValueError("reported severity must be a Qualys token 1..5")
        return value

    @model_validator(mode="after")
    def shape(self) -> ReportedSeverityFieldValueV1:
        if (self.state is PresenceState.PRESENT) != (self.value is not None):
            raise ValueError("presence state/value mismatch")
        return self


class TechnicalSeverityFieldValueV1(StrictFrozenModel):
    state: PresenceState
    value: Literal["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None

    @model_validator(mode="after")
    def shape(self) -> TechnicalSeverityFieldValueV1:
        if (self.state is PresenceState.PRESENT) != (self.value is not None):
            raise ValueError("presence state/value mismatch")
        return self


class CanonicalSchemaV1(StrictFrozenModel):
    name: Literal["CanonicalSecurityObservationV1"]
    version: Literal[1]
    canonicalization: Literal["TIVM_CANONICAL_JSON_V1"]


class CanonicalTenantScopeV1(StrictFrozenModel):
    tenant_id: UUID


class CanonicalSourceContractV1(StrictFrozenModel):
    family: Literal["QUALYS_SCAN_REPORT_CSV"]
    version: Literal[1]
    descriptor_sha256: Annotated[StrictStr, Field(pattern=HASH_PATTERN)]


class CanonicalParserV1(StrictFrozenModel):
    key: Literal["qualys-scan-report-csv"]
    version: Literal["1.0.0"]


class CanonicalMappingV1(StrictFrozenModel):
    key: Literal["QUALYS_SCAN_REPORT_CSV_V1"]
    version: Literal[1]
    descriptor_sha256: Annotated[StrictStr, Field(pattern=HASH_PATTERN)]


class CanonicalProvenanceV1(StrictFrozenModel):
    source_tool_key: Literal["QUALYS"]
    source_tool_version: TextFieldValueV1
    source_contract: CanonicalSourceContractV1
    source_instance_id: UUID
    source_namespace: StrictStr
    parser: CanonicalParserV1
    mapping: CanonicalMappingV1
    normalized_schema_version: Literal[1]
    definition_authority_registry_version: Literal[1]

    @field_validator("source_namespace")
    @classmethod
    def namespace_bytes(cls, value: str) -> str:
        if not 1 <= _utf8_length(value) <= 128:
            raise ValueError("source namespace must contain 1..128 UTF-8 bytes")
        return value


class CanonicalLocatorV1(StrictFrozenModel):
    kind: Annotated[StrictStr, Field(min_length=1)]
    value: Annotated[StrictStr, Field(min_length=1)]


class CanonicalIntegrityV1(StrictFrozenModel):
    artifact_sha256: Annotated[StrictStr, Field(pattern=HASH_PATTERN)]
    raw_record_sha256: Annotated[StrictStr, Field(pattern=HASH_PATTERN)]
    record_sequence: Annotated[StrictInt, Field(ge=1, le=10_000_000)]
    locator: CanonicalLocatorV1


class CanonicalAssetIdentifierV1(StrictFrozenModel):
    identifier_namespace: TextFieldValueV1
    identifier_type: Literal["IP_ADDRESS", "FQDN", "DNS_NAME", "HOSTNAME", "NETBIOS"]
    identity_strength: IdentityStrength
    presence_state: PresenceState
    normalized_value: StrictStr | None = None
    normalizer_key: StrictStr | None = None
    normalizer_version: StrictInt | None = None

    @model_validator(mode="after")
    def descriptor(self) -> CanonicalAssetIdentifierV1:
        present = self.presence_state is PresenceState.PRESENT
        supplied = (self.normalized_value, self.normalizer_key, self.normalizer_version)
        if present != all(value is not None for value in supplied):
            raise ValueError("identifier presence/value shape mismatch")
        if not present and any(value is not None for value in supplied):
            raise ValueError("non-PRESENT identifier forbids normalized values")
        if self.identifier_namespace.state not in {PresenceState.ABSENT, PresenceState.PRESENT}:
            raise ValueError("identifier namespace has an invalid state")
        descriptors = {
            "IP_ADDRESS": ("IP_CANONICAL_V1", 1, IdentityStrength.CONTEXTUAL),
            "FQDN": ("DNS_FQDN_V1", 1, IdentityStrength.CONTEXTUAL),
            "DNS_NAME": ("DNS_NAME_V1", 1, IdentityStrength.WEAK),
            "HOSTNAME": ("HOSTNAME_V1", 1, IdentityStrength.WEAK),
            "NETBIOS": ("NETBIOS_CASEFOLD_V1", 1, IdentityStrength.WEAK),
        }
        if (
            present
            and (
                self.normalizer_key,
                self.normalizer_version,
                self.identity_strength,
            )
            != descriptors[self.identifier_type]
        ):
            raise ValueError("identifier descriptor is not authorized by Qualys V1")
        if present and self.identifier_type == "IP_ADDRESS":
            canonical_ip = str(ip_address(self.normalized_value or ""))
            if canonical_ip != self.normalized_value:
                raise ValueError("IP address is not canonical")
        return self


class CanonicalSourceAssetSelectorV1(StrictFrozenModel):
    selector_key: Literal["QUALYS_IP"]
    selector_sequence: Literal[1]
    identifier_type: Literal["IP_ADDRESS"]
    identity_presence_state: PresenceState
    selected_values: Annotated[tuple[StrictStr, ...], Field(max_length=64)]

    @model_validator(mode="after")
    def canonical_values(self) -> CanonicalSourceAssetSelectorV1:
        require_canonical_set(self.selected_values)
        if (self.identity_presence_state is PresenceState.PRESENT) != bool(self.selected_values):
            raise ValueError("selector presence/value shape mismatch")
        if any(str(ip_address(value)) != value for value in self.selected_values):
            raise ValueError("source asset selector contains a noncanonical IP address")
        return self


class CanonicalAssetV1(StrictFrozenModel):
    identifiers: Annotated[
        tuple[CanonicalAssetIdentifierV1, ...], Field(min_length=1, max_length=64)
    ]
    source_asset_selectors: Annotated[
        tuple[CanonicalSourceAssetSelectorV1, ...], Field(min_length=1, max_length=64)
    ]

    @model_validator(mode="after")
    def canonical_collections(self) -> CanonicalAssetV1:
        keys: list[bytes] = []
        for item in self.identifiers:
            normalized = (
                {"state": "PRESENT", "value": item.normalized_value}
                if item.normalized_value is not None
                else {"state": item.presence_state.value}
            )
            keys.append(
                canonical_json_bytes(
                    [
                        item.identifier_type,
                        item.identifier_namespace.model_dump(mode="json", exclude_none=True),
                        normalized,
                    ]
                )
            )
        if keys != sorted(set(keys)):
            raise ValueError("asset identifiers are not unique and canonically ordered")
        selector_sequences = tuple(item.selector_sequence for item in self.source_asset_selectors)
        if selector_sequences != tuple(sorted(set(selector_sequences))):
            raise ValueError("source asset selectors are not uniquely ordered")
        return self


class CanonicalTransportSecurityV1(StrictFrozenModel):
    source_indicator: TextFieldValueV1
    tls_enabled: BooleanFieldValueV1
    protocol_name: TextFieldValueV1
    protocol_version: TextFieldValueV1


class CanonicalExposureV1(StrictFrozenModel):
    port: PortFieldValueV1
    transport_protocol: TextFieldValueV1
    application_service: TextFieldValueV1
    url: TextFieldValueV1
    transport_security: CanonicalTransportSecurityV1


class CanonicalDefinitionV1(StrictFrozenModel):
    definition_authority_key: Literal["QUALYS_QID_CATALOG"]
    authority_registry_version: Literal[1]
    definition_kind: Literal["SCANNER_VULNERABILITY_DEFINITION"]
    source_definition_id: TextFieldValueV1
    title: TextFieldValueV1
    source_description: TextFieldValueV1
    source_impact: TextFieldValueV1
    source_recommendation: TextFieldValueV1
    source_category: TextFieldValueV1
    source_subcategory: TextFieldValueV1
    source_type: TextFieldValueV1
    reported_severity: ReportedSeverityFieldValueV1
    normalized_technical_severity: TechnicalSeverityFieldValueV1
    cve_ids: CveCollectionFieldValueV1

    @model_validator(mode="after")
    def limits_and_qid(self) -> CanonicalDefinitionV1:
        if self.title.value is not None and len(self.title.value) > 500:
            raise ValueError("title exceeds the 500 character Qualys V1 limit")
        semantic = (
            self.title,
            self.source_description,
            self.source_impact,
            self.source_recommendation,
            self.source_category,
            self.source_subcategory,
            self.source_type,
            self.reported_severity,
            self.normalized_technical_severity,
        )
        total = sum(_utf8_length(value.value) for value in semantic if value.value is not None)
        if total > SEMANTIC_DEFINITION_MAX_BYTES:
            raise ValueError("semantic definition exceeds 196,608 UTF-8 bytes")
        if self.source_definition_id.state is PresenceState.PRESENT:
            qid = self.source_definition_id.value or ""
            if not qid.isascii() or not qid.isdecimal():
                raise ValueError("Qualys QID must be decimal ASCII")
        return self


class SourceTimestampV1(StrictFrozenModel):
    local_datetime: StrictStr
    precision: Literal["DATE", "MINUTE", "SECOND", "MICROSECOND"]
    zone_basis: Literal["UNSPECIFIED", "EXPLICIT_ZONE", "EXPLICIT_OFFSET", "CONTRACT_DECLARED"]
    offset: TextFieldValueV1
    zone_name: TextFieldValueV1
    instant_utc: TextFieldValueV1
    source_text_sha256: HashFieldValueV1

    @model_validator(mode="after")
    def timestamp_shape(self) -> SourceTimestampV1:
        if self.precision == "SECOND":
            pattern = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$"
        elif self.precision == "MICROSECOND":
            pattern = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{1,6}$"
        elif self.precision == "MINUTE":
            pattern = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}$"
        else:
            pattern = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
        if re.fullmatch(pattern, self.local_datetime) is None:
            raise ValueError("local_datetime does not match its precision")
        if self.zone_basis == "UNSPECIFIED" and any(
            value.state is not PresenceState.ABSENT
            for value in (self.offset, self.zone_name, self.instant_utc)
        ):
            raise ValueError("UNSPECIFIED timestamp cannot invent a global instant")
        return self


class TimestampFieldValueV1(StrictFrozenModel):
    state: PresenceState
    value: SourceTimestampV1 | None = None

    @model_validator(mode="after")
    def shape(self) -> TimestampFieldValueV1:
        if (self.state is PresenceState.PRESENT) != (self.value is not None):
            raise ValueError("presence state/value mismatch")
        return self


class CanonicalOccurrenceV1(StrictFrozenModel):
    source_occurrence_id: TextFieldValueV1
    observed_at: TimestampFieldValueV1
    first_seen_at: TimestampFieldValueV1
    last_seen_at: TimestampFieldValueV1
    last_fixed_at: TimestampFieldValueV1
    times_detected: IntegerFieldValueV1
    source_status: TextFieldValueV1


class CanonicalEvidenceV1(StrictFrozenModel):
    summary_sanitized: TextFieldValueV1
    payload_sanitized: EvidencePayloadFieldValueV1
    private_reference: TextFieldValueV1
    size_bytes: IntegerFieldValueV1
    evidence_sha256: HashFieldValueV1
    sensitivity_flags: tuple[Literal["NETWORK_DATA"], ...]

    @model_validator(mode="after")
    def custody(self) -> CanonicalEvidenceV1:
        require_canonical_set(self.sensitivity_flags, allowed=frozenset({"NETWORK_DATA"}))
        presence = {
            self.private_reference.state,
            self.size_bytes.state,
            self.evidence_sha256.state,
        }
        if len(presence) != 1 or presence.pop() not in {
            PresenceState.ABSENT,
            PresenceState.PRESENT,
        }:
            raise ValueError("private evidence reference, size and hash must be a complete triplet")
        if (
            self.size_bytes.value is not None
            and not 0 <= self.size_bytes.value <= PRIVATE_EVIDENCE_MAX_BYTES
        ):
            raise ValueError("private evidence exceeds 67,108,864 bytes")
        inline = 0
        if self.summary_sanitized.value is not None:
            inline += _utf8_length(self.summary_sanitized.value)
        if self.payload_sanitized.value is not None:
            inline += len(canonical_json_bytes(self.payload_sanitized.value.model_dump()))
        if inline > INLINE_EVIDENCE_MAX_BYTES:
            raise ValueError("inline evidence exceeds 4,096 UTF-8 bytes")
        return self


class CanonicalIssueV1(StrictFrozenModel):
    issue_sequence: Annotated[StrictInt, Field(ge=1, le=50_000_000)]
    phase: Literal["CANONICALIZE", "CLASSIFY", "VALIDATE"]
    severity: Literal["INFO", "WARNING", "ERROR"]
    code: UniversalIssueCode
    field_path: TextFieldValueV1
    disposition_effect: Literal["OBSERVATION_NOT_PROCESSABLE", "PROJECTION_NOT_EVALUABLE", "NONE"]


class CanonicalProcessabilityV1(StrictFrozenModel):
    state: Literal["PROCESSABLE", "NOT_PROCESSABLE"]
    basis_codes: tuple[UniversalIssueCode, ...]

    @model_validator(mode="after")
    def basis(self) -> CanonicalProcessabilityV1:
        require_canonical_set(
            self.basis_codes,
            allowed=frozenset(code.value for code in UNIVERSAL_PROCESSABILITY_BASIS_CODES),
        )
        if self.state == "PROCESSABLE" and self.basis_codes:
            raise ValueError("PROCESSABLE requires an empty basis_codes set")
        if self.state == "NOT_PROCESSABLE" and not self.basis_codes:
            raise ValueError("NOT_PROCESSABLE requires at least one basis code")
        return self


class CanonicalClassificationV1(StrictFrozenModel):
    projection_state: Literal["EVALUABLE", "NOT_EVALUABLE"]
    evaluation_result: Literal["NOT_EVALUATED"]
    result_contract_version: Literal[1]


class CanonicalSecurityObservationV1(StrictFrozenModel):
    """Schema cerrado de trece miembros de D2 §21."""

    assessment_type: Literal[
        "VULNERABILITY_SCAN",
        "WEB_APPLICATION_SCAN",
        "PENETRATION_TEST",
        "CONFIGURATION_ASSESSMENT",
    ]
    asset: CanonicalAssetV1
    classification: CanonicalClassificationV1
    definition: CanonicalDefinitionV1
    evidence: CanonicalEvidenceV1
    exposure: CanonicalExposureV1
    integrity: CanonicalIntegrityV1
    issues: Annotated[tuple[CanonicalIssueV1, ...], Field(max_length=64)]
    occurrence: CanonicalOccurrenceV1
    processability: CanonicalProcessabilityV1
    provenance: CanonicalProvenanceV1
    schema_: CanonicalSchemaV1 = Field(alias="schema", serialization_alias="schema")
    tenant_scope: CanonicalTenantScopeV1

    @model_validator(mode="after")
    def closed_contract(self) -> CanonicalSecurityObservationV1:
        issue_sequences = tuple(issue.issue_sequence for issue in self.issues)
        if issue_sequences != tuple(sorted(set(issue_sequences))):
            raise ValueError("issues must have unique ascending batch-wide sequences")
        issue_codes = {issue.code for issue in self.issues}
        if any(code not in issue_codes for code in self.processability.basis_codes):
            raise ValueError("each basis code requires an issue with the same code")
        if self.processability.state == "PROCESSABLE":
            if self.definition.source_definition_id.state is not PresenceState.PRESENT:
                raise ValueError("processable observation requires definition identity inputs")
            if self.occurrence.last_seen_at.state is not PresenceState.PRESENT:
                raise ValueError("processable Qualys observation requires Last Detected")
            if not any(
                identifier.presence_state is PresenceState.PRESENT
                for identifier in self.asset.identifiers
            ):
                raise ValueError("processable observation requires source asset identity inputs")
        return self

    def canonical_bytes(self) -> bytes:
        payload = self.model_dump(mode="python", exclude_none=True, by_alias=True)
        encoded = canonical_envelope(payload)[0]
        if len(payload) != 13 or "schema" not in payload:
            raise ValueError("canonical envelope must contain exactly thirteen top-level members")
        return encoded


class PrivateRawFieldV1(StrictFrozenModel):
    """Valor raw bajo custodia; nunca forma parte del envelope canónico."""

    state: PresenceState
    value: StrictStr | None = None

    @model_validator(mode="after")
    def shape(self) -> PrivateRawFieldV1:
        if (self.state is PresenceState.PRESENT) != (self.value is not None):
            raise ValueError("private raw presence/value mismatch")
        if self.value is not None and _utf8_length(self.value) > 2_048:
            raise ValueError("private raw value exceeds 2,048 UTF-8 bytes")
        return self


class CanonicalPrivateMaterializationV1(StrictFrozenModel):
    """Proyección privada separada de valores normalizados y evidencia inline."""

    identifier_raw_values: Annotated[tuple[PrivateRawFieldV1, ...], Field(max_length=64)]
    observed_at: PrivateRawFieldV1
    first_seen_at: PrivateRawFieldV1
    last_seen_at: PrivateRawFieldV1
    last_fixed_at: PrivateRawFieldV1


class CanonicalObservationWriteV1(StrictFrozenModel):
    tenant_id: UUID
    batch_id: UUID
    staging_record_id: UUID
    canonical: CanonicalSecurityObservationV1
    private_materialization: CanonicalPrivateMaterializationV1

    @model_validator(mode="after")
    def scope(self) -> CanonicalObservationWriteV1:
        if self.canonical.tenant_scope.tenant_id != self.tenant_id:
            raise ValueError("tenant scope mismatch")
        raw_identifiers = self.private_materialization.identifier_raw_values
        identifiers = self.canonical.asset.identifiers
        if len(raw_identifiers) != len(identifiers):
            raise ValueError("private identifier projection cardinality mismatch")
        if any(
            raw.state is not item.presence_state
            for raw, item in zip(raw_identifiers, identifiers, strict=True)
        ):
            raise ValueError("private identifier projection state mismatch")
        for key in ("observed_at", "first_seen_at", "last_seen_at", "last_fixed_at"):
            raw = getattr(self.private_materialization, key)
            timestamp = getattr(self.canonical.occurrence, key)
            if raw.state is not timestamp.state:
                raise ValueError("private timestamp projection state mismatch")
            if raw.value is not None and _utf8_length(raw.value) > 256:
                raise ValueError("private timestamp raw exceeds 256 UTF-8 bytes")
            if (
                timestamp.value is not None
                and timestamp.value.source_text_sha256.value is not None
                and sha256((raw.value or "").encode("utf-8")).hexdigest()
                != timestamp.value.source_text_sha256.value
            ):
                raise ValueError("private timestamp raw/hash mismatch")
        return self

    def sql_payload(self) -> dict[str, object]:
        return {
            "staging_record_id": str(self.staging_record_id),
            "canonical_envelope_bytes": "\\x" + self.canonical.canonical_bytes().hex(),
            "private_materialization": self.private_materialization.model_dump(
                mode="json", exclude_none=True
            ),
        }


def initialize_batch(
    session: Session, *, tenant_id: UUID, batch_id: UUID, expected_records: int
) -> str:
    return session.execute(
        sa.text(
            "SELECT ingestion.initialize_import_batch_universal_v2("
            ":tenant_id,:batch_id,:expected_records)"
        ),
        {"tenant_id": tenant_id, "batch_id": batch_id, "expected_records": expected_records},
    ).scalar_one()


def lookup_manifest(session: Session, *, manifest_key: str, manifest_version: int) -> object:
    return session.execute(
        sa.text(
            "SELECT * FROM ingestion.lookup_universal_manifest("
            ":manifest_key,CAST(:manifest_version AS smallint))"
        ),
        {"manifest_key": manifest_key, "manifest_version": manifest_version},
    ).one_or_none()


def insert_canonical_observation(session: Session, *, command: CanonicalObservationWriteV1) -> UUID:
    return session.execute(
        sa.text(
            "SELECT ingestion.insert_canonical_observation_v1("
            ":tenant_id,:batch_id,CAST(:payload AS jsonb))"
        ),
        {
            "tenant_id": command.tenant_id,
            "batch_id": command.batch_id,
            "payload": json.dumps(command.sql_payload(), separators=(",", ":")),
        },
    ).scalar_one()


def finalize_snapshot_transaction(
    session: Session,
    *,
    access: TenantAccessContext,
    batch_id: UUID,
    session_digest: bytes,
    correlation_id: UUID,
) -> tuple[UUID, bytes, bool]:
    if session.in_transaction():
        raise ValueError("Snapshot V2 finalization requires a fresh transaction boundary")
    if len(session_digest) != 32:
        raise ValueError("session digest must contain exactly 32 bytes")
    with session.begin():
        connection = session.connection()
        set_tenant_context(connection, access.tenant_id)
        if get_tenant_context(connection) != access.tenant_id:
            raise RuntimeError("tenant context could not be established")
        row = session.execute(
            sa.text(
                "SELECT snapshot_id,snapshot_sha256,replayed "
                "FROM ingestion.finalize_technical_snapshot_v2("
                ":tenant_id,:batch_id,:session_digest,:correlation_id)"
            ),
            {
                "tenant_id": access.tenant_id,
                "batch_id": batch_id,
                "session_digest": session_digest,
                "correlation_id": correlation_id,
            },
        ).one()
        return row.snapshot_id, row.snapshot_sha256, row.replayed
