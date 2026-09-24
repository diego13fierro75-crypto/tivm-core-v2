"""Contratos CSV cerrados multiescáner para canonicalización offline.

Este módulo no registra bindings, no persiste datos y no publica observaciones. La
frontera raw se calcula directamente sobre los bytes del artifact antes de decodificar.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any
from uuid import UUID

from tivm_core.modules.ingestion.contract_keys import (
    OPENVAS_CSV_V1_KEY,
    QUALYS_SCAN_RESULTS_CSV_V1_KEY,
    QUALYS_TECHNICAL_REPORT_CSV_V1_KEY,
    TENABLE_CSV_V1_KEY,
    CsvContractKey,
)
from tivm_core.modules.ingestion.csv_occurrence import (
    functional_occurrence_v1,
    inline_evidence_fingerprint_v1,
    material_fingerprint_v1,
    private_evidence_fingerprint_v1,
    source_finding_identity_v1,
    strong_occurrence_v1,
)
from tivm_core.modules.ingestion.states import (
    UNIVERSAL_PROCESSABILITY_BASIS_CODES,
    IssuePhase,
    IssueSeverity,
    UniversalIssueCode,
)
from tivm_core.modules.ingestion.universal_contract import (
    IdentityField,
    IdentityStrength,
    PresenceState,
    SourceAssetIdentifier,
    SourceAssetIdentityContract,
    SourceAssetSelector,
    SourceAssetSelectorContract,
    canonical_json_bytes,
    definition_identity_v1,
    exposure_identity_v1,
    lp_utf8,
    presence_token,
    sha256,
    source_asset_identity_v1,
)
from tivm_core.modules.ingestion.universal_types import (
    CanonicalIssueV1,
    CanonicalProcessabilityV1,
    TextFieldValueV1,
)

MAX_ARTIFACT_BYTES = 67_108_864
MAX_RECORDS = 1_000_000
MAX_FIELD_BYTES = 1_048_576
MAX_SEMANTIC_BYTES = 16_384
MAX_TITLE_CHARACTERS = 500
MAX_CVES = 64
MAX_CVE_TOKEN_BYTES = 32

csv.field_size_limit(MAX_ARTIFACT_BYTES)

_CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.ASCII | re.IGNORECASE)
_OID_PATTERN = re.compile(r"1\.3\.6\.1\.4\.1\.25623\.1\.0\.[0-9]+", re.ASCII)
_DECIMAL_ID_PATTERN = re.compile(r"[0-9]{1,20}", re.ASCII)
_HOST_PATTERN = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?", re.ASCII)
# OPENVAS_CONTEXTUAL_IP_V1: el hostname OpenVAS se conserva como selector observado,
# pero no es identidad fuerte ni sustituye a una IP ausente o inválida (4E-P2).
# Se aplica fuera del descriptor para no alterar el contrato sembrado en 0033/0034.
_IP_ONLY_SOURCE_ASSET_CONTRACT_KEYS = frozenset({OPENVAS_CSV_V1_KEY})


class CsvContractError(ValueError):
    """El artifact completo no satisface un contrato CSV único."""

    def __init__(self, code: str, safe_message: str) -> None:
        super().__init__(safe_message)
        self.code = code
        self.safe_message = safe_message


class OccurrenceStrategy(StrEnum):
    STRONG_ID = "STRONG_ID"
    CONTRACT_TIMESTAMP = "CONTRACT_TIMESTAMP"
    SOURCE_RUN_ID = "SOURCE_RUN_ID"
    SOURCE_OBSERVED_AT = "SOURCE_OBSERVED_AT"
    NONE = "NONE"

    STRONG_SOURCE_OCCURRENCE_ID = "STRONG_ID"
    OBSERVED_AT_FINGERPRINT = "CONTRACT_TIMESTAMP"


class SupportLevel(StrEnum):
    CUSTODIABLE = "CUSTODIABLE"
    CANONICALIZABLE = "CANONICALIZABLE"
    PUBLISHABLE = "PUBLISHABLE"


class ScopeCompleteness(StrEnum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class TimestampRule:
    column: str
    format_key: str


@dataclass(frozen=True, slots=True)
class RawValueReference:
    private_reference: str
    size_bytes: int
    sha256: bytes


@dataclass(frozen=True, slots=True)
class CsvContract:
    key: CsvContractKey | str
    version: int
    scanner_family: str
    artifact_format: str
    export_profile: str
    support_level: SupportLevel
    scope_completeness: ScopeCompleteness
    source_tool_key: str
    definition_authority_key: str
    definition_authority_registry_version: int
    definition_kind: str
    assessment_type: str
    definition_id_kind: str
    header: tuple[str, ...]
    header_search_start: int
    header_search_end: int
    trailer_record_count: int
    required_markers: tuple[str, ...]
    optional_markers: tuple[str, ...]
    forbidden_markers: tuple[str, ...]
    definition_column: str
    title_column: str
    severity_column: str
    cve_column: str
    asset_columns: tuple[tuple[str, str], ...]
    port_column: str | None
    protocol_column: str | None
    allowed_protocols: frozenset[str]
    not_applicable_port_tokens: frozenset[str]
    not_applicable_port_protocol_pairs: frozenset[tuple[str, str]]
    empty_equals_absent_fields: frozenset[str]
    evidence_column: str
    occurrence_strategy: OccurrenceStrategy
    occurrence_column: str | None
    occurrence_id_kind: str | None
    occurrence_timestamp_column: str | None
    allow_external_occurrence_context: bool
    timestamp_rules: tuple[TimestampRule, ...]
    semantic_mapping: tuple[tuple[str, str], ...]
    optional_semantic_fields: frozenset[str]
    cve_separators: tuple[str, ...]
    cve_maximum_count: int
    cve_maximum_token_bytes: int
    parser_key: str
    parser_version: str
    mapping_version: int
    occurrence_semantics_key: str
    occurrence_semantics_version: int
    occurrence_identity_version: int
    occurrence_fingerprint_version: int
    occurrence_semantic_layout: tuple[str, ...]
    record_terminator: str
    encoding: str = "UTF-8_FIELD_STRICT"
    delimiter: str = ","
    quotechar: str = '"'
    escape: str = "DOUBLE_QUOTE"
    required_headers: tuple[str, ...] = ()
    optional_headers: tuple[str, ...] = ()

    def descriptor(self) -> dict[str, Any]:
        return {
            "asset_columns": [list(value) for value in self.asset_columns],
            "contract_key": self.key,
            "contract_version": self.version,
            "source_contract_key": {
                "artifact_format": self.artifact_format,
                "contract_version": self.version,
                "export_profile": self.export_profile,
                "scanner_family": self.scanner_family,
            },
            "support_level": self.support_level.value,
            "scope_completeness": self.scope_completeness.value,
            "cve_column": self.cve_column,
            "definition_authority_key": self.definition_authority_key,
            "definition_authority_registry_version": self.definition_authority_registry_version,
            "definition_kind": self.definition_kind,
            "assessment_type": self.assessment_type,
            "definition_id_kind": self.definition_id_kind,
            "definition_column": self.definition_column,
            "delimiter": self.delimiter,
            "encoding": self.encoding,
            "escape": self.escape,
            "evidence_column": self.evidence_column,
            "export_profile": self.export_profile,
            "header": list(self.header),
            "header_search": [self.header_search_start, self.header_search_end],
            "recognition": {
                "forbidden_markers": list(self.forbidden_markers),
                "optional_markers": list(self.optional_markers),
                "required_markers": list(self.required_markers),
                "trailer_record_count": self.trailer_record_count,
            },
            "limits": {
                "artifact_bytes": MAX_ARTIFACT_BYTES,
                "field_bytes": MAX_FIELD_BYTES,
                "normalized_cves": self.cve_maximum_count,
                "cve_token_bytes": self.cve_maximum_token_bytes,
                "records": MAX_RECORDS,
                "semantic_bytes": MAX_SEMANTIC_BYTES,
                "title_characters": MAX_TITLE_CHARACTERS,
            },
            "mapping_version": self.mapping_version,
            "occurrence_column": self.occurrence_column or "ABSENT",
            "occurrence_id_kind": self.occurrence_id_kind or "ABSENT",
            "allow_external_occurrence_context": self.allow_external_occurrence_context,
            "semantic_mapping": [list(value) for value in self.semantic_mapping],
            "occurrence_semantics_key": self.occurrence_semantics_key,
            "occurrence_semantics_version": self.occurrence_semantics_version,
            "occurrence_identity_version": self.occurrence_identity_version,
            "occurrence_fingerprint_version": self.occurrence_fingerprint_version,
            "occurrence_semantic_layout": list(self.occurrence_semantic_layout),
            "occurrence_strategy": self.occurrence_strategy.value,
            "occurrence_timestamp_column": self.occurrence_timestamp_column or "ABSENT",
            "optional_headers": list(self.optional_headers),
            "parser_key": self.parser_key,
            "parser_version": self.parser_version,
            "quotechar": self.quotechar,
            "record_terminator": self.record_terminator,
            "required_headers": list(self.required_headers),
            "scanner_family": self.scanner_family,
            "severity_column": self.severity_column,
            "source_tool_key": self.source_tool_key,
            "timestamp_rules": [
                {"column": rule.column, "format_key": rule.format_key}
                for rule in self.timestamp_rules
            ],
            "title_column": self.title_column,
            "transport": {
                "allowed_protocols": sorted(self.allowed_protocols),
                "empty_equals_absent_for_identity": sorted(self.empty_equals_absent_fields),
                "not_applicable_port_tokens": sorted(self.not_applicable_port_tokens),
                "not_applicable_port_protocol_pairs": [
                    list(pair) for pair in sorted(self.not_applicable_port_protocol_pairs)
                ],
                "port_column": self.port_column or "ABSENT",
                "protocol_column": self.protocol_column or "ABSENT",
            },
            "cve": {
                "maximum_count": self.cve_maximum_count,
                "maximum_token_bytes": self.cve_maximum_token_bytes,
                "separators": list(self.cve_separators),
            },
            "optional_semantic_fields": sorted(self.optional_semantic_fields),
        }

    @property
    def descriptor_sha256(self) -> bytes:
        return sha256(canonical_json_bytes(self.descriptor()))


TENABLE_HEADER = (
    "Plugin ID",
    "CVE",
    "CVSS v2.0 Base Score",
    "Risk",
    "Host",
    "Protocol",
    "Port",
    "Name",
    "Synopsis",
    "Description",
    "Solution",
    "See Also",
    "Plugin Output",
    "STIG Severity",
    "CVSS v4.0 Base Score",
    "CVSS v4.0 Base+Threat Score",
    "CVSS v3.0 Base Score",
    "CVSS v2.0 Temporal Score",
    "CVSS v3.0 Temporal Score",
    "VPR Score",
    "EPSS Score",
    "Risk Factor",
    "BID",
    "XREF",
    "MSKB",
    "Plugin Publication Date",
    "Plugin Modification Date",
    "Metasploit",
    "Core Impact",
    "CANVAS",
)

OPENVAS_HEADER = (
    "IP",
    "Hostname",
    "Port",
    "Port Protocol",
    "CVSS",
    "Severity",
    "QoD",
    "Solution Type",
    "NVT Name",
    "Summary",
    "Specific Result",
    "NVT OID",
    "CVEs",
    "Task ID",
    "Task Name",
    "Timestamp",
    "Result ID",
    "Impact",
    "Solution",
    "Affected Software/OS",
    "Vulnerability Insight",
    "Vulnerability Detection Method",
    "Product Detection Result",
    "BIDs",
    "CERTs",
    "Other References",
)

QUALYS_TECHNICAL_HEADER = (
    "IP",
    "DNS",
    "NetBIOS",
    "Tracking Method",
    "OS",
    "IP Status",
    "QID",
    "Title",
    "Vuln Status",
    "Type",
    "Severity",
    "Port",
    "Protocol",
    "FQDN",
    "SSL",
    "First Detected",
    "Last Detected",
    "Times Detected",
    "Date Last Fixed",
    "First Reopened",
    "Last Reopened",
    "Times Reopened",
    "CVE ID",
    "Vendor Reference",
    "Bugtraq ID",
    "Threat",
    "Impact",
    "Solution",
    "Exploitability",
    "Associated Malware",
    "Results",
    "PCI Vuln",
    "Ticket State",
    "Instance",
    "OS CPE",
    "Category",
)

QUALYS_SCAN_RESULTS_HEADER = (
    "IP",
    "DNS",
    "NetBIOS",
    "OS",
    "IP Status",
    "QID",
    "Title",
    "Type",
    "Severity",
    "Port",
    "Protocol",
    "FQDN",
    "SSL",
    "CVE ID",
    "Vendor Reference",
    "Bugtraq ID",
    "Threat",
    "Impact",
    "Solution",
    "Exploitability",
    "Associated Malware",
    "Results",
    "PCI Vuln",
    "Instance",
    "OS CPE",
    "Category",
    "Result Errors",
    "Result Debug",
)


def _contract(**kwargs: Any) -> CsvContract:
    header = kwargs["header"]
    return CsvContract(required_headers=header, optional_headers=(), **kwargs)


TENABLE_CSV_V1 = _contract(
    key=TENABLE_CSV_V1_KEY,
    version=1,
    scanner_family="TENABLE",
    artifact_format="CSV",
    export_profile="ADVANCED_NETWORK_SCAN",
    support_level=SupportLevel.CANONICALIZABLE,
    scope_completeness=ScopeCompleteness.UNKNOWN,
    source_tool_key="TENABLE",
    definition_authority_key="TENABLE_PLUGIN_CATALOG",
    definition_authority_registry_version=1,
    definition_kind="SCANNER_VULNERABILITY_DEFINITION",
    assessment_type="VULNERABILITY_SCAN",
    definition_id_kind="DECIMAL",
    header=TENABLE_HEADER,
    header_search_start=1,
    header_search_end=1,
    trailer_record_count=0,
    required_markers=("Plugin ID", "Plugin Output", "Risk Factor"),
    optional_markers=(),
    forbidden_markers=("QID", "NVT OID"),
    definition_column="Plugin ID",
    title_column="Name",
    severity_column="Risk Factor",
    cve_column="CVE",
    asset_columns=(("Host", "AUTO_HOST"),),
    port_column="Port",
    protocol_column="Protocol",
    allowed_protocols=frozenset({"tcp", "udp", "icmp"}),
    not_applicable_port_tokens=frozenset(),
    not_applicable_port_protocol_pairs=frozenset(),
    empty_equals_absent_fields=frozenset({"port", "transport_protocol"}),
    evidence_column="Plugin Output",
    occurrence_strategy=OccurrenceStrategy.NONE,
    occurrence_column=None,
    occurrence_id_kind=None,
    occurrence_timestamp_column=None,
    allow_external_occurrence_context=True,
    timestamp_rules=(),
    semantic_mapping=(
        ("Name", "title"),
        ("Synopsis", "source_summary"),
        ("Description", "source_description"),
        ("Solution", "source_recommendation"),
    ),
    optional_semantic_fields=frozenset(
        {"source_summary", "source_description", "source_recommendation"}
    ),
    cve_separators=(",",),
    cve_maximum_count=MAX_CVES,
    cve_maximum_token_bytes=MAX_CVE_TOKEN_BYTES,
    parser_key="tenable-csv",
    parser_version="1.0.0",
    mapping_version=1,
    occurrence_semantics_key="TENABLE_CSV_OCCURRENCE_NONE",
    occurrence_semantics_version=1,
    occurrence_identity_version=2,
    occurrence_fingerprint_version=2,
    occurrence_semantic_layout=(),
    record_terminator="CRLF",
)

OPENVAS_CSV_V1 = _contract(
    key=OPENVAS_CSV_V1_KEY,
    version=1,
    scanner_family="GREENBONE_OPENVAS",
    artifact_format="CSV",
    export_profile="RESULTS_CSV",
    support_level=SupportLevel.CANONICALIZABLE,
    scope_completeness=ScopeCompleteness.UNKNOWN,
    source_tool_key="GREENBONE_OPENVAS",
    definition_authority_key="GREENBONE_NVT_CATALOG",
    definition_authority_registry_version=1,
    definition_kind="SCANNER_VULNERABILITY_DEFINITION",
    assessment_type="VULNERABILITY_SCAN",
    definition_id_kind="OID",
    header=OPENVAS_HEADER,
    header_search_start=1,
    header_search_end=1,
    trailer_record_count=0,
    required_markers=("NVT OID", "Result ID", "Timestamp"),
    optional_markers=(),
    forbidden_markers=("Plugin ID", "QID"),
    definition_column="NVT OID",
    title_column="NVT Name",
    severity_column="Severity",
    cve_column="CVEs",
    asset_columns=(("IP", "IP_ADDRESS"), ("Hostname", "SOURCE_HOSTNAME")),
    port_column="Port",
    protocol_column="Port Protocol",
    allowed_protocols=frozenset({"tcp", "udp", "icmp"}),
    not_applicable_port_tokens=frozenset({"general"}),
    not_applicable_port_protocol_pairs=frozenset({("general", "tcp"), ("general", "icmp")}),
    empty_equals_absent_fields=frozenset({"port", "transport_protocol"}),
    evidence_column="Specific Result",
    occurrence_strategy=OccurrenceStrategy.STRONG_ID,
    occurrence_column="Result ID",
    occurrence_id_kind="UUID",
    occurrence_timestamp_column=None,
    allow_external_occurrence_context=False,
    timestamp_rules=(TimestampRule("Timestamp", "ISO8601"),),
    semantic_mapping=(
        ("NVT Name", "title"),
        ("Summary", "source_description"),
        ("Impact", "source_impact"),
        ("Solution", "source_recommendation"),
        ("Solution Type", "source_solution_type"),
        ("Affected Software/OS", "source_affected_software"),
    ),
    optional_semantic_fields=frozenset(
        {
            "source_description",
            "source_impact",
            "source_recommendation",
            "source_solution_type",
            "source_affected_software",
        }
    ),
    cve_separators=(",",),
    cve_maximum_count=MAX_CVES,
    cve_maximum_token_bytes=MAX_CVE_TOKEN_BYTES,
    parser_key="openvas-csv",
    parser_version="1.0.0",
    mapping_version=1,
    occurrence_semantics_key="OPENVAS_RESULT_ID_UUID",
    occurrence_semantics_version=1,
    occurrence_identity_version=2,
    occurrence_fingerprint_version=2,
    occurrence_semantic_layout=(),
    record_terminator="LF",
)

QUALYS_TECHNICAL_REPORT_CSV_V1 = _contract(
    key=QUALYS_TECHNICAL_REPORT_CSV_V1_KEY,
    version=1,
    scanner_family="QUALYS",
    artifact_format="CSV",
    export_profile="TECHNICAL_REPORT_TRENDING",
    support_level=SupportLevel.PUBLISHABLE,
    scope_completeness=ScopeCompleteness.UNKNOWN,
    source_tool_key="QUALYS",
    definition_authority_key="QUALYS_QID_CATALOG",
    definition_authority_registry_version=1,
    definition_kind="SCANNER_VULNERABILITY_DEFINITION",
    assessment_type="VULNERABILITY_SCAN",
    definition_id_kind="DECIMAL",
    header=QUALYS_TECHNICAL_HEADER,
    header_search_start=2,
    header_search_end=16,
    trailer_record_count=1,
    required_markers=("First Detected", "Last Detected", "Times Detected"),
    optional_markers=("Date Last Fixed", "First Reopened", "Last Reopened"),
    forbidden_markers=("Result Errors", "Result Debug"),
    definition_column="QID",
    title_column="Title",
    severity_column="Severity",
    cve_column="CVE ID",
    asset_columns=(
        ("IP", "IP_ADDRESS"),
        ("FQDN", "FQDN"),
        ("DNS", "DNS_NAME"),
        ("NetBIOS", "NETBIOS"),
    ),
    port_column="Port",
    protocol_column="Protocol",
    allowed_protocols=frozenset({"tcp", "udp"}),
    not_applicable_port_tokens=frozenset(),
    not_applicable_port_protocol_pairs=frozenset(),
    empty_equals_absent_fields=frozenset({"port", "transport_protocol"}),
    evidence_column="Results",
    occurrence_strategy=OccurrenceStrategy.CONTRACT_TIMESTAMP,
    occurrence_column=None,
    occurrence_id_kind=None,
    occurrence_timestamp_column="Last Detected",
    allow_external_occurrence_context=False,
    timestamp_rules=(
        TimestampRule("First Detected", "QUALYS_LOCAL_SECONDS"),
        TimestampRule("Last Detected", "QUALYS_LOCAL_SECONDS"),
        TimestampRule("Date Last Fixed", "QUALYS_LOCAL_SECONDS"),
        TimestampRule("First Reopened", "QUALYS_LOCAL_SECONDS"),
        TimestampRule("Last Reopened", "QUALYS_LOCAL_SECONDS"),
    ),
    semantic_mapping=(
        ("Title", "title"),
        ("Threat", "source_description"),
        ("Impact", "source_impact"),
        ("Solution", "source_recommendation"),
        ("Category", "source_category"),
        ("Type", "source_type"),
    ),
    optional_semantic_fields=frozenset(
        {
            "source_description",
            "source_impact",
            "source_recommendation",
            "source_category",
            "source_type",
        }
    ),
    cve_separators=(",",),
    cve_maximum_count=MAX_CVES,
    cve_maximum_token_bytes=MAX_CVE_TOKEN_BYTES,
    parser_key="qualys-technical-report-csv",
    parser_version="1.0.0",
    mapping_version=1,
    occurrence_semantics_key="QUALYS_LAST_DETECTED_LOCAL",
    occurrence_semantics_version=1,
    occurrence_identity_version=2,
    occurrence_fingerprint_version=2,
    occurrence_semantic_layout=(
        "definition_identity_sha256",
        "source_asset_identity_sha256",
        "exposure_identity_sha256",
        "observed_at_presence",
        "observed_at_local_datetime",
        "observed_at_zone_basis",
    ),
    record_terminator="CRLF",
)

QUALYS_SCAN_RESULTS_CSV_V1 = _contract(
    key=QUALYS_SCAN_RESULTS_CSV_V1_KEY,
    version=1,
    scanner_family="QUALYS",
    artifact_format="CSV",
    export_profile="SCAN_RESULTS",
    support_level=SupportLevel.CANONICALIZABLE,
    scope_completeness=ScopeCompleteness.UNKNOWN,
    source_tool_key="QUALYS",
    definition_authority_key="QUALYS_QID_CATALOG",
    definition_authority_registry_version=1,
    definition_kind="SCANNER_VULNERABILITY_DEFINITION",
    assessment_type="VULNERABILITY_SCAN",
    definition_id_kind="DECIMAL",
    header=QUALYS_SCAN_RESULTS_HEADER,
    header_search_start=2,
    header_search_end=16,
    trailer_record_count=2,
    required_markers=("Result Errors", "Result Debug"),
    optional_markers=("Launch Date",),
    forbidden_markers=("First Detected", "Last Detected", "Times Detected"),
    definition_column="QID",
    title_column="Title",
    severity_column="Severity",
    cve_column="CVE ID",
    asset_columns=(
        ("IP", "IP_ADDRESS"),
        ("FQDN", "FQDN"),
        ("DNS", "DNS_NAME"),
        ("NetBIOS", "NETBIOS"),
    ),
    port_column="Port",
    protocol_column="Protocol",
    allowed_protocols=frozenset({"tcp", "udp"}),
    not_applicable_port_tokens=frozenset(),
    not_applicable_port_protocol_pairs=frozenset(),
    empty_equals_absent_fields=frozenset({"port", "transport_protocol"}),
    evidence_column="Results",
    occurrence_strategy=OccurrenceStrategy.NONE,
    occurrence_column=None,
    occurrence_id_kind=None,
    occurrence_timestamp_column=None,
    allow_external_occurrence_context=True,
    timestamp_rules=(),
    semantic_mapping=(
        ("Title", "title"),
        ("Threat", "source_description"),
        ("Impact", "source_impact"),
        ("Solution", "source_recommendation"),
        ("Category", "source_category"),
        ("Type", "source_type"),
    ),
    optional_semantic_fields=frozenset(
        {
            "source_description",
            "source_impact",
            "source_recommendation",
            "source_category",
            "source_type",
        }
    ),
    cve_separators=(",",),
    cve_maximum_count=MAX_CVES,
    cve_maximum_token_bytes=MAX_CVE_TOKEN_BYTES,
    parser_key="qualys-scan-results-csv",
    parser_version="1.0.0",
    mapping_version=1,
    occurrence_semantics_key="QUALYS_SCAN_RESULTS_OCCURRENCE_NONE",
    occurrence_semantics_version=1,
    occurrence_identity_version=2,
    occurrence_fingerprint_version=2,
    occurrence_semantic_layout=(),
    record_terminator="CRLF",
)

CSV_CONTRACTS = (
    TENABLE_CSV_V1,
    OPENVAS_CSV_V1,
    QUALYS_TECHNICAL_REPORT_CSV_V1,
    QUALYS_SCAN_RESULTS_CSV_V1,
)


@dataclass(frozen=True, slots=True)
class RawCsvRecord:
    byte_start: int
    data: bytes
    terminator: bytes
    logical_record_ordinal: int

    @property
    def locator(self) -> dict[str, int | str]:
        return {
            "byte_length": len(self.data),
            "byte_start": self.byte_start,
            "kind": "CSV_LOGICAL_RECORD_V1",
            "logical_record_ordinal": self.logical_record_ordinal,
        }


@dataclass(frozen=True, slots=True)
class CanonicalField:
    state: PresenceState
    raw_bytes: bytes | None = None
    normalized: str | int | None = None
    raw_reference: RawValueReference | None = None

    def identity_field(self) -> IdentityField:
        return IdentityField(self.state, self.normalized)


@dataclass(frozen=True, slots=True)
class CanonicalTimestamp:
    field: CanonicalField
    local_datetime: str | None = None
    precision: str | None = None
    zone_basis: str | None = None
    offset: str | None = None
    zone_name: str | None = None
    instant_utc: str | None = None
    source_text_sha256: bytes | None = None


@dataclass(frozen=True, slots=True)
class CanonicalAssetSelector:
    source_column: str
    identifier_type: str
    field: CanonicalField


@dataclass(frozen=True, slots=True)
class CsvIdentitySet:
    definition_sha256: bytes | None
    source_asset_sha256: bytes | None
    exposure_sha256: bytes | None
    source_finding_sha256: bytes | None
    source_occurrence_sha256: bytes | None
    occurrence_fingerprint_sha256: bytes | None
    evidence_fingerprint_sha256: bytes | None
    material_fingerprint_sha256: bytes


@dataclass(frozen=True, slots=True)
class CanonicalCsvRow:
    contract_key: str
    contract_version: int
    contract_descriptor_sha256: bytes
    parser_key: str
    parser_version: str
    mapping_version: int
    source_instance_id: UUID
    source_namespace: str
    classification: str
    classification_projection_state: str
    record_sequence: int
    raw_locator: dict[str, int | str]
    raw_record_sha256: bytes
    artifact_sha256: bytes
    raw_values: MappingProxyType[str, CanonicalField]
    definition_id: CanonicalField
    title: CanonicalField
    reported_severity: CanonicalField
    semantic_fields: MappingProxyType[str, CanonicalField]
    cve_ids: tuple[str, ...]
    asset_selectors: tuple[CanonicalAssetSelector, ...]
    port: CanonicalField
    protocol: CanonicalField
    timestamps: MappingProxyType[str, CanonicalTimestamp]
    evidence: CanonicalField
    source_occurrence_id: CanonicalField
    source_run_id: CanonicalField
    source_observed_at: CanonicalTimestamp
    processability: CanonicalProcessabilityV1
    issues: tuple[CanonicalIssueV1, ...]
    occurrence_strategy: OccurrenceStrategy
    identities: CsvIdentitySet

    @staticmethod
    def _field_projection(
        field: CanonicalField, *, include_normalized: bool = True
    ) -> dict[str, Any]:
        result: dict[str, Any] = {"state": field.state.value}
        if field.raw_bytes is not None:
            result["raw_sha256"] = hashlib.sha256(field.raw_bytes).hexdigest()
        if field.raw_reference is not None:
            result["raw_reference"] = {
                "private_reference": field.raw_reference.private_reference,
                "sha256": field.raw_reference.sha256.hex(),
                "size_bytes": field.raw_reference.size_bytes,
            }
        if include_normalized and field.normalized is not None:
            result["normalized"] = field.normalized
        return result

    @staticmethod
    def _identity_projection(value: bytes | None) -> dict[str, str]:
        return {"state": "ABSENT"} if value is None else {"sha256": value.hex(), "state": "PRESENT"}

    def canonical_payload(self) -> dict[str, Any]:
        """Proyección cerrada y determinista, sin reserializar el raw record."""
        timestamps: dict[str, Any] = {}
        for name, timestamp in self.timestamps.items():
            value: dict[str, Any] = {"field": self._field_projection(timestamp.field)}
            if timestamp.local_datetime is not None:
                value["local_datetime"] = timestamp.local_datetime
            if timestamp.precision is not None:
                value["precision"] = timestamp.precision
            if timestamp.zone_basis is not None:
                value["zone_basis"] = timestamp.zone_basis
            value["offset"] = (
                {"state": "ABSENT"}
                if timestamp.offset is None
                else {"state": "PRESENT", "value": timestamp.offset}
            )
            value["zone_name"] = (
                {"state": "ABSENT"}
                if timestamp.zone_name is None
                else {"state": "PRESENT", "value": timestamp.zone_name}
            )
            value["instant_utc"] = (
                {"state": "ABSENT"}
                if timestamp.instant_utc is None
                else {"state": "PRESENT", "value": timestamp.instant_utc}
            )
            value["source_text_sha256"] = (
                {"state": "ABSENT"}
                if timestamp.source_text_sha256 is None
                else {"state": "PRESENT", "value": timestamp.source_text_sha256.hex()}
            )
            timestamps[name] = value
        return {
            "asset_selectors": [
                {
                    "field": self._field_projection(selector.field),
                    "identifier_type": selector.identifier_type,
                    "source_column": selector.source_column,
                }
                for selector in self.asset_selectors
            ],
            "classification": self.classification,
            "classification_projection_state": self.classification_projection_state,
            "contract": {
                "descriptor_sha256": self.contract_descriptor_sha256.hex(),
                "key": self.contract_key,
                "version": self.contract_version,
            },
            "cve_ids": list(self.cve_ids),
            "definition": {
                "id": self._field_projection(self.definition_id),
                "reported_severity": self._field_projection(self.reported_severity),
                "semantic_fields": {
                    name: self._field_projection(field)
                    for name, field in self.semantic_fields.items()
                },
                "title": self._field_projection(self.title),
            },
            "evidence": self._field_projection(self.evidence, include_normalized=False),
            "exposure": {
                "port": self._field_projection(self.port),
                "protocol": self._field_projection(self.protocol),
            },
            "identities": {
                "definition": self._identity_projection(self.identities.definition_sha256),
                "exposure": self._identity_projection(self.identities.exposure_sha256),
                "occurrence_fingerprint": self._identity_projection(
                    self.identities.occurrence_fingerprint_sha256
                ),
                "source_finding": self._identity_projection(self.identities.source_finding_sha256),
                "source_asset": self._identity_projection(self.identities.source_asset_sha256),
                "source_occurrence": self._identity_projection(
                    self.identities.source_occurrence_sha256
                ),
                "evidence_fingerprint": self._identity_projection(
                    self.identities.evidence_fingerprint_sha256
                ),
                "material_fingerprint": self._identity_projection(
                    self.identities.material_fingerprint_sha256
                ),
            },
            "integrity": {
                "artifact_sha256": self.artifact_sha256.hex(),
                "locator": self.raw_locator,
                "raw_record_sha256": self.raw_record_sha256.hex(),
                "record_sequence": self.record_sequence,
            },
            "issues": [
                {
                    "code": issue.code,
                    "disposition_effect": issue.disposition_effect,
                    "field_path": issue.field_path.value,
                    "issue_sequence": issue.issue_sequence,
                    "phase": issue.phase,
                    "severity": issue.severity,
                }
                for issue in self.issues
            ],
            "occurrence": {
                "source_occurrence_id": self._field_projection(self.source_occurrence_id),
                "source_run_id": self._field_projection(self.source_run_id),
                "source_observed_at": {
                    "field": self._field_projection(self.source_observed_at.field),
                    "instant_utc": (
                        {"state": "ABSENT"}
                        if self.source_observed_at.instant_utc is None
                        else {"state": "PRESENT", "value": self.source_observed_at.instant_utc}
                    ),
                    "local_datetime": (
                        {"state": "ABSENT"}
                        if self.source_observed_at.local_datetime is None
                        else {
                            "state": "PRESENT",
                            "value": self.source_observed_at.local_datetime,
                        }
                    ),
                    "zone_basis": (
                        {"state": "ABSENT"}
                        if self.source_observed_at.zone_basis is None
                        else {"state": "PRESENT", "value": self.source_observed_at.zone_basis}
                    ),
                },
                "strategy": self.occurrence_strategy.value,
                "timestamps": timestamps,
            },
            "processability": self.processability.model_dump(mode="json"),
            "provenance": {
                "mapping_version": self.mapping_version,
                "parser_key": self.parser_key,
                "parser_version": self.parser_version,
                "source_instance_id": self.source_instance_id,
                "source_namespace": self.source_namespace,
            },
            "raw_fields": {
                name: self._field_projection(field, include_normalized=False)
                for name, field in self.raw_values.items()
            },
            "schema": {"name": "TIVM_MULTISCANNER_CSV_CANONICAL_ROW", "version": 1},
        }

    def canonical_bytes(self) -> bytes:
        return canonical_json_bytes(self.canonical_payload())

    @property
    def canonical_sha256(self) -> bytes:
        return hashlib.sha256(self.canonical_bytes()).digest()


@dataclass(frozen=True, slots=True)
class ParsedCsvArtifact:
    contract: CsvContract
    artifact_sha256: bytes
    records: tuple[CanonicalCsvRow, ...]


@dataclass(frozen=True, slots=True)
class CsvDryRunSummary:
    contract_key: str
    logical_records: int
    accepted: int
    processable: int
    not_processable: int
    issues: int
    issues_by_code: dict[str, int]
    not_processable_causes: dict[str, int]
    unique_definitions: int
    asset_selectors: int
    unique_exposures: int
    strong_occurrences: int
    fallback_occurrences: int
    unsafe_occurrences: int
    empty_ports: int
    zero_ports: int
    numeric_ports: int
    empty_protocols: int
    invalid_values: int


def _frame_csv_records(content: bytes) -> tuple[RawCsvRecord, ...]:
    records: list[RawCsvRecord] = []
    start = 0
    index = 0
    quoted = False
    field_start = True
    after_quote = False
    ordinal = 1
    while index < len(content):
        byte = content[index]
        if quoted:
            if byte != 0x22:
                index += 1
                continue
            if index + 1 < len(content) and content[index + 1] == 0x22:
                index += 2
                continue
            quoted = False
            after_quote = True
            index += 1
            continue
        if after_quote and byte not in {0x2C, 0x0A, 0x0D}:
            raise CsvContractError(
                "MALFORMED_CSV", "CSV has bytes after a closing quote before a delimiter."
            )
        if byte == 0x22:
            if not field_start or after_quote:
                raise CsvContractError(
                    "MALFORMED_CSV", "CSV quote does not start at a valid field boundary."
                )
            quoted = True
            field_start = False
            index += 1
            continue
        if byte == 0x2C:
            field_start = True
            after_quote = False
            index += 1
            continue
        if byte in {0x0A, 0x0D}:
            end = index
            if byte == 0x0D and index + 1 < len(content) and content[index + 1] == 0x0A:
                index += 2
                terminator = b"\r\n"
            else:
                index += 1
                terminator = bytes([byte])
            records.append(RawCsvRecord(start, content[start:end], terminator, ordinal))
            ordinal += 1
            start = index
            field_start = True
            after_quote = False
            continue
        if after_quote:
            raise CsvContractError("MALFORMED_CSV", "CSV quoted field is malformed.")
        field_start = False
        index += 1
    if quoted:
        raise CsvContractError("MALFORMED_CSV", "CSV contains an unterminated quoted field.")
    if start < len(content):
        records.append(RawCsvRecord(start, content[start:], b"", ordinal))
    if not records:
        raise CsvContractError("UNSUPPORTED_SOURCE_CONTRACT", "CSV artifact is empty.")
    return tuple(records)


def _parse_record(record: RawCsvRecord) -> tuple[str, ...]:
    if not record.data:
        return ()
    text = record.data.decode("utf-8", errors="surrogateescape")
    try:
        rows = list(csv.reader(io.StringIO(text, newline=""), strict=True))
    except csv.Error as exc:
        raise CsvContractError("MALFORMED_CSV", "CSV logical record is malformed.") from exc
    if len(rows) != 1:
        raise CsvContractError("MALFORMED_CSV", "CSV framing produced an invalid record.")
    return tuple(rows[0])


def _strict_header(record: RawCsvRecord) -> tuple[str, ...] | None:
    values = _parse_record(record)
    if any(_has_surrogate(value) for value in values):
        return None
    return tuple(values)


def _has_surrogate(value: str) -> bool:
    return any(0xDC80 <= ord(character) <= 0xDCFF for character in value)


@dataclass(frozen=True, slots=True)
class _ContractMatch:
    contract: CsvContract
    header_index: int
    body_end: int


def _matches_contract(
    records: Sequence[RawCsvRecord], contract: CsvContract
) -> _ContractMatch | None:
    expected_terminator = b"\r\n" if contract.record_terminator == "CRLF" else b"\n"
    if any(
        record.terminator != expected_terminator
        and not (index == len(records) - 1 and record.terminator == b"")
        for index, record in enumerate(records)
    ):
        return None
    start = contract.header_search_start - 1
    stop = min(contract.header_search_end, len(records))
    candidates = [
        index for index in range(start, stop) if _strict_header(records[index]) == contract.header
    ]
    if len(candidates) != 1:
        return None
    header_index = candidates[0]
    header_set = set(contract.header)
    if not set(contract.required_markers).issubset(header_set):
        return None
    if set(contract.forbidden_markers) & header_set:
        return None
    body_end = len(records) - contract.trailer_record_count
    if body_end <= header_index + 1:
        return None
    if not all(
        len(_parse_record(record)) == len(contract.header)
        for record in records[header_index + 1 : body_end]
    ):
        return None
    return _ContractMatch(contract, header_index, body_end)


def _select_contract(
    content: bytes, *, contracts: Sequence[CsvContract]
) -> tuple[tuple[RawCsvRecord, ...], _ContractMatch]:
    if not content or len(content) > MAX_ARTIFACT_BYTES or content.startswith(b"\xef\xbb\xbf"):
        raise CsvContractError(
            "UNSUPPORTED_SOURCE_CONTRACT", "CSV artifact violates the encoding or size contract."
        )
    records = _frame_csv_records(content)
    candidates = tuple(
        match
        for contract in contracts
        if (match := _matches_contract(records, contract)) is not None
    )
    if not candidates:
        raise CsvContractError(
            "UNSUPPORTED_SOURCE_CONTRACT", "CSV does not match an enabled explicit contract."
        )
    if len(candidates) != 1:
        raise CsvContractError(
            "AMBIGUOUS_SOURCE_CONTRACT", "CSV matches more than one enabled explicit contract."
        )
    return records, candidates[0]


def detect_csv_contract(
    content: bytes, *, contracts: Sequence[CsvContract] = CSV_CONTRACTS
) -> CsvContract:
    _records, match = _select_contract(content, contracts=contracts)
    return match.contract


def _cell_bytes(value: str) -> bytes:
    return value.encode("utf-8", errors="surrogateescape")


def _field(value: str | None) -> CanonicalField:
    if value is None:
        return CanonicalField(PresenceState.ABSENT)
    raw = _cell_bytes(value)
    if len(raw) > MAX_FIELD_BYTES or _has_surrogate(value):
        return CanonicalField(PresenceState.INVALID, raw_bytes=raw)
    if value == "":
        return CanonicalField(PresenceState.EMPTY, raw_bytes=raw)
    return CanonicalField(PresenceState.PRESENT, raw_bytes=raw, normalized=value)


def _normalized_text(
    value: str | None, *, maximum_bytes: int = MAX_SEMANTIC_BYTES
) -> CanonicalField:
    field = _field(value)
    if field.state is not PresenceState.PRESENT:
        return field
    normalized = str(field.normalized).strip()
    if not normalized:
        return CanonicalField(PresenceState.EMPTY, raw_bytes=field.raw_bytes)
    if len(normalized.encode("utf-8")) > maximum_bytes:
        return CanonicalField(PresenceState.INVALID, raw_bytes=field.raw_bytes)
    return CanonicalField(PresenceState.PRESENT, field.raw_bytes, normalized)


def _externalized_field(
    field: CanonicalField, *, record_sequence: int, source_column: str
) -> CanonicalField:
    raw = field.raw_bytes or b""
    return CanonicalField(
        PresenceState.INVALID,
        raw_bytes=raw,
        raw_reference=RawValueReference(
            private_reference=f"raw-record:{record_sequence}:field:{source_column}",
            size_bytes=len(raw),
            sha256=hashlib.sha256(raw).digest(),
        ),
    )


def _port_field(
    value: str | None, *, protocol_value: str | None, contract: CsvContract
) -> CanonicalField:
    field = _normalized_text(value, maximum_bytes=32)
    if field.state is not PresenceState.PRESENT:
        return field
    token = str(field.normalized)
    if token in contract.not_applicable_port_tokens:
        protocol_token = (protocol_value or "").strip().lower()
        if (token, protocol_token) not in contract.not_applicable_port_protocol_pairs:
            return CanonicalField(PresenceState.INVALID, raw_bytes=field.raw_bytes)
        return CanonicalField(PresenceState.NOT_APPLICABLE, raw_bytes=field.raw_bytes)
    if not token.isascii() or not token.isdecimal():
        return CanonicalField(PresenceState.INVALID, raw_bytes=field.raw_bytes)
    port = int(token)
    if not 0 <= port <= 65_535:
        return CanonicalField(PresenceState.INVALID, raw_bytes=field.raw_bytes)
    return CanonicalField(PresenceState.PRESENT, field.raw_bytes, port)


def _protocol_field(value: str | None, *, contract: CsvContract) -> CanonicalField:
    field = _normalized_text(value, maximum_bytes=32)
    if field.state is not PresenceState.PRESENT:
        return field
    token = str(field.normalized).lower()
    if token not in contract.allowed_protocols:
        return CanonicalField(PresenceState.INVALID, raw_bytes=field.raw_bytes)
    return CanonicalField(PresenceState.PRESENT, field.raw_bytes, token)


def _definition_field(value: str | None, *, contract: CsvContract) -> CanonicalField:
    field = _normalized_text(value, maximum_bytes=128)
    if field.state is not PresenceState.PRESENT:
        return CanonicalField(PresenceState.INVALID, raw_bytes=field.raw_bytes)
    token = str(field.normalized)
    validators = {"DECIMAL": _DECIMAL_ID_PATTERN, "OID": _OID_PATTERN}
    valid = validators[contract.definition_id_kind].fullmatch(token) is not None
    return field if valid else CanonicalField(PresenceState.INVALID, raw_bytes=field.raw_bytes)


def _asset_field(value: str | None, kind: str) -> CanonicalField:
    field = _normalized_text(value, maximum_bytes=2_048)
    if field.state is not PresenceState.PRESENT:
        return field
    token = str(field.normalized)
    try:
        if kind == "IP_ADDRESS" or kind == "AUTO_HOST":
            normalized = str(ipaddress.ip_address(token))
            kind = "IP_ADDRESS"
        else:
            raise ValueError
    except ValueError:
        if kind == "IP_ADDRESS":
            return CanonicalField(PresenceState.INVALID, raw_bytes=field.raw_bytes)
        normalized = token.removesuffix(".").casefold()
        if len(normalized) > 253 or _HOST_PATTERN.fullmatch(normalized) is None:
            return CanonicalField(PresenceState.INVALID, raw_bytes=field.raw_bytes)
    return CanonicalField(PresenceState.PRESENT, field.raw_bytes, normalized)


def _effective_asset_kind(declared: str, field: CanonicalField) -> str:
    if declared != "AUTO_HOST" or field.state is not PresenceState.PRESENT:
        return declared
    try:
        ipaddress.ip_address(str(field.normalized))
    except ValueError:
        return "SOURCE_HOSTNAME"
    return "IP_ADDRESS"


def _asset_identity(
    selectors: Sequence[CanonicalAssetSelector], *, contract: CsvContract, source_namespace: str
) -> bytes | None:
    selected = next(
        (
            selector
            for selector in selectors
            if selector.field.state is PresenceState.PRESENT
            and (
                contract.key not in _IP_ONLY_SOURCE_ASSET_CONTRACT_KEYS
                or selector.identifier_type == "IP_ADDRESS"
            )
        ),
        None,
    )
    if selected is None:
        return None
    kind = selected.identifier_type
    strength = IdentityStrength.CONTEXTUAL if kind == "IP_ADDRESS" else IdentityStrength.WEAK
    namespace = None if kind == "IP_ADDRESS" else source_namespace
    normalizer = "IP_CANONICAL_V1" if kind == "IP_ADDRESS" else f"{kind}_CASEFOLD_V1"
    selector_contract = SourceAssetSelectorContract(
        identifier_type=kind,
        allowed_states=frozenset({PresenceState.PRESENT}),
        namespace=namespace,
        normalizer_key=normalizer,
        normalizer_version=1,
        minimum=1,
        maximum=1,
        identity_strength=strength,
        participates_in_identity=True,
        participates_in_occurrence=True,
    )
    identity_contract = SourceAssetIdentityContract(
        manifest_key=contract.key,
        manifest_version=contract.version,
        selectors=(selector_contract,),
    )
    identifier = SourceAssetIdentifier(
        identifier_type=kind,
        namespace=namespace,
        normalizer_key=normalizer,
        normalizer_version=1,
        normalized_value=str(selected.field.normalized),
        identity_strength=strength,
    )
    return source_asset_identity_v1(
        (SourceAssetSelector(kind, PresenceState.PRESENT, (identifier,)),),
        contract=identity_contract,
    )


def _timestamp(value: str | None, *, rule: TimestampRule) -> CanonicalTimestamp:
    field = _normalized_text(value, maximum_bytes=256)
    if field.state is not PresenceState.PRESENT:
        return CanonicalTimestamp(field)
    raw = str(field.normalized)
    source_hash = hashlib.sha256(field.raw_bytes or b"").digest()
    try:
        if rule.format_key == "QUALYS_LOCAL_SECONDS":
            parsed = datetime.strptime(raw, "%m/%d/%Y %H:%M:%S")
            return CanonicalTimestamp(
                field=field,
                local_datetime=parsed.isoformat(timespec="seconds"),
                precision="SECOND",
                zone_basis="UNSPECIFIED",
                source_text_sha256=source_hash,
            )
        if rule.format_key != "ISO8601":
            raise ValueError
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        precision = "MICROSECOND" if parsed.microsecond else "SECOND"
        if parsed.tzinfo is None:
            return CanonicalTimestamp(
                field=field,
                local_datetime=parsed.isoformat(
                    timespec="microseconds" if parsed.microsecond else "seconds"
                ),
                precision=precision,
                zone_basis="UNSPECIFIED",
                source_text_sha256=source_hash,
            )
        delta = parsed.utcoffset()
        if delta is None:
            raise ValueError
        total_minutes = int(delta.total_seconds() // 60)
        sign = "+" if total_minutes >= 0 else "-"
        absolute = abs(total_minutes)
        offset = f"{sign}{absolute // 60:02d}:{absolute % 60:02d}"
        instant = parsed.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
        return CanonicalTimestamp(
            field=field,
            local_datetime=parsed.replace(tzinfo=None).isoformat(
                timespec="microseconds" if parsed.microsecond else "seconds"
            ),
            precision=precision,
            zone_basis="EXPLICIT_OFFSET",
            offset=offset,
            instant_utc=instant,
            source_text_sha256=source_hash,
        )
    except ValueError:
        return CanonicalTimestamp(
            CanonicalField(PresenceState.INVALID, field.raw_bytes),
            source_text_sha256=source_hash,
        )


def _source_occurrence_field(value: str | None, *, kind: str | None) -> CanonicalField:
    field = _normalized_text(value, maximum_bytes=500)
    if field.state is not PresenceState.PRESENT:
        return field
    if kind != "UUID":
        return field
    try:
        normalized = str(UUID(str(field.normalized)))
    except (ValueError, AttributeError):
        return CanonicalField(PresenceState.INVALID, raw_bytes=field.raw_bytes)
    return CanonicalField(PresenceState.PRESENT, field.raw_bytes, normalized)


def _source_run_field(value: str | None) -> CanonicalField:
    field = _normalized_text(value, maximum_bytes=500)
    if field.state is not PresenceState.PRESENT:
        return field
    normalized = str(field.normalized)
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in normalized):
        return CanonicalField(PresenceState.INVALID, raw_bytes=field.raw_bytes)
    return field


def _material_field(field: CanonicalField) -> dict[str, Any]:
    result: dict[str, Any] = {"state": field.state.value}
    if field.normalized is not None:
        result["normalized"] = field.normalized
    return result


def _cves(field: CanonicalField, *, contract: CsvContract) -> tuple[tuple[str, ...], bool]:
    if field.state is not PresenceState.PRESENT:
        return (), False
    separator = "|".join(re.escape(value) for value in contract.cve_separators)
    tokens = re.split(separator, str(field.normalized)) if separator else [str(field.normalized)]
    values: set[str] = set()
    invalid = False
    for raw_token in tokens:
        token = raw_token.strip()
        if not token:
            continue
        normalized = token.upper()
        if (
            len(normalized.encode("utf-8")) > contract.cve_maximum_token_bytes
            or _CVE_PATTERN.fullmatch(normalized) is None
        ):
            invalid = True
            continue
        values.add(normalized)
    ordered = tuple(sorted(values, key=str.encode))
    if len(ordered) > contract.cve_maximum_count:
        return (), True
    return ordered, invalid


def qualys_observed_at_semantic_bytes_v2(
    *,
    definition_sha256: bytes,
    source_asset_sha256: bytes,
    exposure_sha256: bytes,
    timestamp: CanonicalTimestamp,
) -> bytes:
    if timestamp.local_datetime is None or timestamp.zone_basis is None:
        raise ValueError("fallback occurrence requires a valid contract timestamp")
    if any(
        not isinstance(value, bytes) or len(value) != 32
        for value in (definition_sha256, source_asset_sha256, exposure_sha256)
    ):
        raise ValueError("fallback occurrence identities must contain 32 bytes")
    return (
        definition_sha256
        + source_asset_sha256
        + exposure_sha256
        + presence_token(PresenceState.PRESENT)
        + lp_utf8(timestamp.local_datetime)
        + lp_utf8(timestamp.zone_basis)
    )


def _issue(
    issues: list[CanonicalIssueV1],
    code: UniversalIssueCode,
    field_path: str,
    *,
    issue_sequence: int,
    phase: IssuePhase = IssuePhase.CANONICALIZE,
    severity: IssueSeverity = IssueSeverity.ERROR,
    disposition_effect: str = "OBSERVATION_NOT_PROCESSABLE",
) -> None:
    issues.append(
        CanonicalIssueV1(
            issue_sequence=issue_sequence,
            code=code,
            field_path=TextFieldValueV1(state=PresenceState.PRESENT, value=field_path),
            phase=phase,
            severity=severity,
            disposition_effect=disposition_effect,
        )
    )


def _canonicalize_row(
    values: tuple[str, ...],
    raw: RawCsvRecord,
    *,
    sequence: int,
    contract: CsvContract,
    artifact_sha256: bytes,
    source_instance_id: UUID,
    source_namespace: str,
    source_run_id: str | None,
    source_observed_at: str | None,
    issue_sequence_start: int,
) -> CanonicalCsvRow:
    source = dict(zip(contract.header, values, strict=True))
    raw_values = {name: _field(value) for name, value in source.items()}
    issues: list[CanonicalIssueV1] = []

    def add_issue(
        code: UniversalIssueCode,
        field_path: str,
        *,
        phase: IssuePhase = IssuePhase.CANONICALIZE,
        severity: IssueSeverity = IssueSeverity.ERROR,
        disposition_effect: str = "OBSERVATION_NOT_PROCESSABLE",
    ) -> None:
        _issue(
            issues,
            code,
            field_path,
            issue_sequence=issue_sequence_start + len(issues),
            phase=phase,
            severity=severity,
            disposition_effect=disposition_effect,
        )

    definition = _definition_field(source.get(contract.definition_column), contract=contract)
    if definition.state is not PresenceState.PRESENT:
        add_issue(
            UniversalIssueCode.DEFINITION_IDENTITY_UNAVAILABLE,
            "definition.source_definition_id",
        )
    title = _normalized_text(source.get(contract.title_column))
    if title.state is not PresenceState.PRESENT or len(str(title.normalized or "")) > (
        MAX_TITLE_CHARACTERS
    ):
        title = _externalized_field(
            CanonicalField(PresenceState.INVALID, title.raw_bytes),
            record_sequence=sequence,
            source_column=contract.title_column,
        )
        add_issue(UniversalIssueCode.REQUIRED_FIELD_INVALID, "definition.title")

    semantic_fields: dict[str, CanonicalField] = {}
    for column, target in contract.semantic_mapping:
        value = _normalized_text(source.get(column))
        if value.state is PresenceState.INVALID:
            value = _externalized_field(value, record_sequence=sequence, source_column=column)
        semantic_fields[target] = value
        if value.state is PresenceState.INVALID:
            add_issue(
                UniversalIssueCode.CLASSIFICATION_PROJECTION_NOT_EVALUABLE,
                f"definition.{target}",
                phase=IssuePhase.CLASSIFY,
                severity=IssueSeverity.WARNING,
                disposition_effect="PROJECTION_NOT_EVALUABLE",
            )

    reported_severity = _normalized_text(source.get(contract.severity_column), maximum_bytes=64)
    if reported_severity.state is PresenceState.INVALID:
        reported_severity = _externalized_field(
            reported_severity,
            record_sequence=sequence,
            source_column=contract.severity_column,
        )
        add_issue(
            UniversalIssueCode.CLASSIFICATION_PROJECTION_NOT_EVALUABLE,
            "definition.reported_severity",
            phase=IssuePhase.CLASSIFY,
            severity=IssueSeverity.WARNING,
            disposition_effect="PROJECTION_NOT_EVALUABLE",
        )

    cve_field = _normalized_text(source.get(contract.cve_column))
    cves, cve_invalid = _cves(cve_field, contract=contract)
    if cve_field.state is PresenceState.INVALID or cve_invalid:
        add_issue(
            UniversalIssueCode.CLASSIFICATION_PROJECTION_NOT_EVALUABLE,
            "definition.cve_ids",
            phase=IssuePhase.CLASSIFY,
            severity=IssueSeverity.WARNING,
            disposition_effect="PROJECTION_NOT_EVALUABLE",
        )
    if len(cves) > 1:
        add_issue(
            UniversalIssueCode.MULTIPLE_CVE_ASSOCIATIONS,
            "definition.cve_ids",
            severity=IssueSeverity.INFO,
            disposition_effect="NONE",
        )

    selectors_list: list[CanonicalAssetSelector] = []
    for column, declared_kind in contract.asset_columns:
        field = _asset_field(source.get(column), declared_kind)
        kind = _effective_asset_kind(declared_kind, field)
        selectors_list.append(CanonicalAssetSelector(column, kind, field))
        if field.state is PresenceState.INVALID:
            add_issue(
                UniversalIssueCode.CLASSIFICATION_PROJECTION_NOT_EVALUABLE,
                f"asset.{column}",
                phase=IssuePhase.CLASSIFY,
                severity=IssueSeverity.WARNING,
                disposition_effect="PROJECTION_NOT_EVALUABLE",
            )
    selectors = tuple(selectors_list)
    source_asset_sha = _asset_identity(
        selectors, contract=contract, source_namespace=source_namespace
    )
    if source_asset_sha is None:
        add_issue(
            UniversalIssueCode.SOURCE_ASSET_IDENTITY_UNAVAILABLE,
            "asset.source_asset_selectors",
        )

    port = _port_field(
        source.get(contract.port_column) if contract.port_column is not None else None,
        protocol_value=(
            source.get(contract.protocol_column) if contract.protocol_column is not None else None
        ),
        contract=contract,
    )
    protocol = _protocol_field(
        source.get(contract.protocol_column) if contract.protocol_column is not None else None,
        contract=contract,
    )
    if contract.port_column is None:
        port = CanonicalField(PresenceState.ABSENT)
    if contract.protocol_column is None:
        protocol = CanonicalField(PresenceState.ABSENT)
    exposure_sha: bytes | None = None
    if PresenceState.INVALID in {port.state, protocol.state}:
        if port.state is PresenceState.INVALID:
            add_issue(UniversalIssueCode.REQUIRED_FIELD_INVALID, "exposure.port")
        if protocol.state is PresenceState.INVALID:
            add_issue(
                UniversalIssueCode.REQUIRED_FIELD_INVALID,
                "exposure.transport_protocol",
            )
    else:
        exposure_sha = exposure_identity_v1(
            port=port.identity_field(),
            transport_protocol=protocol.identity_field(),
            application_service=IdentityField(PresenceState.ABSENT),
            url=IdentityField(PresenceState.ABSENT),
            tls_enabled=IdentityField(PresenceState.ABSENT),
            protocol_name=IdentityField(PresenceState.ABSENT),
            protocol_version=IdentityField(PresenceState.ABSENT),
            empty_equals_absent_fields=contract.empty_equals_absent_fields,
        )

    timestamps = {
        rule.column: _timestamp(source.get(rule.column), rule=rule)
        for rule in contract.timestamp_rules
    }
    for column, value in timestamps.items():
        if value.field.state is PresenceState.INVALID:
            add_issue(
                UniversalIssueCode.SOURCE_TIMESTAMP_INCONSISTENT,
                f"occurrence.{column}",
                severity=IssueSeverity.ERROR,
                disposition_effect=(
                    "OBSERVATION_NOT_PROCESSABLE"
                    if column == contract.occurrence_timestamp_column
                    else "PROJECTION_NOT_EVALUABLE"
                ),
            )
        elif column == contract.occurrence_timestamp_column and value.zone_basis == "UNSPECIFIED":
            add_issue(
                UniversalIssueCode.SOURCE_TIMEZONE_UNSPECIFIED,
                f"occurrence.{column}",
                severity=IssueSeverity.INFO,
                disposition_effect="NONE",
            )

    definition_sha = (
        definition_identity_v1(contract.definition_authority_key, str(definition.normalized))
        if definition.state is PresenceState.PRESENT
        else None
    )
    source_finding_sha = None
    if definition_sha is not None and source_asset_sha is not None and exposure_sha is not None:
        source_finding_sha = source_finding_identity_v1(
            contract_key=contract.key,
            contract_version=contract.version,
            source_instance_id=source_instance_id,
            source_namespace=source_namespace,
            definition_identity_sha256=definition_sha,
            source_asset_identity_sha256=source_asset_sha,
            exposure_identity_sha256=exposure_sha,
        )

    source_run = _source_run_field(source_run_id)
    observed_context = _timestamp(
        source_observed_at,
        rule=TimestampRule("source_observed_at", "ISO8601"),
    )
    strong_occurrence: bytes | None = None
    fallback_occurrence: bytes | None = None
    source_occurrence_id = CanonicalField(PresenceState.ABSENT)
    selected_strategy = OccurrenceStrategy.NONE
    identity_inputs = (definition_sha, source_asset_sha, exposure_sha)
    if contract.occurrence_strategy is OccurrenceStrategy.STRONG_ID:
        occurrence = _source_occurrence_field(
            source.get(contract.occurrence_column or ""),
            kind=contract.occurrence_id_kind,
        )
        source_occurrence_id = occurrence
        if occurrence.state is PresenceState.PRESENT:
            strong_occurrence = strong_occurrence_v1(
                contract_key=contract.key,
                contract_version=contract.version,
                source_instance_id=source_instance_id,
                source_namespace=source_namespace,
                normalized_source_occurrence_id=str(occurrence.normalized),
            )
            selected_strategy = OccurrenceStrategy.STRONG_ID
        elif occurrence.state is PresenceState.INVALID:
            add_issue(
                UniversalIssueCode.INVALID_SOURCE_OCCURRENCE_ID,
                "occurrence.source_occurrence_id",
            )
        else:
            add_issue(
                UniversalIssueCode.MISSING_OCCURRENCE_BASIS,
                "occurrence.source_occurrence_id",
            )
    elif contract.occurrence_strategy is OccurrenceStrategy.CONTRACT_TIMESTAMP:
        timestamp = timestamps.get(contract.occurrence_timestamp_column or "")
        if (
            all(value is not None for value in identity_inputs)
            and timestamp is not None
            and timestamp.local_datetime is not None
            and timestamp.zone_basis is not None
        ):
            fallback_occurrence = functional_occurrence_v1(
                contract_key=contract.key,
                contract_version=contract.version,
                source_instance_id=source_instance_id,
                source_namespace=source_namespace,
                definition_identity_sha256=definition_sha,
                source_asset_identity_sha256=source_asset_sha,
                exposure_identity_sha256=exposure_sha,
                basis="CONTRACT_TIMESTAMP",
                basis_value=timestamp.local_datetime,
                zone_basis=timestamp.zone_basis,
            )
            selected_strategy = OccurrenceStrategy.CONTRACT_TIMESTAMP
        elif timestamp is None or timestamp.field.state in {
            PresenceState.ABSENT,
            PresenceState.EMPTY,
        }:
            add_issue(
                UniversalIssueCode.MISSING_OCCURRENCE_BASIS,
                "occurrence.observed_at_fingerprint",
            )
    else:
        if not contract.allow_external_occurrence_context:
            add_issue(UniversalIssueCode.MISSING_OCCURRENCE_BASIS, "occurrence")
        elif source_run_id is not None:
            if source_run.state is PresenceState.PRESENT:
                if all(value is not None for value in identity_inputs):
                    fallback_occurrence = functional_occurrence_v1(
                        contract_key=contract.key,
                        contract_version=contract.version,
                        source_instance_id=source_instance_id,
                        source_namespace=source_namespace,
                        definition_identity_sha256=definition_sha,
                        source_asset_identity_sha256=source_asset_sha,
                        exposure_identity_sha256=exposure_sha,
                        basis="SOURCE_RUN_ID",
                        basis_value=str(source_run.normalized),
                    )
                    selected_strategy = OccurrenceStrategy.SOURCE_RUN_ID
            else:
                add_issue(
                    UniversalIssueCode.INVALID_SOURCE_RUN_ID,
                    "occurrence.source_run_id",
                )
        elif source_observed_at is not None:
            if (
                observed_context.local_datetime is not None
                and observed_context.zone_basis is not None
            ):
                if all(value is not None for value in identity_inputs):
                    fallback_occurrence = functional_occurrence_v1(
                        contract_key=contract.key,
                        contract_version=contract.version,
                        source_instance_id=source_instance_id,
                        source_namespace=source_namespace,
                        definition_identity_sha256=definition_sha,
                        source_asset_identity_sha256=source_asset_sha,
                        exposure_identity_sha256=exposure_sha,
                        basis="SOURCE_OBSERVED_AT",
                        basis_value=observed_context.local_datetime,
                        zone_basis=observed_context.zone_basis,
                    )
                    selected_strategy = OccurrenceStrategy.SOURCE_OBSERVED_AT
            else:
                add_issue(
                    UniversalIssueCode.INVALID_SOURCE_OBSERVED_AT,
                    "occurrence.source_observed_at",
                )
        else:
            add_issue(UniversalIssueCode.MISSING_OCCURRENCE_BASIS, "occurrence")

    if strong_occurrence is not None and fallback_occurrence is not None:
        strong_occurrence = None
        fallback_occurrence = None
        selected_strategy = OccurrenceStrategy.NONE
        add_issue(
            UniversalIssueCode.AMBIGUOUS_OCCURRENCE_BASIS,
            "occurrence",
        )

    evidence = _field(source.get(contract.evidence_column))
    if evidence.state is PresenceState.INVALID:
        evidence = _externalized_field(
            evidence,
            record_sequence=sequence,
            source_column=contract.evidence_column,
        )
        add_issue(
            UniversalIssueCode.CLASSIFICATION_PROJECTION_NOT_EVALUABLE,
            "evidence",
            phase=IssuePhase.CLASSIFY,
            severity=IssueSeverity.WARNING,
            disposition_effect="PROJECTION_NOT_EVALUABLE",
        )

    evidence_fingerprint: bytes | None = None
    if evidence.raw_reference is not None:
        if hashlib.sha256(evidence.raw_bytes or b"").digest() != evidence.raw_reference.sha256:
            raise RuntimeError("private evidence hash verification failed")
        evidence_fingerprint = private_evidence_fingerprint_v1(
            digest=evidence.raw_reference.sha256,
            size_bytes=evidence.raw_reference.size_bytes,
        )
    elif evidence.state is PresenceState.PRESENT:
        evidence_fingerprint = inline_evidence_fingerprint_v1(evidence.raw_bytes or b"")

    material_fingerprint = material_fingerprint_v1(
        {
            "asset_selectors": [
                {
                    "identifier_type": selector.identifier_type,
                    "value": _material_field(selector.field),
                }
                for selector in selectors
            ],
            "contract_key": contract.key,
            "contract_version": contract.version,
            "cve_ids": list(cves),
            "definition_id": _material_field(definition),
            "port": _material_field(port),
            "protocol": _material_field(protocol),
            "reported_severity": _material_field(reported_severity),
            "semantic_fields": {
                name: _material_field(field) for name, field in semantic_fields.items()
            },
            "timestamps": {
                name: {
                    "local_datetime": value.local_datetime or "ABSENT",
                    "state": value.field.state.value,
                    "zone_basis": value.zone_basis or "ABSENT",
                }
                for name, value in timestamps.items()
            },
            "title": _material_field(title),
        }
    )

    basis_codes = tuple(
        sorted(
            {
                issue.code
                for issue in issues
                if issue.disposition_effect == "OBSERVATION_NOT_PROCESSABLE"
                and issue.code in UNIVERSAL_PROCESSABILITY_BASIS_CODES
            },
            key=lambda code: code.value.encode(),
        )
    )
    processability = CanonicalProcessabilityV1(
        state="NOT_PROCESSABLE" if basis_codes else "PROCESSABLE",
        basis_codes=basis_codes,
    )
    projection_state = (
        "NOT_EVALUABLE"
        if any(issue.disposition_effect == "PROJECTION_NOT_EVALUABLE" for issue in issues)
        else "EVALUABLE"
    )
    return CanonicalCsvRow(
        contract_key=contract.key,
        contract_version=contract.version,
        contract_descriptor_sha256=contract.descriptor_sha256,
        parser_key=contract.parser_key,
        parser_version=contract.parser_version,
        mapping_version=contract.mapping_version,
        source_instance_id=source_instance_id,
        source_namespace=source_namespace,
        classification="NOT_EVALUATED",
        classification_projection_state=projection_state,
        record_sequence=sequence,
        raw_locator=raw.locator,
        raw_record_sha256=hashlib.sha256(raw.data).digest(),
        artifact_sha256=artifact_sha256,
        raw_values=MappingProxyType(raw_values),
        definition_id=definition,
        title=title,
        reported_severity=reported_severity,
        semantic_fields=MappingProxyType(semantic_fields),
        cve_ids=cves,
        asset_selectors=selectors,
        port=port,
        protocol=protocol,
        timestamps=MappingProxyType(timestamps),
        evidence=evidence,
        source_occurrence_id=source_occurrence_id,
        source_run_id=source_run,
        source_observed_at=observed_context,
        processability=processability,
        issues=tuple(issues),
        occurrence_strategy=selected_strategy,
        identities=CsvIdentitySet(
            definition_sha,
            source_asset_sha,
            exposure_sha,
            source_finding_sha,
            strong_occurrence,
            fallback_occurrence,
            evidence_fingerprint,
            material_fingerprint,
        ),
    )


def parse_csv_artifact(
    content: bytes,
    *,
    source_instance_id: UUID,
    source_namespace: str,
    source_run_id: str | None = None,
    source_observed_at: str | None = None,
    contracts: Sequence[CsvContract] = CSV_CONTRACTS,
) -> ParsedCsvArtifact:
    if not isinstance(source_instance_id, UUID):
        raise TypeError("source_instance_id must be a UUID")
    if not isinstance(source_namespace, str):
        raise TypeError("source_namespace must be a string")
    if source_run_id is not None and not isinstance(source_run_id, str):
        raise TypeError("source_run_id must be a string or None")
    if source_observed_at is not None and not isinstance(source_observed_at, str):
        raise TypeError("source_observed_at must be a string or None")
    if source_instance_id.int == 0:
        raise CsvContractError("SOURCE_INSTANCE_INVALID", "Source instance is invalid.")
    if not source_namespace.strip() or not 1 <= len(source_namespace.encode("utf-8")) <= 128:
        raise CsvContractError("SOURCE_NAMESPACE_INVALID", "Source namespace is invalid.")
    framed, match = _select_contract(content, contracts=contracts)
    contract = match.contract
    source_records = framed[match.header_index + 1 : match.body_end]
    if not source_records or len(source_records) > MAX_RECORDS:
        raise CsvContractError("CSV_RECORD_LIMIT", "CSV record count violates its contract.")
    artifact_sha = hashlib.sha256(content).digest()
    rows: list[CanonicalCsvRow] = []
    issue_sequence = 1
    for sequence, raw in enumerate(source_records, 1):
        values = _parse_record(raw)
        if len(values) != len(contract.header):
            raise CsvContractError("MALFORMED_CSV", "CSV row width changed after detection.")
        rows.append(
            _canonicalize_row(
                values,
                raw,
                sequence=sequence,
                contract=contract,
                artifact_sha256=artifact_sha,
                source_instance_id=source_instance_id,
                source_namespace=source_namespace,
                source_run_id=source_run_id,
                source_observed_at=source_observed_at,
                issue_sequence_start=issue_sequence,
            )
        )
        issue_sequence += len(rows[-1].issues)
    return ParsedCsvArtifact(contract, artifact_sha, tuple(rows))


def summarize_csv_artifact(parsed: ParsedCsvArtifact) -> CsvDryRunSummary:
    rows = parsed.records

    def invalid_paths(row: CanonicalCsvRow) -> set[str]:
        paths = {
            f"raw.{name}"
            for name, field in row.raw_values.items()
            if field.state is PresenceState.INVALID
        }
        semantic_sources = {target: source for source, target in parsed.contract.semantic_mapping}
        for name, field in row.semantic_fields.items():
            source = semantic_sources[name]
            if field.state is PresenceState.INVALID and row.raw_values[source].state is not (
                PresenceState.INVALID
            ):
                paths.add(f"definition.{name}")
        for selector in row.asset_selectors:
            if (
                selector.field.state is PresenceState.INVALID
                and row.raw_values[selector.source_column].state is not PresenceState.INVALID
            ):
                paths.add(f"asset.{selector.source_column}")
        paths.update(
            f"timestamp.{name}"
            for name, timestamp in row.timestamps.items()
            if timestamp.field.state is PresenceState.INVALID
        )
        for name, field in (
            ("definition.id", row.definition_id),
            ("definition.title", row.title),
            ("definition.severity", row.reported_severity),
            ("evidence", row.evidence),
            ("exposure.port", row.port),
            ("exposure.protocol", row.protocol),
            ("occurrence.id", row.source_occurrence_id),
        ):
            source_name = {
                "definition.id": parsed.contract.definition_column,
                "definition.title": parsed.contract.title_column,
                "definition.severity": parsed.contract.severity_column,
                "evidence": parsed.contract.evidence_column,
                "exposure.port": parsed.contract.port_column,
                "exposure.protocol": parsed.contract.protocol_column,
                "occurrence.id": parsed.contract.occurrence_column,
            }[name]
            already_raw = (
                source_name is not None
                and row.raw_values[source_name].state is PresenceState.INVALID
            )
            if field.state is PresenceState.INVALID and not already_raw:
                paths.add(name)
        return paths

    issue_counts = Counter(issue.code.value for row in rows for issue in row.issues)
    fatal_issue_counts = Counter(
        issue.code.value
        for row in rows
        for issue in row.issues
        if issue.disposition_effect == "OBSERVATION_NOT_PROCESSABLE"
    )
    definitions = {
        row.identities.definition_sha256
        for row in rows
        if row.identities.definition_sha256 is not None
    }
    exposures = {
        row.identities.exposure_sha256 for row in rows if row.identities.exposure_sha256 is not None
    }
    return CsvDryRunSummary(
        contract_key=parsed.contract.key,
        logical_records=len(rows),
        accepted=len(rows),
        processable=sum(row.processability.state == "PROCESSABLE" for row in rows),
        not_processable=sum(row.processability.state == "NOT_PROCESSABLE" for row in rows),
        issues=sum(issue_counts.values()),
        issues_by_code=dict(sorted(issue_counts.items())),
        not_processable_causes=dict(sorted(fatal_issue_counts.items())),
        unique_definitions=len(definitions),
        asset_selectors=sum(
            selector.field.state is PresenceState.PRESENT
            for row in rows
            for selector in row.asset_selectors
        ),
        unique_exposures=len(exposures),
        strong_occurrences=sum(row.identities.source_occurrence_sha256 is not None for row in rows),
        fallback_occurrences=sum(
            row.identities.occurrence_fingerprint_sha256 is not None for row in rows
        ),
        unsafe_occurrences=sum(
            row.identities.source_occurrence_sha256 is None
            and row.identities.occurrence_fingerprint_sha256 is None
            for row in rows
        ),
        empty_ports=sum(row.port.state is PresenceState.EMPTY for row in rows),
        zero_ports=sum(
            row.port.state is PresenceState.PRESENT and row.port.normalized == 0 for row in rows
        ),
        numeric_ports=sum(row.port.state is PresenceState.PRESENT for row in rows),
        empty_protocols=sum(row.protocol.state is PresenceState.EMPTY for row in rows),
        invalid_values=sum(len(invalid_paths(row)) for row in rows),
    )


def descriptor_hashes(contracts: Iterable[CsvContract] = CSV_CONTRACTS) -> dict[str, str]:
    return {contract.key: contract.descriptor_sha256.hex() for contract in contracts}
