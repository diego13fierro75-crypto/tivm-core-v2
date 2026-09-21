"""Frontera física 0032 sobre PostgreSQL disposable."""

# ruff: noqa: E501

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.iam.tenant_context import set_tenant_context
from tivm_core.modules.ingestion.universal_contract import (
    CANONICAL_MEMBERS_DOMAIN,
    CLASSIFICATION_MEMBERS_DOMAIN,
    ISSUE_MEMBERS_DOMAIN,
    PresenceState,
    UniversalContractError,
    canonical_envelope,
    canonical_header_bytes_v1,
    classification_header_bytes_v1,
    issue_header_bytes_v1,
    membership_chain_v1,
    qualys_source_asset_identity_preimage_v1,
    qualys_source_asset_identity_v1,
    snapshot_manifest_header_v2,
)
from tivm_core.modules.ingestion.universal_service import (
    CanonicalAssetIdentifierV1,
    CanonicalObservationWriteV1,
    CanonicalSecurityObservationV1,
    finalize_snapshot_transaction,
    initialize_batch,
    insert_canonical_observation,
)

pytestmark = pytest.mark.integration

MULTI_IP_PREIMAGE = bytes.fromhex(
    "5449564d2f534f555243455f41535345545f4944454e5449545900000100010000000a"
    "49505f41444452455353010002000000000f49505f43414e4f4e4943414c5f56310001"
    "00000007392e392e392e39000000000f49505f43414e4f4e4943414c5f563100010000"
    "000831302e302e302e31"
)
MULTI_IP_SHA256 = "6bbe5e674eb86815a0d1ee054478b77abd1e79d6af28506cecf3677fa2a48ce7"
DEFECTIVE_MULTI_IP_SHA256 = "bbabd699b2baf20f8ba5e1a0e5abe0aa0123ebbb5d8b490e32a17c739e8258c1"
BASIS_CODES = (
    "DEFINITION_IDENTITY_UNAVAILABLE",
    "OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE",
    "REQUIRED_FIELD_INVALID",
    "SOURCE_ASSET_IDENTITY_UNAVAILABLE",
)


@dataclass(frozen=True, slots=True)
class UniversalCase:
    tenant_id: UUID
    principal_id: UUID
    session_digest: bytes
    source_instance_id: UUID
    source_contract_id: UUID
    artifact_id: UUID
    batch_id: UUID
    staging_record_id: UUID
    artifact_sha256: bytes


@dataclass(frozen=True, slots=True)
class IssueBarrierCase:
    own_tenant_id: UUID
    foreign_tenant_id: UUID
    own_open_batch_id: UUID
    own_sealed_batch_id: UUID
    own_sealed_issue_id: UUID
    migrator_open_batch_id: UUID
    legacy_batch_id: UUID
    foreign_open_batch_id: UUID
    foreign_sealed_batch_id: UUID


@pytest.fixture(scope="module")
def universal_case(database_engines: tuple[Engine, Engine]) -> UniversalCase:
    _, engine = database_engines
    suffix = uuid4().hex[:12]
    digest = sha256(f"0032-{suffix}".encode()).digest()
    session_digest = sha256(f"session-{suffix}".encode()).digest()
    with engine.begin() as connection:
        principal = connection.scalar(
            text(
                "INSERT INTO iam.principals(email,display_name) VALUES(:email,'0032 actor') RETURNING id"
            ),
            {"email": f"universal-{suffix}@example.test"},
        )
        connection.execute(
            text(
                "INSERT INTO iam.password_credentials(principal_id,password_hash) VALUES(:id,:hash)"
            ),
            {"id": principal, "hash": "$argon2id$" + "synthetic-0032" * 5},
        )
        tenant = connection.scalar(
            text(
                "INSERT INTO iam.tenants(slug,display_name) VALUES(:slug,'0032 tenant') RETURNING id"
            ),
            {"slug": f"universal-{suffix}"},
        )
        connection.execute(
            text(
                "INSERT INTO iam.memberships(principal_id,tenant_id,status,invited_at,activated_at) "
                "VALUES(:principal,:tenant,'ACTIVE',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"
            ),
            {"principal": principal, "tenant": tenant},
        )
        connection.execute(
            text(
                "INSERT INTO iam.auth_sessions(principal_id,security_epoch_snapshot,session_kind,"
                "session_token_digest,csrf_token_digest,idle_expires_at,absolute_expires_at) "
                "SELECT id,security_epoch,'NORMAL',:session,:csrf,CURRENT_TIMESTAMP+INTERVAL '30 minutes',"
                "CURRENT_TIMESTAMP+INTERVAL '12 hours' FROM iam.principals WHERE id=:principal"
            ),
            {"principal": principal, "session": session_digest, "csrf": sha256(digest).digest()},
        )
        system = connection.scalar(
            text(
                "INSERT INTO source.source_systems(code,display_name,source_kind) "
                "VALUES(:code,'0032 source','FILE') RETURNING id"
            ),
            {"code": f"U{suffix.upper()}"},
        )
        contract = connection.scalar(
            text(
                "INSERT INTO source.source_contracts(source_system_id,contract_code,contract_version,"
                "format_kind,normalized_schema_version,parser_key,parser_version,descriptor_hash,status) "
                "VALUES(:system,'SYNTHETIC',1,'CSV',1,'synthetic-parser','1.0.0',:digest,'ACTIVE') "
                "RETURNING id"
            ),
            {"system": system, "digest": digest},
        )
        instance = connection.scalar(
            text(
                "INSERT INTO source.source_instances(tenant_id,source_system_id,source_contract_id,"
                "namespace,display_name,created_by_principal_id) VALUES(:tenant,:system,:contract,"
                "'synthetic','0032 source',:principal) RETURNING id"
            ),
            {"tenant": tenant, "system": system, "contract": contract, "principal": principal},
        )
        artifact = connection.scalar(
            text(
                "INSERT INTO ingestion.ingestion_artifacts(tenant_id,source_instance_id,original_filename,"
                "byte_size,sha256,storage_provider,storage_reference,detected_format_kind,"
                "detection_outcome,detector_key,detector_version,received_by_principal_id) VALUES("
                ":tenant,:instance,'synthetic',1,:digest,'DISPOSABLE','opaque','CSV','KNOWN_CONTRACT',"
                "'synthetic','1',:principal) RETURNING id"
            ),
            {"tenant": tenant, "instance": instance, "digest": digest, "principal": principal},
        )
        batch = connection.scalar(
            text(
                "INSERT INTO ingestion.import_batches(tenant_id,artifact_id,source_instance_id,"
                "source_contract_id,processing_generation,state,requested_by_principal_id,"
                "source_selection_method,source_selected_at,source_selected_by_principal_id,"
                "total_records,parsed_records,valid_records) VALUES(:tenant,:artifact,:instance,"
                ":contract,1,'VALIDATING',:principal,'LEGACY_UPLOAD',CURRENT_TIMESTAMP,:principal,1,1,1) "
                "RETURNING id"
            ),
            {
                "tenant": tenant,
                "artifact": artifact,
                "instance": instance,
                "contract": contract,
                "principal": principal,
            },
        )
        connection.execute(
            text(
                "INSERT INTO ingestion.profile_runs(tenant_id,batch_id,run_sequence,artifact_sha256,"
                "profiler_key,profiler_version,format_kind,structure_kind,state,"
                "structural_signature_sha256,record_count,requested_by_principal_id,finished_at) "
                "VALUES(:tenant,:batch,1,:digest,'synthetic','1','CSV','TABULAR','SUCCEEDED',"
                ":digest,1,:principal,CURRENT_TIMESTAMP)"
            ),
            {"tenant": tenant, "batch": batch, "digest": digest, "principal": principal},
        )
        connection.execute(
            text(
                "INSERT INTO ingestion.parser_runs(tenant_id,batch_id,run_sequence,source_contract_id,"
                "parser_key,parser_version,normalized_schema_version,artifact_sha256,state,total_records,"
                "valid_records,invalid_records,finished_at,executor_kind,executor_principal_id) VALUES("
                ":tenant,:batch,1,:contract,'synthetic-parser','1.0.0',1,:digest,'SUCCEEDED',1,1,0,"
                "CURRENT_TIMESTAMP,'HUMAN',:principal)"
            ),
            {
                "tenant": tenant,
                "batch": batch,
                "contract": contract,
                "digest": digest,
                "principal": principal,
            },
        )
        staging = connection.scalar(
            text(
                "INSERT INTO ingestion.staging_records(tenant_id,batch_id,record_sequence,raw_locator,"
                "raw_record_sha256,normalized_contract_version,normalized_payload,validation_state,"
                "resolution_state) VALUES(:tenant,:batch,1,'{}',:digest,1,'{}','VALID','UNRESOLVED') "
                "RETURNING id"
            ),
            {"tenant": tenant, "batch": batch, "digest": digest},
        )
        connection.execute(
            text(
                "INSERT INTO ingestion.universal_source_manifests(manifest_key,manifest_version,"
                "source_tool_key,source_contract_family,source_contract_version,authority_key,"
                "authority_registry_version,definition_kind,parser_key,parser_version,mapping_key,"
                "mapping_version,mapping_descriptor_sha256,canonical_schema_version,raw_record_hash_version,"
                "validation_fingerprint_version,source_record_fingerprint_version,source_asset_identity_version,"
                "source_asset_selector_sha256,occurrence_strategy,occurrence_identity_version,"
                "occurrence_fingerprint_version,definition_identity_version,exposure_identity_version,"
                "finding_identity_version,descriptor_sha256,compatibility_sha256,status,version_no,created_by_revision) "
                "VALUES('QUALYS_SCAN_REPORT_CSV_V1',1,'QUALYS','QUALYS_SCAN_REPORT_CSV',1,"
                "'QUALYS_QID_CATALOG',1,'SCANNER_VULNERABILITY_DEFINITION','qualys-scan-report-csv',"
                "'1.0.0','QUALYS_SCAN_REPORT_CSV_V1',1,:mapping,1,1,1,NULL,1,:digest,'FINGERPRINT',"
                "NULL,1,1,1,2,:digest,:digest,'APPROVED',1,'TEST_ONLY')"
            ),
            {
                "digest": digest,
                "mapping": bytes.fromhex(
                    "68ead4e163e6bb75e35ba238bd838ad9652be190a3b13347be5b834a6649e350"
                ),
            },
        )
        connection.execute(
            text(
                "INSERT INTO source.source_contract_universal_bindings(source_contract_id,binding_version,"
                "manifest_key,manifest_version,source_contract_family,source_contract_version,"
                "source_contract_descriptor_sha256,binding_descriptor_sha256,status,created_by_revision) "
                "VALUES(:contract,1,'QUALYS_SCAN_REPORT_CSV_V1',1,'QUALYS_SCAN_REPORT_CSV',1,"
                ":digest,:digest,'ENABLED','TEST_ONLY')"
            ),
            {"contract": contract, "digest": digest},
        )
    return UniversalCase(
        tenant, principal, session_digest, instance, contract, artifact, batch, staging, digest
    )


# This second builder is the D2 §21 envelope used by the disposable PostgreSQL
# phase.  The function above is intentionally retained only as a readable
# record of the pre-patch integration fixture until that phase is executed.
def _command(  # noqa: F811
    case: UniversalCase,
    *,
    batch_id: UUID | None = None,
    staging_record_id: UUID | None = None,
    record_sequence: int = 1,
    raw_record_sha256: bytes | None = None,
    processability: str = "PROCESSABLE",
) -> CanonicalObservationWriteV1:
    absent = {"state": "ABSENT"}
    invalid = {"state": "INVALID"}
    raw_hash = (raw_record_sha256 or case.artifact_sha256).hex()
    processable = processability == "PROCESSABLE"
    timestamp_raw = "2026-08-29T12:00:00"
    timestamp_hash = sha256(timestamp_raw.encode()).hexdigest()
    basis_codes = (
        []
        if processable
        else [
            "DEFINITION_IDENTITY_UNAVAILABLE",
            "OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE",
            "REQUIRED_FIELD_INVALID",
            "SOURCE_ASSET_IDENTITY_UNAVAILABLE",
        ]
    )
    issues = []
    if not processable:
        for offset, (code, path) in enumerate(
            (
                ("DEFINITION_IDENTITY_UNAVAILABLE", "definition.source_definition_id"),
                ("OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE", "occurrence.last_seen_at"),
                ("REQUIRED_FIELD_INVALID", "exposure.port"),
                ("SOURCE_ASSET_IDENTITY_UNAVAILABLE", "asset.identifiers"),
            )
        ):
            issues.append(
                {
                    "issue_sequence": offset + 1,
                    "phase": "CANONICALIZE",
                    "severity": "ERROR",
                    "code": code,
                    "field_path": {"state": "PRESENT", "value": path},
                    "disposition_effect": "OBSERVATION_NOT_PROCESSABLE",
                }
            )
    observation = CanonicalSecurityObservationV1.model_validate(
        {
            "assessment_type": "VULNERABILITY_SCAN",
            "asset": {
                "identifiers": [
                    {
                        "identifier_namespace": absent,
                        "identifier_type": "IP_ADDRESS",
                        "identity_strength": "CONTEXTUAL",
                        "presence_state": "PRESENT" if processable else "INVALID",
                        **(
                            {
                                "normalized_value": address,
                                "normalizer_key": "IP_CANONICAL_V1",
                                "normalizer_version": 1,
                            }
                            if processable
                            else {}
                        ),
                    }
                    for address in (("10.0.0.1", "9.9.9.9") if processable else ("",))
                ],
                "source_asset_selectors": [
                    {
                        "selector_key": "QUALYS_IP",
                        "selector_sequence": 1,
                        "identifier_type": "IP_ADDRESS",
                        "identity_presence_state": "PRESENT" if processable else "INVALID",
                        "selected_values": ["10.0.0.1", "9.9.9.9"] if processable else [],
                    }
                ],
            },
            "classification": {
                "projection_state": "EVALUABLE" if processable else "NOT_EVALUABLE",
                "evaluation_result": "NOT_EVALUATED",
                "result_contract_version": 1,
            },
            "definition": {
                "definition_authority_key": "QUALYS_QID_CATALOG",
                "authority_registry_version": 1,
                "definition_kind": "SCANNER_VULNERABILITY_DEFINITION",
                "source_definition_id": (
                    {"state": "PRESENT", "value": "12345"} if processable else invalid
                ),
                "title": {"state": "PRESENT", "value": "Synthetic definition"},
                "source_description": absent,
                "source_impact": absent,
                "source_recommendation": absent,
                "source_category": absent,
                "source_subcategory": absent,
                "source_type": absent,
                "reported_severity": absent,
                "normalized_technical_severity": absent,
                "cve_ids": (
                    {"state": "PRESENT", "value": ["CVE-2024-10", "CVE-2024-9"]}
                    if processable
                    else absent
                ),
            },
            "evidence": {
                "summary_sanitized": absent,
                "payload_sanitized": absent,
                "private_reference": absent,
                "size_bytes": absent,
                "evidence_sha256": absent,
                "sensitivity_flags": [],
            },
            "exposure": {
                "port": {"state": "PRESENT", "value": 443} if processable else invalid,
                "transport_protocol": {"state": "PRESENT", "value": "tcp"},
                "application_service": absent,
                "url": absent,
                "transport_security": {
                    "source_indicator": absent,
                    "tls_enabled": absent,
                    "protocol_name": absent,
                    "protocol_version": absent,
                },
            },
            "integrity": {
                "artifact_sha256": case.artifact_sha256.hex(),
                "raw_record_sha256": raw_hash,
                "record_sequence": record_sequence,
                "locator": {"kind": "CSV_RECORD", "value": str(record_sequence)},
            },
            "issues": issues,
            "occurrence": {
                "source_occurrence_id": absent,
                "observed_at": absent,
                "first_seen_at": absent,
                "last_seen_at": (
                    {
                        "state": "PRESENT",
                        "value": {
                            "local_datetime": "2026-08-29T12:00:00",
                            "precision": "SECOND",
                            "zone_basis": "UNSPECIFIED",
                            "offset": absent,
                            "zone_name": absent,
                            "instant_utc": absent,
                            "source_text_sha256": {
                                "state": "PRESENT",
                                "value": timestamp_hash,
                            },
                        },
                    }
                    if processable
                    else invalid
                ),
                "last_fixed_at": absent,
                "times_detected": absent,
                "source_status": absent,
            },
            "processability": {"state": processability, "basis_codes": basis_codes},
            "provenance": {
                "source_tool_key": "QUALYS",
                "source_tool_version": absent,
                "source_contract": {
                    "family": "QUALYS_SCAN_REPORT_CSV",
                    "version": 1,
                    "descriptor_sha256": case.artifact_sha256.hex(),
                },
                "source_instance_id": str(case.source_instance_id),
                "source_namespace": "synthetic",
                "parser": {"key": "qualys-scan-report-csv", "version": "1.0.0"},
                "mapping": {
                    "key": "QUALYS_SCAN_REPORT_CSV_V1",
                    "version": 1,
                    "descriptor_sha256": (
                        "68ead4e163e6bb75e35ba238bd838ad9652be190a3b13347be5b834a6649e350"
                    ),
                },
                "normalized_schema_version": 1,
                "definition_authority_registry_version": 1,
            },
            "schema": {
                "name": "CanonicalSecurityObservationV1",
                "version": 1,
                "canonicalization": "TIVM_CANONICAL_JSON_V1",
            },
            "tenant_scope": {"tenant_id": str(case.tenant_id)},
        }
    )
    return CanonicalObservationWriteV1(
        tenant_id=case.tenant_id,
        batch_id=batch_id or case.batch_id,
        staging_record_id=staging_record_id or case.staging_record_id,
        canonical=observation,
        private_materialization={
            "identifier_raw_values": [
                *(
                    (
                        {"state": "PRESENT", "value": "10.0.0.1"},
                        {"state": "PRESENT", "value": "9.9.9.9"},
                    )
                    if processable
                    else (invalid,)
                )
            ],
            "observed_at": absent,
            "first_seen_at": absent,
            "last_seen_at": (
                {"state": "PRESENT", "value": timestamp_raw} if processable else invalid
            ),
            "last_fixed_at": absent,
        },
    )


def _access(case: UniversalCase) -> TenantAccessContext:
    return TenantAccessContext(
        principal_id=case.principal_id,
        tenant_id=case.tenant_id,
        tenant_slug="synthetic",
        tenant_display_name="Synthetic",
        membership_id=None,
        authorization_version=1,
        capability_codes=frozenset(),
    )


def _insert_command_issues(connection: object, command: CanonicalObservationWriteV1) -> None:
    messages = {
        "DEFINITION_IDENTITY_UNAVAILABLE": "Definition identity is unavailable",
        "OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE": "Occurrence replay identity is unavailable",
        "REQUIRED_FIELD_INVALID": "Required exposure port is invalid",
        "SOURCE_ASSET_IDENTITY_UNAVAILABLE": "Source asset identity is unavailable",
    }
    for issue in command.canonical.issues:
        connection.execute(
            text(
                "INSERT INTO ingestion.staging_issues(tenant_id,batch_id,staging_record_id,"
                "phase,issue_code,severity,field_path,safe_message,disposition_effect,details) "
                "VALUES(:tenant,:batch,:staging,:phase,:code,:severity,:field_path,:message,"
                ":effect,'{}'::jsonb)"
            ),
            {
                "tenant": command.tenant_id,
                "batch": command.batch_id,
                "staging": command.staging_record_id,
                "phase": issue.phase,
                "code": issue.code,
                "severity": issue.severity,
                "field_path": issue.field_path.value,
                "message": messages[issue.code],
                "effect": issue.disposition_effect,
            },
        )


def _payload_with_basis_codes(
    command: CanonicalObservationWriteV1, basis_codes: tuple[str, ...]
) -> dict[str, object]:
    envelope = json.loads(command.canonical.canonical_bytes())
    envelope["processability"]["basis_codes"] = list(basis_codes)
    return _payload_with_envelope(command, envelope)


def _payload_with_envelope(
    command: CanonicalObservationWriteV1, envelope: dict[str, object]
) -> dict[str, object]:
    envelope_bytes, _ = canonical_envelope(envelope)
    payload = command.sql_payload()
    payload["canonical_envelope_bytes"] = "\\x" + envelope_bytes.hex()
    return payload


def _contains_none(value: object) -> bool:
    if value is None:
        return True
    if isinstance(value, dict):
        return any(_contains_none(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_none(item) for item in value)
    return False


def _create_issue_barrier_case(
    app: Engine, migration: Engine, universal_case: UniversalCase
) -> IssueBarrierCase:
    suffix = uuid4().hex[:12]
    with migration.begin() as connection:
        source_system_id = connection.scalar(
            text("SELECT source_system_id FROM source.source_instances WHERE id=:instance"),
            {"instance": universal_case.source_instance_id},
        )
        foreign_tenant = connection.scalar(
            text(
                "INSERT INTO iam.tenants(slug,display_name) "
                "VALUES(:slug,'RRV-001 foreign tenant') RETURNING id"
            ),
            {"slug": f"rrv001-{suffix}"},
        )
        connection.execute(
            text(
                "INSERT INTO iam.memberships(principal_id,tenant_id,status,invited_at,activated_at) "
                "VALUES(:principal,:tenant,'ACTIVE',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"
            ),
            {"principal": universal_case.principal_id, "tenant": foreign_tenant},
        )
        foreign_instance = connection.scalar(
            text(
                "INSERT INTO source.source_instances(tenant_id,source_system_id,source_contract_id,"
                "namespace,display_name,created_by_principal_id) VALUES(:tenant,:system,:contract,"
                ":namespace,'RRV-001 source',:principal) RETURNING id"
            ),
            {
                "tenant": foreign_tenant,
                "system": source_system_id,
                "contract": universal_case.source_contract_id,
                "namespace": "synthetic",
                "principal": universal_case.principal_id,
            },
        )
        foreign_artifact = connection.scalar(
            text(
                "INSERT INTO ingestion.ingestion_artifacts(tenant_id,source_instance_id,"
                "original_filename,byte_size,sha256,storage_provider,storage_reference,"
                "detected_format_kind,detection_outcome,detector_key,detector_version,"
                "received_by_principal_id) VALUES(:tenant,:instance,'rrv001',1,:digest,"
                "'DISPOSABLE',:reference,'CSV','KNOWN_CONTRACT','rrv001','1',:principal) RETURNING id"
            ),
            {
                "tenant": foreign_tenant,
                "instance": foreign_instance,
                "digest": universal_case.artifact_sha256,
                "reference": f"opaque:{suffix}",
                "principal": universal_case.principal_id,
            },
        )

        def create_batch(
            tenant_id: UUID, instance_id: UUID, artifact_id: UUID, generation: int
        ) -> UUID:
            return connection.scalar(
                text(
                    "INSERT INTO ingestion.import_batches(tenant_id,artifact_id,source_instance_id,"
                    "source_contract_id,processing_generation,state,requested_by_principal_id,"
                    "source_selection_method,source_selected_at,source_selected_by_principal_id,"
                    "total_records,parsed_records,valid_records) VALUES(:tenant,:artifact,:instance,"
                    ":contract,:generation,'VALIDATING',:principal,'LEGACY_UPLOAD',CURRENT_TIMESTAMP,"
                    ":principal,1,1,1) RETURNING id"
                ),
                {
                    "tenant": tenant_id,
                    "artifact": artifact_id,
                    "instance": instance_id,
                    "contract": universal_case.source_contract_id,
                    "generation": generation,
                    "principal": universal_case.principal_id,
                },
            )

        own_open_batch = create_batch(
            universal_case.tenant_id,
            universal_case.source_instance_id,
            universal_case.artifact_id,
            101,
        )
        migrator_open_batch = create_batch(
            universal_case.tenant_id,
            universal_case.source_instance_id,
            universal_case.artifact_id,
            102,
        )
        legacy_batch = create_batch(
            universal_case.tenant_id,
            universal_case.source_instance_id,
            universal_case.artifact_id,
            103,
        )
        own_sealed_batch = create_batch(
            universal_case.tenant_id,
            universal_case.source_instance_id,
            universal_case.artifact_id,
            104,
        )
        foreign_open_batch = create_batch(foreign_tenant, foreign_instance, foreign_artifact, 101)
        foreign_sealed_batch = create_batch(foreign_tenant, foreign_instance, foreign_artifact, 102)

        prepared_rows: list[tuple[UniversalCase, str]] = []
        for tenant_id, batch_id, instance_id, artifact_id, artifact_hash, processability in (
            (
                universal_case.tenant_id,
                own_sealed_batch,
                universal_case.source_instance_id,
                universal_case.artifact_id,
                universal_case.artifact_sha256,
                "NOT_PROCESSABLE",
            ),
            (
                foreign_tenant,
                foreign_sealed_batch,
                foreign_instance,
                foreign_artifact,
                universal_case.artifact_sha256,
                "PROCESSABLE",
            ),
        ):
            connection.execute(
                text(
                    "INSERT INTO ingestion.profile_runs(tenant_id,batch_id,run_sequence,"
                    "artifact_sha256,profiler_key,profiler_version,format_kind,structure_kind,"
                    "state,structural_signature_sha256,record_count,requested_by_principal_id,"
                    "finished_at) VALUES(:tenant,:batch,1,:digest,'rrv001','1','CSV','TABULAR',"
                    "'SUCCEEDED',:digest,1,:principal,CURRENT_TIMESTAMP)"
                ),
                {
                    "tenant": tenant_id,
                    "batch": batch_id,
                    "digest": artifact_hash,
                    "principal": universal_case.principal_id,
                },
            )
            connection.execute(
                text(
                    "INSERT INTO ingestion.parser_runs(tenant_id,batch_id,run_sequence,"
                    "source_contract_id,parser_key,parser_version,normalized_schema_version,"
                    "artifact_sha256,state,total_records,valid_records,invalid_records,finished_at,"
                    "executor_kind,executor_principal_id) VALUES(:tenant,:batch,1,:contract,"
                    "'synthetic-parser','1.0.0',1,:digest,'SUCCEEDED',1,1,0,CURRENT_TIMESTAMP,"
                    "'HUMAN',:principal)"
                ),
                {
                    "tenant": tenant_id,
                    "batch": batch_id,
                    "contract": universal_case.source_contract_id,
                    "digest": artifact_hash,
                    "principal": universal_case.principal_id,
                },
            )
            staging_id = connection.scalar(
                text(
                    "INSERT INTO ingestion.staging_records(tenant_id,batch_id,record_sequence,"
                    "raw_locator,raw_record_sha256,normalized_contract_version,normalized_payload,"
                    "validation_state,resolution_state) VALUES(:tenant,:batch,1,'{}',:digest,1,"
                    "'{}','VALID','UNRESOLVED') RETURNING id"
                ),
                {"tenant": tenant_id, "batch": batch_id, "digest": artifact_hash},
            )
            prepared_rows.append(
                (
                    UniversalCase(
                        tenant_id,
                        universal_case.principal_id,
                        universal_case.session_digest,
                        instance_id,
                        universal_case.source_contract_id,
                        artifact_id,
                        batch_id,
                        staging_id,
                        artifact_hash,
                    ),
                    processability,
                )
            )
        binding = connection.execute(
            text(
                "SELECT id,source_contract_id,manifest_key,manifest_version,"
                "binding_descriptor_sha256 FROM source.source_contract_universal_bindings "
                "WHERE source_contract_id=:contract"
            ),
            {"contract": universal_case.source_contract_id},
        ).one()
        for tenant_id, batch_id in (
            (universal_case.tenant_id, own_open_batch),
            (universal_case.tenant_id, migrator_open_batch),
            (foreign_tenant, foreign_open_batch),
        ):
            connection.execute(
                text(
                    "INSERT INTO ingestion.import_batch_universal_contracts(tenant_id,batch_id,"
                    "binding_id,source_contract_id,manifest_key,manifest_version,"
                    "binding_descriptor_sha256,expected_record_count,canonical_set_state,version_no,"
                    "sealed_at) VALUES(:tenant,:batch,:binding,:contract,:manifest,:version,"
                    ":descriptor,1,'OPEN',1,NULL)"
                ),
                {
                    "tenant": tenant_id,
                    "batch": batch_id,
                    "binding": binding.id,
                    "contract": binding.source_contract_id,
                    "manifest": binding.manifest_key,
                    "version": binding.manifest_version,
                    "descriptor": binding.binding_descriptor_sha256,
                },
            )

    own_sealed_issue_id = None
    for prepared_case, processability in prepared_rows:
        command = _command(prepared_case, processability=processability)
        with app.begin() as connection:
            set_tenant_context(connection, prepared_case.tenant_id)
            assert (
                initialize_batch(
                    connection,
                    tenant_id=prepared_case.tenant_id,
                    batch_id=prepared_case.batch_id,
                    expected_records=1,
                )
                == "INITIALIZED"
            )
            if processability == "NOT_PROCESSABLE":
                _insert_command_issues(connection, command)
                own_sealed_issue_id = connection.scalar(
                    text(
                        "SELECT id FROM ingestion.staging_issues WHERE tenant_id=:tenant "
                        "AND batch_id=:batch ORDER BY issue_sequence LIMIT 1"
                    ),
                    {"tenant": prepared_case.tenant_id, "batch": prepared_case.batch_id},
                )
            insert_canonical_observation(connection, command=command)
        with migration.begin() as connection:
            connection.execute(
                text("UPDATE ingestion.import_batches SET state='VALIDATED' WHERE id=:batch"),
                {"batch": prepared_case.batch_id},
            )
        with Session(app) as session:
            finalize_snapshot_transaction(
                session,
                access=_access(prepared_case),
                batch_id=prepared_case.batch_id,
                session_digest=prepared_case.session_digest,
                correlation_id=uuid4(),
            )

    assert own_sealed_issue_id is not None
    return IssueBarrierCase(
        own_tenant_id=universal_case.tenant_id,
        foreign_tenant_id=foreign_tenant,
        own_open_batch_id=own_open_batch,
        own_sealed_batch_id=own_sealed_batch,
        own_sealed_issue_id=own_sealed_issue_id,
        migrator_open_batch_id=migrator_open_batch,
        legacy_batch_id=legacy_batch,
        foreign_open_batch_id=foreign_open_batch,
        foreign_sealed_batch_id=foreign_sealed_batch,
    )


def _issue_insert(connection: object, tenant_id: UUID, batch_id: UUID) -> UUID:
    return connection.scalar(
        text(
            "INSERT INTO ingestion.staging_issues(tenant_id,batch_id,phase,issue_code,severity,"
            "safe_message,details) VALUES(:tenant,:batch,'VALIDATE','SOURCE_TIMEZONE_UNSPECIFIED',"
            "'WARNING','RRV-001 controlled issue','{}'::jsonb) RETURNING id"
        ),
        {"tenant": tenant_id, "batch": batch_id},
    )


def _rejected_issue_insert(
    app: Engine, tenant_id: UUID, batch_id: UUID, context_tenant_id: UUID | None
) -> tuple[str, str]:
    try:
        with app.begin() as connection:
            if context_tenant_id is None:
                connection.execute(text("SELECT set_config('app.tenant_id','',true)"))
            else:
                set_tenant_context(connection, context_tenant_id)
            _issue_insert(connection, tenant_id, batch_id)
    except DBAPIError as error:
        return error.orig.sqlstate, error.orig.diag.message_primary
    raise AssertionError("issue insert unexpectedly succeeded")


def _exercise_fresh_database_upgrade(
    app: Engine, migration: Engine, admin_database_url: str
) -> None:
    database_name = f"tivm_0032_apply_{uuid4().hex}"
    admin = create_engine(admin_database_url, isolation_level="AUTOCOMMIT")
    migrated = None
    try:
        with admin.connect() as connection:
            connection.execute(text(f'CREATE DATABASE "{database_name}" OWNER tivm_core_migrator'))
        migration_url = migration.url.set(database=database_name).render_as_string(
            hide_password=False
        )
        app_url = app.url.set(database=database_name).render_as_string(hide_password=False)
        environment = os.environ.copy()
        environment.update(
            {
                "PYTHONDONTWRITEBYTECODE": "1",
                "TIVM_APP_DATABASE_URL": app_url,
                "TIVM_MIGRATION_DATABASE_URL": migration_url,
            }
        )
        subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=str(Path(__file__).parents[1]),
            env=environment,
            check=True,
            capture_output=True,
            text=True,
        )
        migrated = create_engine(migration_url)
        with migrated.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == (
                "20260920_0033"
            )
            assert (
                connection.scalar(
                    text("SELECT to_regclass('ingestion.staging_universal_resolutions')")
                )
                == "ingestion.staging_universal_resolutions"
            )
            assert (
                connection.scalar(
                    text(
                        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                        "WHERE n.nspname='ingestion' "
                        "AND p.proname='insert_canonical_observation_v1'"
                    )
                )
                == 1
            )
    finally:
        if migrated is not None:
            migrated.dispose()
        with admin.connect() as connection:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{database_name}"'))
        admin.dispose()


def test_0033_exposes_the_seeded_openvas_manifest(
    database_engines: tuple[Engine, Engine],
) -> None:
    app, migration = database_engines
    admin_database_url = os.environ.get("TIVM_DISPOSABLE_POSTGRES_ADMIN_URL")
    if admin_database_url is not None:
        _exercise_fresh_database_upgrade(app, migration, admin_database_url)
    with migration.connect() as connection:
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM ingestion.definition_authority_registry "
                    "WHERE authority_key='QUALYS_QID_CATALOG' AND registry_version=1"
                )
            )
            == 1
        )
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM ingestion.universal_source_manifests "
                    "WHERE manifest_key='OPENVAS_CSV_V1' AND manifest_version=1 "
                    "AND source_contract_family='OPENVAS_CSV_V1' "
                    "AND source_contract_version=1"
                )
            )
            == 1
        )


def test_catalog_is_closed_and_concurrent_retirement_replays(
    database_engines: tuple[Engine, Engine],
) -> None:
    app, migration = database_engines
    with app.connect() as connection, pytest.raises(DBAPIError):
        connection.execute(text("SELECT * FROM ingestion.definition_authority_registry"))
    suffix = uuid4().hex[:12].upper()
    authority = f"SYNTHETIC_{suffix}"
    descriptor = sha256(authority.encode()).digest()
    correlation = uuid4()
    request = sha256(b"0032-concurrent-retirement").digest()
    with migration.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO ingestion.definition_authority_registry(authority_key,"
                "registry_version,definition_kind,id_normalizer_key,id_normalizer_version,"
                "uniqueness_guarantee,compatibility_key,descriptor_sha256,status,version_no,"
                "created_by_revision) VALUES(:authority,1,'SYNTHETIC_DEFINITION',"
                "'SYNTHETIC_NORMALIZER',1,'GLOBAL_STABLE_CATALOG','SYNTHETIC',:descriptor,"
                "'ACTIVE',1,'TEST_ONLY')"
            ),
            {"authority": authority, "descriptor": descriptor},
        )

    def retire() -> str:
        with migration.begin() as connection:
            return connection.scalar(
                text(
                    "SELECT ingestion.retire_definition_authority(:authority,1::smallint,1,"
                    ":correlation,:request,'synthetic concurrent retirement')"
                ),
                {
                    "authority": authority,
                    "correlation": correlation,
                    "request": request,
                },
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(lambda _: retire(), range(2))) == ["APPLIED", "APPLIED"]
    with migration.connect() as connection:
        assert connection.execute(
            text(
                "SELECT status,version_no FROM ingestion.definition_authority_registry "
                "WHERE authority_key=:authority"
            ),
            {"authority": authority},
        ).one() == ("RETIRED", 2)
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM ingestion.universal_catalog_command_receipts "
                    "WHERE correlation_id=:correlation"
                ),
                {"correlation": correlation},
            )
            == 1
        )


def test_postgresql_catalog_exposes_normative_constraints(
    database_engines: tuple[Engine, Engine], universal_case: UniversalCase
) -> None:
    app, migration = database_engines
    expected = {
        "ck_univ_manifest_versions": ("source_record_fingerprint_version", "IS NULL"),
        "ck_stg_canon_identity_pairs": ("source_record_fingerprint_sha256", "IS NULL"),
        "ck_tech_snapshot_v2_counters": (
            "processable_records",
            "not_processable_records",
            "not_evaluable_records",
        ),
        "ck_tech_snapshot_v2_state": ("BUILDING", "FINALIZED"),
    }
    with migration.connect() as connection:
        rows = dict(
            connection.execute(
                text(
                    "SELECT conname,pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE conname=ANY(:names)"
                ),
                {"names": list(expected)},
            ).all()
        )
        assert (
            connection.scalar(text("SELECT to_regclass('ingestion.staging_universal_resolutions')"))
            == "ingestion.staging_universal_resolutions"
        )
        functions = connection.execute(
            text(
                "SELECT p.oid,p.proname,p.proargnames,"
                "pg_get_function_identity_arguments(p.oid),pg_get_functiondef(p.oid) "
                "FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                "WHERE n.nspname='ingestion' AND p.proname=ANY(:names) ORDER BY p.proname"
            ),
            {
                "names": [
                    "exposure_identity_v1",
                    "qualys_source_asset_identity_v1",
                    "qualys_occurrence_fingerprint_v1",
                ]
            },
        ).all()
        barrier_catalog = connection.execute(
            text(
                "SELECT p.oid,p.prosecdef,r.rolname,p.proconfig,p.proacl::text,"
                "pg_get_functiondef(p.oid),"
                "has_function_privilege('tivm_core_app',p.oid,'EXECUTE') "
                "FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                "JOIN pg_roles r ON r.oid=p.proowner WHERE n.nspname='ingestion' "
                "AND p.proname='enforce_universal_issue_barrier_v1'"
            )
        ).one()
        trigger_definition = connection.scalar(
            text(
                "SELECT pg_get_triggerdef(t.oid) FROM pg_trigger t "
                "WHERE t.tgname='trg_staging_issues_universal_barrier' AND NOT t.tgisinternal"
            )
        )
        rls = connection.execute(
            text(
                "SELECT relrowsecurity,relforcerowsecurity FROM pg_class "
                "WHERE oid='ingestion.staging_issues'::regclass"
            )
        ).one()
        policies = connection.execute(
            text(
                "SELECT policyname,roles,qual,with_check FROM pg_policies "
                "WHERE schemaname='ingestion' AND tablename='staging_issues' ORDER BY policyname"
            )
        ).all()
        app_privileges = connection.execute(
            text(
                "SELECT has_table_privilege('tivm_core_app','ingestion.staging_issues','INSERT'),"
                "has_table_privilege('tivm_core_app','ingestion.staging_issues','UPDATE'),"
                "has_table_privilege('tivm_core_app','ingestion.staging_issues','DELETE'),"
                "has_function_privilege('tivm_core_app',"
                "'ingestion.universal_batch_lock_key_v1(uuid,uuid)','EXECUTE')"
            )
        ).one()
    assert set(rows) == set(expected)
    assert all(
        all(fragment in rows[name] for fragment in fragments)
        for name, fragments in expected.items()
    )
    assert len(functions) == 3
    expected_arguments = {
        "exposure_identity_v1": (
            ["p_canonical"],
            "p_canonical jsonb",
        ),
        "qualys_source_asset_identity_v1": (
            ["p_identifiers"],
            "p_identifiers jsonb",
        ),
        "qualys_occurrence_fingerprint_v1": (
            [
                "p_source_instance",
                "p_namespace",
                "p_definition",
                "p_asset",
                "p_exposure",
                "p_timestamps",
            ],
            "p_source_instance uuid, p_namespace text, p_definition bytea, p_asset bytea, "
            "p_exposure bytea, p_timestamps jsonb",
        ),
    }
    for oid, name, argument_names, identity_arguments, definition in functions:
        assert oid > 0
        assert (argument_names, identity_arguments) == expected_arguments[name]
        assert f"CREATE OR REPLACE FUNCTION ingestion.{name}" in definition

    barrier_oid, prosecdef, owner, proconfig, proacl, barrier_definition, app_execute = (
        barrier_catalog
    )
    assert barrier_oid > 0 and prosecdef is True
    assert owner == "tivm_core_migrator"
    assert proconfig == ["search_path=pg_catalog"]
    assert proacl == "{tivm_core_migrator=X/tivm_core_migrator}"
    assert app_execute is False
    assert "SECURITY DEFINER" in barrier_definition
    assert "IF session_user<>'tivm_core_migrator' THEN" in barrier_definition
    tenant_guard = barrier_definition.index("context_tenant:=iam.current_tenant_id()")
    tenant_rejection = barrier_definition.index("RAISE EXCEPTION 'tenant mismatch'", tenant_guard)
    first_batch_observation = barrier_definition.index(
        "IF NOT EXISTS(SELECT 1 FROM ingestion.import_batch_universal_contracts"
    )
    assert tenant_guard < tenant_rejection < first_batch_observation
    assert "EXECUTE " not in barrier_definition and "format(" not in barrier_definition
    assert "BEFORE INSERT OR DELETE OR UPDATE" in trigger_definition
    assert rls == (True, True)
    assert app_privileges == (True, False, False, False)
    assert any(
        name == "staging_issues_migrator_maintenance"
        and "tivm_core_migrator" in roles
        and qual == "true"
        and with_check == "true"
        for name, roles, qual, with_check in policies
    )

    barrier_case = _create_issue_barrier_case(app, migration, universal_case)
    missing_batch = uuid4()
    with migration.connect() as connection:
        rows_before = connection.scalar(
            text("SELECT count(*) FROM ingestion.staging_issues WHERE tenant_id=ANY(:tenants)"),
            {"tenants": [barrier_case.own_tenant_id, barrier_case.foreign_tenant_id]},
        )
    cross_tenant_results = (
        _rejected_issue_insert(
            app,
            barrier_case.foreign_tenant_id,
            barrier_case.foreign_sealed_batch_id,
            barrier_case.own_tenant_id,
        ),
        _rejected_issue_insert(
            app,
            barrier_case.foreign_tenant_id,
            barrier_case.foreign_open_batch_id,
            barrier_case.own_tenant_id,
        ),
        _rejected_issue_insert(
            app,
            barrier_case.foreign_tenant_id,
            missing_batch,
            barrier_case.own_tenant_id,
        ),
        _rejected_issue_insert(
            app,
            barrier_case.own_tenant_id,
            barrier_case.own_open_batch_id,
            None,
        ),
    )
    assert cross_tenant_results == (("P0001", "tenant mismatch"),) * 4
    with migration.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT count(*) FROM ingestion.staging_issues WHERE tenant_id=ANY(:tenants)"),
                {"tenants": [barrier_case.own_tenant_id, barrier_case.foreign_tenant_id]},
            )
            == rows_before
        )

    connection = app.connect()
    transaction = connection.begin()
    try:
        set_tenant_context(connection, barrier_case.own_tenant_id)
        rolled_back_issue = _issue_insert(
            connection, barrier_case.own_tenant_id, barrier_case.own_open_batch_id
        )
        assert (
            connection.scalar(
                text("SELECT issue_sequence FROM ingestion.staging_issues WHERE id=:issue"),
                {"issue": rolled_back_issue},
            )
            == 1
        )
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM pg_locks "
                    "WHERE pid=pg_backend_pid() AND locktype='advisory'"
                )
            )
            >= 1
        )
    finally:
        transaction.rollback()
        connection.close()
    with migration.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT count(*) FROM ingestion.staging_issues WHERE id=:issue"),
                {"issue": rolled_back_issue},
            )
            == 0
        )

    with migration.connect() as connection:
        transaction = connection.begin()
        connection.execute(text("SELECT set_config('app.tenant_id','',true)"))
        migrator_issue = _issue_insert(
            connection,
            barrier_case.own_tenant_id,
            barrier_case.migrator_open_batch_id,
        )
        assert (
            connection.scalar(
                text("SELECT issue_sequence FROM ingestion.staging_issues WHERE id=:issue"),
                {"issue": migrator_issue},
            )
            == 1
        )
        transaction.rollback()
    with migration.connect() as connection:
        transaction = connection.begin()
        connection.execute(text("SELECT set_config('app.tenant_id','',true)"))
        legacy_issue = _issue_insert(
            connection, barrier_case.own_tenant_id, barrier_case.legacy_batch_id
        )
        assert (
            connection.scalar(
                text("SELECT issue_sequence FROM ingestion.staging_issues WHERE id=:issue"),
                {"issue": legacy_issue},
            )
            is None
        )
        transaction.rollback()

    assert _rejected_issue_insert(
        app,
        barrier_case.own_tenant_id,
        barrier_case.own_sealed_batch_id,
        barrier_case.own_tenant_id,
    ) == ("P0001", "universal issue set is sealed")

    for statement in (
        "UPDATE ingestion.staging_issues SET tenant_id=:foreign WHERE id=:issue",
        "UPDATE ingestion.staging_issues SET safe_message='changed' WHERE id=:issue",
        "DELETE FROM ingestion.staging_issues WHERE id=:issue",
    ):
        with pytest.raises(DBAPIError) as rejected, app.begin() as connection:
            set_tenant_context(connection, barrier_case.own_tenant_id)
            connection.execute(
                text(statement),
                {
                    "foreign": barrier_case.foreign_tenant_id,
                    "issue": barrier_case.own_sealed_issue_id,
                },
            )
        assert rejected.value.orig.sqlstate == "42501"
        assert rejected.value.orig.diag.message_primary == (
            "permission denied for table staging_issues"
        )
    for statement in (
        "UPDATE ingestion.staging_issues SET tenant_id=:foreign WHERE id=:issue",
        "UPDATE ingestion.staging_issues SET safe_message='changed' WHERE id=:issue",
        "DELETE FROM ingestion.staging_issues WHERE id=:issue",
    ):
        with pytest.raises(DBAPIError) as rejected, migration.begin() as connection:
            connection.execute(
                text(statement),
                {
                    "foreign": barrier_case.foreign_tenant_id,
                    "issue": barrier_case.own_sealed_issue_id,
                },
            )
        assert rejected.value.orig.sqlstate == "23000"
        assert rejected.value.orig.diag.message_primary == "ingestion ledger is append-only"
    with migration.connect() as connection:
        assert connection.execute(
            text("SELECT tenant_id,safe_message FROM ingestion.staging_issues WHERE id=:issue"),
            {"issue": barrier_case.own_sealed_issue_id},
        ).one() == (barrier_case.own_tenant_id, "Definition identity is unavailable")


def test_postgresql_source_asset_identity_orders_complete_value_entries(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration = database_engines
    permutations = (("10.0.0.1", "9.9.9.9"), ("9.9.9.9", "10.0.0.1"))
    python_preimages = tuple(
        qualys_source_asset_identity_preimage_v1(values) for values in permutations
    )
    assert python_preimages == (MULTI_IP_PREIMAGE, MULTI_IP_PREIMAGE)
    assert len(MULTI_IP_PREIMAGE) == 115
    assert sha256(MULTI_IP_PREIMAGE).hexdigest() == MULTI_IP_SHA256
    assert MULTI_IP_SHA256 != DEFECTIVE_MULTI_IP_SHA256
    assert all(
        qualys_source_asset_identity_v1(values).hex() == MULTI_IP_SHA256 for values in permutations
    )

    with migration.connect() as connection:
        sql_digests = tuple(
            connection.scalar(
                text("SELECT ingestion.qualys_source_asset_identity_v1(CAST(:selectors AS jsonb))"),
                {
                    "selectors": json.dumps(
                        [
                            {
                                "selector_key": "QUALYS_IP",
                                "selector_sequence": 1,
                                "identifier_type": "IP_ADDRESS",
                                "identity_presence_state": "PRESENT",
                                "selected_values": list(values),
                            }
                        ],
                        separators=(",", ":"),
                    )
                },
            )
            for values in permutations
        )
    assert sql_digests == (bytes.fromhex(MULTI_IP_SHA256),) * 2


def test_canonical_sql_recalculates_critical_projections(
    database_engines: tuple[Engine, Engine], universal_case: UniversalCase
) -> None:
    app, migration = database_engines
    command = _command(universal_case)
    unknown = command.model_dump(mode="python")
    unknown["canonical"]["exposure"]["caller_identity"] = "forged"
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        CanonicalObservationWriteV1.model_validate(unknown)
    caller_identity = command.model_dump(mode="python")
    caller_identity["definition_identity"] = bytes(32)
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        CanonicalObservationWriteV1.model_validate(caller_identity)
    with pytest.raises(ValidationError, match="not authorized"):
        CanonicalAssetIdentifierV1(
            identifier_namespace={"state": "ABSENT"},
            identifier_type="IP_ADDRESS",
            presence_state=PresenceState.PRESENT,
            normalized_value="synthetic",
            normalizer_key="OTHER_V1",
            normalizer_version=1,
            identity_strength="STRONG",
        )
    with app.begin() as connection:
        set_tenant_context(connection, universal_case.tenant_id)
        assert (
            initialize_batch(
                connection,
                tenant_id=universal_case.tenant_id,
                batch_id=universal_case.batch_id,
                expected_records=1,
            )
            == "INITIALIZED"
        )
        payload = command.sql_payload()
        payload["source_asset_identity_sha256"] = "\\x" + "00" * 32
        with pytest.raises(DBAPIError), connection.begin_nested():
            connection.execute(
                text(
                    "SELECT ingestion.insert_canonical_observation_v1(:tenant,:batch,CAST(:payload AS jsonb))"
                ),
                {
                    "tenant": universal_case.tenant_id,
                    "batch": universal_case.batch_id,
                    "payload": json.dumps(payload, separators=(",", ":")),
                },
            )
        pretty_payload = {
            "staging_record_id": str(universal_case.staging_record_id),
            "canonical_envelope_bytes": "\\x"
            + json.dumps(
                json.loads(command.canonical.canonical_bytes()),
                ensure_ascii=False,
                indent=2,
            )
            .encode()
            .hex(),
        }
        with pytest.raises(DBAPIError), connection.begin_nested():
            connection.execute(
                text(
                    "SELECT ingestion.insert_canonical_observation_v1(:tenant,:batch,CAST(:payload AS jsonb))"
                ),
                {
                    "tenant": universal_case.tenant_id,
                    "batch": universal_case.batch_id,
                    "payload": json.dumps(pretty_payload, separators=(",", ":")),
                },
            )
        wrong_protocol = command.canonical.model_dump(mode="python", exclude_none=True)
        assert wrong_protocol["definition"]["source_description"] == {"state": "ABSENT"}
        assert not _contains_none(wrong_protocol)
        forbidden_null = json.loads(command.canonical.canonical_bytes())
        forbidden_null["definition"]["title"]["value"] = None
        with pytest.raises(UniversalContractError, match="null is forbidden"):
            canonical_envelope(forbidden_null)
        wrong_protocol["exposure"]["transport_protocol"]["value"] = 7
        invalid_bytes, _ = canonical_envelope(wrong_protocol)
        with pytest.raises(DBAPIError), connection.begin_nested():
            connection.execute(
                text(
                    "SELECT ingestion.insert_canonical_observation_v1(:tenant,:batch,CAST(:payload AS jsonb))"
                ),
                {
                    "tenant": universal_case.tenant_id,
                    "batch": universal_case.batch_id,
                    "payload": json.dumps(
                        {
                            "staging_record_id": str(universal_case.staging_record_id),
                            "canonical_envelope_bytes": "\\x" + invalid_bytes.hex(),
                        },
                        separators=(",", ":"),
                    ),
                },
            )
        evidence_boundaries = (
            ("x" * 4095, 4095, True),
            ("x" * 4096, 4096, True),
            ("x" * 4097, 4097, False),
            ("é" * 2047 + "a", 4095, True),
            ("é" * 2048, 4096, True),
            ("é" * 2048 + "a", 4097, False),
        )
        for summary, expected_octets, accepted in evidence_boundaries:
            assert len(summary.encode("utf-8")) == expected_octets
            evidence_envelope = json.loads(command.canonical.canonical_bytes())
            evidence_envelope["evidence"]["summary_sanitized"] = {
                "state": "PRESENT",
                "value": summary,
            }
            evidence_bytes, _ = canonical_envelope(evidence_envelope)
            evidence_payload = command.sql_payload()
            evidence_payload["canonical_envelope_bytes"] = "\\x" + evidence_bytes.hex()
            if accepted:
                savepoint = connection.begin_nested()
                assert (
                    connection.scalar(
                        text(
                            "SELECT ingestion.insert_canonical_observation_v1("
                            ":tenant,:batch,CAST(:payload AS jsonb))"
                        ),
                        {
                            "tenant": universal_case.tenant_id,
                            "batch": universal_case.batch_id,
                            "payload": json.dumps(evidence_payload, separators=(",", ":")),
                        },
                    )
                    == universal_case.staging_record_id
                )
                savepoint.rollback()
            else:
                with pytest.raises(DBAPIError) as rejected, connection.begin_nested():
                    connection.execute(
                        text(
                            "SELECT ingestion.insert_canonical_observation_v1("
                            ":tenant,:batch,CAST(:payload AS jsonb))"
                        ),
                        {
                            "tenant": universal_case.tenant_id,
                            "batch": universal_case.batch_id,
                            "payload": json.dumps(evidence_payload, separators=(",", ":")),
                        },
                    )
                assert rejected.value.orig.sqlstate == "P0001"
                assert rejected.value.orig.diag.message_primary == (
                    "canonical semantic/evidence contract mismatch"
                )
        accepted_evidence = json.loads(command.canonical.canonical_bytes())
        accepted_evidence["evidence"].update(
            {
                "payload_sanitized": {"state": "PRESENT", "value": {"text": "ok"}},
                "private_reference": {"state": "PRESENT", "value": "opaque:test"},
                "size_bytes": {"state": "PRESENT", "value": 2},
                "evidence_sha256": {"state": "PRESENT", "value": sha256(b"ok").hexdigest()},
            }
        )
        accepted_bytes, _ = canonical_envelope(accepted_evidence)
        accepted_payload = command.sql_payload()
        accepted_payload["canonical_envelope_bytes"] = "\\x" + accepted_bytes.hex()
        savepoint = connection.begin_nested()
        assert (
            connection.scalar(
                text(
                    "SELECT ingestion.insert_canonical_observation_v1("
                    ":tenant,:batch,CAST(:payload AS jsonb))"
                ),
                {
                    "tenant": universal_case.tenant_id,
                    "batch": universal_case.batch_id,
                    "payload": json.dumps(accepted_payload, separators=(",", ":")),
                },
            )
            == universal_case.staging_record_id
        )
        savepoint.rollback()
        rejected_evidence = json.loads(command.canonical.canonical_bytes())
        rejected_evidence["evidence"].update(
            {
                "payload_sanitized": {"state": "PRESENT", "value": {"text": "x" * 4096}},
                "private_reference": {"state": "PRESENT", "value": "opaque:test"},
                "size_bytes": {"state": "PRESENT", "value": 4096},
                "evidence_sha256": {
                    "state": "PRESENT",
                    "value": sha256(("x" * 4096).encode()).hexdigest(),
                },
            }
        )
        rejected_bytes, _ = canonical_envelope(rejected_evidence)
        rejected_payload = command.sql_payload()
        rejected_payload["canonical_envelope_bytes"] = "\\x" + rejected_bytes.hex()
        with (
            pytest.raises(DBAPIError, match="canonical semantic/evidence contract mismatch"),
            connection.begin_nested(),
        ):
            connection.execute(
                text(
                    "SELECT ingestion.insert_canonical_observation_v1("
                    ":tenant,:batch,CAST(:payload AS jsonb))"
                ),
                {
                    "tenant": universal_case.tenant_id,
                    "batch": universal_case.batch_id,
                    "payload": json.dumps(rejected_payload, separators=(",", ":")),
                },
            )
        assert (
            insert_canonical_observation(connection, command=command)
            == universal_case.staging_record_id
        )
        with pytest.raises(DBAPIError), connection.begin_nested():
            connection.execute(
                text(
                    "INSERT INTO ingestion.staging_issues(tenant_id,batch_id,staging_record_id,"
                    "phase,issue_code,severity,safe_message,details) VALUES(:tenant,:batch,"
                    ":staging,'VALIDATE','SOURCE_TIMEZONE_UNSPECIFIED','WARNING','late issue',"
                    "'{}'::jsonb)"
                ),
                {
                    "tenant": universal_case.tenant_id,
                    "batch": universal_case.batch_id,
                    "staging": universal_case.staging_record_id,
                },
            )
    with migration.begin() as connection:
        connection.execute(
            text("UPDATE ingestion.import_batches SET state='VALIDATED' WHERE id=:batch"),
            {"batch": universal_case.batch_id},
        )


def test_multirow_coverage_rejects_omission_then_accepts_complete_set(
    database_engines: tuple[Engine, Engine], universal_case: UniversalCase
) -> None:
    app, migration = database_engines
    digest = sha256(b"0032-multirow").digest()
    with migration.begin() as connection:
        batch = connection.scalar(
            text(
                "INSERT INTO ingestion.import_batches(tenant_id,artifact_id,source_instance_id,"
                "source_contract_id,processing_generation,state,requested_by_principal_id,"
                "source_selection_method,source_selected_at,source_selected_by_principal_id,"
                "total_records,parsed_records,valid_records) VALUES(:tenant,:artifact,:instance,"
                ":contract,2,'VALIDATING',:principal,'LEGACY_UPLOAD',CURRENT_TIMESTAMP,"
                ":principal,3,3,3) RETURNING id"
            ),
            {
                "tenant": universal_case.tenant_id,
                "artifact": universal_case.artifact_id,
                "instance": universal_case.source_instance_id,
                "contract": universal_case.source_contract_id,
                "principal": universal_case.principal_id,
            },
        )
        artifact_hash = connection.scalar(
            text("SELECT sha256 FROM ingestion.ingestion_artifacts WHERE id=:artifact"),
            {"artifact": universal_case.artifact_id},
        )
        connection.execute(
            text(
                "INSERT INTO ingestion.profile_runs(tenant_id,batch_id,run_sequence,"
                "artifact_sha256,profiler_key,profiler_version,format_kind,structure_kind,state,"
                "structural_signature_sha256,record_count,requested_by_principal_id,finished_at) "
                "VALUES(:tenant,:batch,1,:artifact_hash,'synthetic','1','CSV','TABULAR',"
                "'SUCCEEDED',:digest,3,:principal,CURRENT_TIMESTAMP)"
            ),
            {
                "tenant": universal_case.tenant_id,
                "batch": batch,
                "artifact_hash": artifact_hash,
                "digest": digest,
                "principal": universal_case.principal_id,
            },
        )
        connection.execute(
            text(
                "INSERT INTO ingestion.parser_runs(tenant_id,batch_id,run_sequence,"
                "source_contract_id,parser_key,parser_version,normalized_schema_version,"
                "artifact_sha256,state,total_records,valid_records,invalid_records,finished_at,"
                "executor_kind,executor_principal_id) VALUES(:tenant,:batch,1,:contract,"
                "'synthetic-parser','1.0.0',1,:artifact_hash,'SUCCEEDED',3,3,0,"
                "CURRENT_TIMESTAMP,'HUMAN',:principal)"
            ),
            {
                "tenant": universal_case.tenant_id,
                "batch": batch,
                "artifact_hash": artifact_hash,
                "contract": universal_case.source_contract_id,
                "principal": universal_case.principal_id,
            },
        )
        staging_ids = tuple(
            connection.scalar(
                text(
                    "INSERT INTO ingestion.staging_records(tenant_id,batch_id,record_sequence,"
                    "raw_locator,raw_record_sha256,normalized_contract_version,normalized_payload,"
                    "validation_state,resolution_state) VALUES(:tenant,:batch,:sequence,'{}',"
                    ":digest,1,'{}','VALID','UNRESOLVED') RETURNING id"
                ),
                {
                    "tenant": universal_case.tenant_id,
                    "batch": batch,
                    "sequence": sequence,
                    "digest": sha256(digest + bytes([sequence])).digest(),
                },
            )
            for sequence in range(1, 4)
        )
    with app.begin() as connection:
        set_tenant_context(connection, universal_case.tenant_id)
        assert (
            initialize_batch(
                connection, tenant_id=universal_case.tenant_id, batch_id=batch, expected_records=3
            )
            == "INITIALIZED"
        )
        insert_canonical_observation(
            connection,
            command=_command(
                universal_case,
                batch_id=batch,
                staging_record_id=staging_ids[0],
                raw_record_sha256=sha256(digest + bytes([1])).digest(),
            ),
        )
    correlation = uuid4()
    with Session(app) as session, pytest.raises(DBAPIError):
        finalize_snapshot_transaction(
            session,
            access=_access(universal_case),
            batch_id=batch,
            session_digest=universal_case.session_digest,
            correlation_id=correlation,
        )
    with migration.connect() as connection:
        assert (
            connection.scalar(
                text(
                    "SELECT canonical_set_state FROM ingestion.import_batch_universal_contracts "
                    "WHERE batch_id=:batch"
                ),
                {"batch": batch},
            )
            == "OPEN"
        )
        assert (
            connection.scalar(
                text("SELECT count(*) FROM ingestion.technical_snapshots_v2 WHERE batch_id=:batch"),
                {"batch": batch},
            )
            == 0
        )
    with app.begin() as connection:
        set_tenant_context(connection, universal_case.tenant_id)
        for staging_id in staging_ids[1:]:
            position = staging_ids.index(staging_id) + 1
            command = _command(
                universal_case,
                batch_id=batch,
                staging_record_id=staging_id,
                record_sequence=position,
                raw_record_sha256=sha256(digest + bytes([position])).digest(),
                processability="NOT_PROCESSABLE" if position == 3 else "PROCESSABLE",
            )
            if position == 3:
                canonical_envelope_payload = json.loads(command.canonical.canonical_bytes())
                disallowed = json.loads(command.canonical.canonical_bytes())
                disallowed["processability"]["basis_codes"] = [
                    "DEFINITION_IDENTITY_UNAVAILABLE",
                    "EVIDENCE_EXTERNALIZED",
                    "OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE",
                    "REQUIRED_FIELD_INVALID",
                    "SOURCE_ASSET_IDENTITY_UNAVAILABLE",
                ]
                disallowed["issues"].append(
                    {
                        "issue_sequence": 5,
                        "phase": "VALIDATE",
                        "severity": "INFO",
                        "code": "EVIDENCE_EXTERNALIZED",
                        "field_path": {"state": "ABSENT"},
                        "disposition_effect": "NONE",
                    }
                )
                processable_with_codes = json.loads(command.canonical.canonical_bytes())
                processable_with_codes["processability"]["state"] = "PROCESSABLE"
                not_processable_without_codes = json.loads(command.canonical.canonical_bytes())
                not_processable_without_codes["processability"]["basis_codes"] = []
                code_without_issue = json.loads(command.canonical.canonical_bytes())
                code_without_issue["issues"] = code_without_issue["issues"][:-1]
                issue_without_code = json.loads(command.canonical.canonical_bytes())
                issue_without_code["processability"]["basis_codes"] = list(BASIS_CODES[:-1])
                invalid_basis_vectors = (
                    _payload_with_basis_codes(command, tuple(reversed(BASIS_CODES))),
                    _payload_with_basis_codes(command, (*BASIS_CODES, BASIS_CODES[0])),
                    _payload_with_envelope(command, disallowed),
                    _payload_with_envelope(command, processable_with_codes),
                    _payload_with_envelope(command, not_processable_without_codes),
                    _payload_with_envelope(command, code_without_issue),
                    _payload_with_envelope(command, issue_without_code),
                )
                assert canonical_envelope_payload["processability"]["basis_codes"] == list(
                    BASIS_CODES
                )
                for invalid_payload in invalid_basis_vectors:
                    with pytest.raises(DBAPIError) as rejected, connection.begin_nested():
                        connection.execute(
                            text(
                                "SELECT ingestion.insert_canonical_observation_v1("
                                ":tenant,:batch,CAST(:payload AS jsonb))"
                            ),
                            {
                                "tenant": universal_case.tenant_id,
                                "batch": batch,
                                "payload": json.dumps(
                                    invalid_payload,
                                    separators=(",", ":"),
                                ),
                            },
                        )
                    assert "processability basis/issue mismatch" in str(rejected.value)
            _insert_command_issues(connection, command)
            insert_canonical_observation(connection, command=command)
    with migration.begin() as connection:
        connection.execute(
            text("UPDATE ingestion.import_batches SET state='VALIDATED' WHERE id=:batch"),
            {"batch": batch},
        )
    with Session(app) as session:
        snapshot, _, replayed = finalize_snapshot_transaction(
            session,
            access=_access(universal_case),
            batch_id=batch,
            session_digest=universal_case.session_digest,
            correlation_id=correlation,
        )
    assert replayed is False
    with migration.connect() as connection:
        assert connection.execute(
            text(
                "SELECT total_records,canonical_records,processable_records,"
                "not_processable_records,classification_not_evaluated_records "
                "FROM ingestion.technical_snapshots_v2 WHERE id=:snapshot"
            ),
            {"snapshot": snapshot},
        ).one() == (3, 3, 2, 1, 3)
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM ingestion.staging_canonical_observations "
                    "WHERE batch_id=:batch AND processability_state='NOT_PROCESSABLE' "
                    "AND source_occurrence_fingerprint_sha256 IS NULL"
                ),
                {"batch": batch},
            )
            == 1
        )


def test_single_public_snapshot_boundary_and_receipt(
    database_engines: tuple[Engine, Engine], universal_case: UniversalCase
) -> None:
    app, migration = database_engines
    correlation = uuid4()
    with Session(app) as session:
        snapshot, digest, replayed = finalize_snapshot_transaction(
            session,
            access=_access(universal_case),
            batch_id=universal_case.batch_id,
            session_digest=universal_case.session_digest,
            correlation_id=correlation,
        )
    assert len(digest) == 32 and replayed is False

    def replay() -> tuple[UUID, bytes, bool]:
        with Session(app) as session:
            return finalize_snapshot_transaction(
                session,
                access=_access(universal_case),
                batch_id=universal_case.batch_id,
                session_digest=universal_case.session_digest,
                correlation_id=correlation,
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(lambda _: replay(), range(2))) == [
            (snapshot, digest, True),
            (snapshot, digest, True),
        ]
    with migration.connect() as connection:
        receipt = connection.execute(
            text(
                "SELECT command_type,fingerprint_version,batch_id,result_id FROM ingestion.command_receipts "
                "WHERE tenant_id=:tenant AND correlation_id=:correlation"
            ),
            {"tenant": universal_case.tenant_id, "correlation": correlation},
        ).one()
        stored = connection.execute(
            text(
                "SELECT canonical_membership_root_sha256,"
                "classification_membership_root_sha256,issue_membership_root_sha256,"
                "canonical_manifest_bytes,classification_manifest_bytes,issue_manifest_bytes,"
                "snapshot_manifest_bytes,m.compatibility_sha256,s.total_records,"
                "s.processable_records,s.not_processable_records,s.not_evaluable_records,"
                "s.warning_count,s.error_count,s.artifact_sha256,s.manifest_key,s.manifest_version "
                "FROM ingestion.technical_snapshots_v2 s JOIN ingestion.universal_source_manifests m "
                "USING(manifest_key,manifest_version) WHERE s.id=:snapshot"
            ),
            {"snapshot": snapshot},
        ).one()
        members = connection.execute(
            text(
                "SELECT member_sequence,canonical_member_bytes,classification_member_bytes "
                "FROM ingestion.technical_snapshot_v2_record_members "
                "WHERE snapshot_id=:snapshot ORDER BY member_sequence"
            ),
            {"snapshot": snapshot},
        ).all()
    assert receipt == ("FINALIZE_TECHNICAL_SNAPSHOT_V2", 1, universal_case.batch_id, snapshot)
    roots = (
        membership_chain_v1(
            CANONICAL_MEMBERS_DOMAIN,
            [(row.member_sequence, row.canonical_member_bytes) for row in members],
            member_count=len(members),
        ),
        membership_chain_v1(
            CLASSIFICATION_MEMBERS_DOMAIN,
            [(row.member_sequence, row.classification_member_bytes) for row in members],
            member_count=len(members),
        ),
        membership_chain_v1(ISSUE_MEMBERS_DOMAIN, [], member_count=0),
    )
    assert stored[:3] == roots
    expected_headers = (
        canonical_header_bytes_v1(
            compatibility_sha256=stored.compatibility_sha256,
            membership_root_sha256=roots[0],
            total_records=stored.total_records,
            canonical_records=stored.total_records,
            processable_records=stored.processable_records,
            not_processable_records=stored.not_processable_records,
        ),
        classification_header_bytes_v1(
            compatibility_sha256=stored.compatibility_sha256,
            membership_root_sha256=roots[1],
            member_count=len(members),
            projection_evaluable_records=stored.total_records - stored.not_evaluable_records,
            not_evaluable_records=stored.not_evaluable_records,
            not_evaluated_records=stored.total_records,
        ),
        issue_header_bytes_v1(
            compatibility_sha256=stored.compatibility_sha256,
            membership_root_sha256=roots[2],
            member_count=0,
            warning_count=stored.warning_count,
            error_count=stored.error_count,
        ),
    )
    assert stored[3:6] == expected_headers
    assert stored.snapshot_manifest_bytes == snapshot_manifest_header_v2(
        tenant_id=universal_case.tenant_id,
        batch_id=universal_case.batch_id,
        artifact_sha256=stored.artifact_sha256,
        manifest_key=stored.manifest_key,
        manifest_version=stored.manifest_version,
        canonical_header_sha256=sha256(expected_headers[0]).digest(),
        classification_header_sha256=sha256(expected_headers[1]).digest(),
        issue_header_sha256=sha256(expected_headers[2]).digest(),
        total_records=stored.total_records,
    )
    with migration.begin() as connection:
        with pytest.raises(DBAPIError), connection.begin_nested():
            connection.execute(
                text(
                    "UPDATE ingestion.staging_canonical_observations "
                    "SET canonical_envelope_bytes=canonical_envelope_bytes||'00'::bytea "
                    "WHERE tenant_id=:tenant AND staging_record_id=:staging"
                ),
                {
                    "tenant": universal_case.tenant_id,
                    "staging": universal_case.staging_record_id,
                },
            )
        with pytest.raises(DBAPIError), connection.begin_nested():
            connection.execute(
                text(
                    "UPDATE ingestion.technical_snapshot_v2_record_members "
                    "SET canonical_member_bytes=canonical_member_bytes||'00'::bytea "
                    "WHERE tenant_id=:tenant AND snapshot_id=:snapshot"
                ),
                {"tenant": universal_case.tenant_id, "snapshot": snapshot},
            )

    with app.begin() as connection, pytest.raises(DBAPIError):
        connection.execute(
            text(
                "SELECT * FROM ingestion.finalize_technical_snapshot_v2("
                ":tenant,:batch,:digest,:correlation)"
            ),
            {
                "tenant": universal_case.tenant_id,
                "batch": universal_case.batch_id,
                "digest": universal_case.session_digest,
                "correlation": correlation,
            },
        )
    other_tenant = uuid4()
    with Session(app) as session, pytest.raises(DBAPIError):
        finalize_snapshot_transaction(
            session,
            access=TenantAccessContext(
                principal_id=universal_case.principal_id,
                tenant_id=other_tenant,
                tenant_slug="other",
                tenant_display_name="Other",
                membership_id=None,
                authorization_version=1,
                capability_codes=frozenset(),
            ),
            batch_id=universal_case.batch_id,
            session_digest=universal_case.session_digest,
            correlation_id=correlation,
        )


def test_app_cannot_execute_snapshot_primitives(database_engines: tuple[Engine, Engine]) -> None:
    app, migration = database_engines
    with migration.connect() as connection:
        grants = dict(
            connection.execute(
                text(
                    "SELECT p.proname,has_function_privilege('tivm_core_app',p.oid,'EXECUTE') "
                    "FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                    "WHERE n.nspname='ingestion' AND p.proname=ANY(:names)"
                ),
                {
                    "names": [
                        "begin_technical_snapshot_v2",
                        "append_snapshot_v2_record_members",
                        "append_snapshot_v2_issue_members",
                        "complete_technical_snapshot_v2",
                        "finalize_technical_snapshot_v2",
                        "materialize_universal_resolution_v1",
                        "lock_canonical_batch_shared_v1",
                    ]
                },
            ).all()
        )
    assert grants["finalize_technical_snapshot_v2"] is True
    assert grants["materialize_universal_resolution_v1"] is True
    assert all(
        not value
        for name, value in grants.items()
        if name not in {"finalize_technical_snapshot_v2", "materialize_universal_resolution_v1"}
    )
    with app.begin() as connection, pytest.raises(DBAPIError):
        connection.execute(
            text(
                "SELECT ingestion.materialize_universal_resolution_v1("
                ":tenant,:staging,1,'NOT_PROCESSABLE',NULL)"
            ),
            {"tenant": uuid4(), "staging": uuid4()},
        )
