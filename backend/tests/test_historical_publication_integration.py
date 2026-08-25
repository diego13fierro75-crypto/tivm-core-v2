"""Comparación histórica, aprobación, publicación y reconciliación de Bloque B."""

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from tivm_core.modules.asset_identity.models import Asset
from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.iam.tenant_context import set_tenant_context
from tivm_core.modules.ingestion.evidence_sanitizer import sanitize_description
from tivm_core.modules.ingestion.historical_comparison_service import (
    approve_import,
    prepare_historical_comparison,
)
from tivm_core.modules.ingestion.models import (
    ImportApproval,
    ImportBatch,
    IngestionArtifact,
    ParserRun,
    ProfileRun,
    StagingRecord,
    TechnicalSnapshot,
)
from tivm_core.modules.ingestion.publication_service import (
    _SourceAuthority,
    publish_import,
    staging_record_to_observation_input,
)
from tivm_core.modules.ingestion.service import InvalidBatchTransition
from tivm_core.modules.source_management.models import SourceContract, SourceInstance
from tivm_core.modules.vulnerability_management.models import (
    Finding,
    FindingReference,
    Observation,
)
from tivm_core.modules.vulnerability_management.service import publish_observation

pytestmark = pytest.mark.integration


@dataclass(frozen=True)
class HistoricalCase:
    principal_id: UUID
    tenant_a: UUID
    tenant_b: UUID
    membership_a: UUID
    membership_b: UUID
    source_system_id: UUID
    source_code: str
    contract_id: UUID
    mapping_id: UUID
    instance_a: UUID
    instance_b: UUID


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode()).digest()


@pytest.fixture(scope="module")
def historical_case(database_engines: tuple[Engine, Engine]) -> Iterator[HistoricalCase]:
    _, migration_engine = database_engines
    suffix = uuid4().hex[:12]
    source_code = f"BLOCKB_{suffix.upper()}"
    with migration_engine.begin() as connection:
        principal_id = connection.scalar(
            text(
                "INSERT INTO iam.principals(email,display_name) "
                "VALUES(:email,'Block B actor') RETURNING id"
            ),
            {"email": f"block-b-{suffix}@example.test"},
        )
        tenant_a, tenant_b = connection.execute(
            text(
                "INSERT INTO iam.tenants(slug,display_name) VALUES "
                "(:a,'Block B tenant A'),(:b,'Block B tenant B') RETURNING id"
            ),
            {"a": f"block-b-a-{suffix}", "b": f"block-b-b-{suffix}"},
        ).scalars()
        membership_a, membership_b = connection.execute(
            text(
                "INSERT INTO iam.memberships("
                "principal_id,tenant_id,status,invited_at,activated_at,"
                "created_by_principal_id,updated_by_principal_id) VALUES "
                "(:principal,:a,'ACTIVE',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,:principal,:principal),"
                "(:principal,:b,'ACTIVE',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,"
                ":principal,:principal) "
                "RETURNING id"
            ),
            {"principal": principal_id, "a": tenant_a, "b": tenant_b},
        ).scalars()
        source_system_id = connection.scalar(
            text(
                "INSERT INTO source.source_systems(code,display_name,source_kind,status) "
                "VALUES(:code,'Block B scanner','FILE','ACTIVE') RETURNING id"
            ),
            {"code": source_code},
        )
        contract_id = connection.scalar(
            text(
                "INSERT INTO source.source_contracts("
                "source_system_id,contract_code,contract_version,format_kind,"
                "normalized_schema_version,parser_key,parser_version,descriptor_hash,status) "
                "VALUES(:system,'SYNTHETIC_CSV',1,'CSV',1,'block-b-csv','1.0.0',"
                ":digest,'ACTIVE') RETURNING id"
            ),
            {"system": source_system_id, "digest": _digest(f"contract-{suffix}")},
        )
        mapping_id = connection.scalar(
            text(
                "INSERT INTO source.mapping_versions("
                "source_contract_id,version,normalized_schema_version,descriptor,"
                "descriptor_sha256,status) VALUES(:contract,1,1,'{}'::jsonb,:digest,'ACTIVE') "
                "RETURNING id"
            ),
            {"contract": contract_id, "digest": _digest(f"mapping-{suffix}")},
        )
        instance_a, instance_b = connection.execute(
            text(
                "INSERT INTO source.source_instances("
                "tenant_id,source_system_id,source_contract_id,namespace,display_name,"
                "created_by_principal_id,status) VALUES "
                "(:a,:system,:contract,'scanner-main','Block B scanner',:principal,'ACTIVE'),"
                "(:b,:system,:contract,'scanner-main','Block B scanner',:principal,'ACTIVE') "
                "RETURNING id"
            ),
            {
                "a": tenant_a,
                "b": tenant_b,
                "system": source_system_id,
                "contract": contract_id,
                "principal": principal_id,
            },
        ).scalars()
    try:
        yield HistoricalCase(
            principal_id,
            tenant_a,
            tenant_b,
            membership_a,
            membership_b,
            source_system_id,
            source_code,
            contract_id,
            mapping_id,
            instance_a,
            instance_b,
        )
    finally:
        with migration_engine.begin() as connection:
            connection.execute(
                text("DELETE FROM source.source_instances WHERE id=ANY(:ids)"),
                {"ids": [instance_a, instance_b]},
            )
            connection.execute(
                text("DELETE FROM iam.memberships WHERE id=ANY(:ids)"),
                {"ids": [membership_a, membership_b]},
            )
            connection.execute(
                text("DELETE FROM source.mapping_versions WHERE id=:id"), {"id": mapping_id}
            )
            connection.execute(
                text("DELETE FROM source.source_contracts WHERE id=:id"), {"id": contract_id}
            )
            connection.execute(
                text("DELETE FROM source.source_systems WHERE id=:id"),
                {"id": source_system_id},
            )
            connection.execute(
                text("DELETE FROM iam.tenants WHERE id=ANY(:ids)"),
                {"ids": [tenant_a, tenant_b]},
            )
            connection.execute(
                text("DELETE FROM iam.principals WHERE id=:id"), {"id": principal_id}
            )


def _access(case: HistoricalCase, *, tenant_b: bool = False) -> TenantAccessContext:
    return TenantAccessContext(
        principal_id=case.principal_id,
        tenant_id=case.tenant_b if tenant_b else case.tenant_a,
        tenant_slug="block-b-b" if tenant_b else "block-b-a",
        tenant_display_name="Block B tenant B" if tenant_b else "Block B tenant A",
        membership_id=case.membership_b if tenant_b else case.membership_a,
        authorization_version=1,
        capability_codes=frozenset({"imports.reconcile", "imports.publish"}),
    )


def _present(value: object) -> dict[str, object]:
    return {"state": "PRESENT", "value": value}


def _absent() -> dict[str, object]:
    return {"state": "ABSENT"}


def _payload(
    case: HistoricalCase,
    *,
    scan: str,
    plugin: str | None,
    sequence: int,
    observed_at: datetime,
) -> dict[str, object]:
    evidence = _digest(f"evidence-{scan}-{plugin}-{sequence}")
    cve_by_scan = {
        "january": "CVE-2026-1001",
        "february": "CVE-2026-9001",
    }
    references = (
        [
            {
                "identifier_type": "CVE",
                "namespace": None,
                "raw_value": cve_by_scan[scan],
                "normalized_value": cve_by_scan[scan],
            }
        ]
        if plugin == "X" and scan in cve_by_scan
        else []
    )
    return {
        "schema": "tivm.normalized-record",
        "schema_version": 1,
        "source_system": case.source_code,
        "source_namespace": "scanner-main",
        "source_record_id": _present(f"{scan}-{plugin}-{sequence}"),
        "source_occurrence_id": _present(f"result-{uuid4()}"),
        "source_asset_id": _present("asset-a"),
        "observed_asset_identifiers": [],
        "observed_at": _present(observed_at.isoformat().replace("+00:00", "Z")),
        "source_first_seen_at": _absent(),
        "source_last_seen_at": _absent(),
        "plugin_namespace": _present("synthetic") if plugin else _absent(),
        "plugin_id": _present(plugin) if plugin else _absent(),
        "plugin_name": _present(f"Plugin {plugin}") if plugin else _absent(),
        "reported_title": _present(f"Finding {plugin}") if plugin else _present("Unknown"),
        "reported_severity": _present("high"),
        "normalized_technical_severity_candidate": "HIGH",
        "finding_type_candidate": "ACTIONABLE",
        "references": references,
        "service_context": {
            "port": _present(443),
            "protocol": _present("tcp"),
            "service": _present("https"),
        },
        "evidence_payload": _present({"scan": scan, "plugin": plugin}),
        "evidence_reference": _absent(),
        "evidence_sha256": evidence.hex(),
        "raw_locator": {"row": sequence},
        "parser_key": "block-b-csv",
        "parser_version": "1.0.0",
        "mapping_version": 1,
        "normalized_contract_version": 1,
    }


def _seed_batch(
    session: Session,
    case: HistoricalCase,
    access: TenantAccessContext,
    asset_id: UUID,
    *,
    scan: str,
    plugins: tuple[str | None, ...],
    observed_at: datetime,
    invalid_sequences: frozenset[int] = frozenset(),
    informational_sequences: frozenset[int] = frozenset(),
    affected_resource_fingerprints: tuple[str | None, ...] | None = None,
    source_identity_cves: tuple[str | None, ...] | None = None,
    evidence_keys: tuple[str, ...] | None = None,
    source_occurrence_ids: tuple[str, ...] | None = None,
    evidence_aggregation: str = "WITHIN_FINDING",
) -> tuple[ImportBatch, TechnicalSnapshot]:
    if affected_resource_fingerprints is not None and len(affected_resource_fingerprints) != len(
        plugins
    ):
        raise ValueError("affected resource fixture count must match plugins")
    if source_identity_cves is not None and len(source_identity_cves) != len(plugins):
        raise ValueError("source identity fixture count must match plugins")
    if evidence_keys is not None and len(evidence_keys) != len(plugins):
        raise ValueError("evidence fixture count must match plugins")
    if source_occurrence_ids is not None and len(source_occurrence_ids) != len(plugins):
        raise ValueError("source occurrence fixture count must match plugins")
    now = datetime.now(UTC)
    artifact_hash = _digest(f"artifact-{scan}-{uuid4()}")
    instance_id = case.instance_b if access.tenant_id == case.tenant_b else case.instance_a
    artifact = IngestionArtifact(
        tenant_id=access.tenant_id,
        source_instance_id=instance_id,
        original_filename=f"{scan}.csv",
        byte_size=len(plugins),
        declared_media_type="text/csv",
        detected_media_type="text/csv",
        sha256=artifact_hash,
        storage_provider="TEST",
        storage_reference=f"block-b/{scan}/{uuid4()}",
        detected_format_kind="CSV",
        detection_outcome="KNOWN_CONTRACT",
        detector_key="block-b-seed",
        detector_version="1.0.0",
        status="STORED",
        received_at=now,
        stored_at=now,
        received_by_principal_id=access.principal_id,
    )
    session.add(artifact)
    session.flush()
    valid_count = len(plugins) - len(invalid_sequences)
    batch = ImportBatch(
        tenant_id=access.tenant_id,
        artifact_id=artifact.id,
        source_instance_id=instance_id,
        source_contract_id=case.contract_id,
        tenant_mapping_version_id=None,
        processing_generation=1,
        state="ASSET_RESOLUTION_COMPLETED",
        requested_by_principal_id=access.principal_id,
        source_selection_method="HUMAN",
        source_selected_at=now,
        source_selected_by_principal_id=access.principal_id,
        total_records=len(plugins),
        parsed_records=len(plugins),
        valid_records=valid_count,
        invalid_records=len(invalid_sequences),
        ready_records=valid_count,
    )
    session.add(batch)
    session.flush()
    profile = ProfileRun(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        run_sequence=1,
        artifact_sha256=artifact_hash,
        profiler_key="block-b-seed",
        profiler_version="1.0.0",
        format_kind="CSV",
        structure_kind="TABULAR",
        state="SUCCEEDED",
        structural_signature_version=1,
        structural_signature_sha256=_digest(f"structure-{scan}"),
        record_count=len(plugins),
        field_count=1,
        value_count=len(plugins),
        warning_count=0,
        error_count=0,
        summary={},
        requested_by_principal_id=access.principal_id,
        finished_at=now,
    )
    parser = ParserRun(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        run_sequence=1,
        source_contract_id=case.contract_id,
        mapping_version_id=case.mapping_id,
        parser_key="block-b-csv",
        parser_version="1.0.0",
        normalized_schema_version=1,
        artifact_sha256=artifact_hash,
        state="SUCCEEDED",
        total_records=len(plugins),
        valid_records=valid_count,
        invalid_records=len(invalid_sequences),
        finished_at=now,
        executor_kind="HUMAN",
        executor_principal_id=access.principal_id,
    )
    session.add_all((profile, parser))
    session.flush()
    records: list[StagingRecord] = []
    for sequence, plugin in enumerate(plugins, start=1):
        invalid = sequence in invalid_sequences
        payload = _payload(
            case,
            scan=scan,
            plugin=plugin,
            sequence=sequence,
            observed_at=observed_at,
        )
        resource_fingerprint = (
            affected_resource_fingerprints[sequence - 1]
            if affected_resource_fingerprints is not None
            else None
        )
        if resource_fingerprint is not None:
            payload["schema_version"] = 2
            payload["normalized_contract_version"] = 2
            payload["plugin_namespace"] = _present("GREENBONE_NVT")
            payload["affected_resource_context"] = {
                "kind": "WEB_RESOURCE_SET_SHA256",
                "normalization_version": 1,
                "fingerprint_sha256": resource_fingerprint,
                "resource_count": 1,
            }
        if source_identity_cves is not None:
            cve = source_identity_cves[sequence - 1]
            identity_references = (
                [
                    {
                        "identifier_type": "CVE",
                        "namespace": "CVE",
                        "raw_value": cve,
                        "normalized_value": cve,
                    }
                ]
                if cve is not None
                else []
            )
            payload["schema_version"] = 2
            payload["normalized_contract_version"] = 2
            payload["references"] = identity_references
            payload["source_identity_context"] = {
                "kind": "SOURCE_REFERENCE_SET",
                "policy_key": "TENABLE_PLUGIN_CVE_PORT_V1",
                "normalization_version": 1,
                "references": identity_references,
                "evidence_aggregation": evidence_aggregation,
            }
            payload["evidence_sha256"] = _digest(
                evidence_keys[sequence - 1] if evidence_keys is not None else f"evidence-{sequence}"
            ).hex()
        if sequence in informational_sequences:
            payload["finding_type_candidate"] = "INFORMATIONAL"
            payload["normalized_technical_severity_candidate"] = None
        occurrence_id = (
            source_occurrence_ids[sequence - 1]
            if source_occurrence_ids is not None
            else f"result-{uuid4()}"
        )
        payload["source_occurrence_id"] = _present(occurrence_id)
        record = StagingRecord(
            tenant_id=access.tenant_id,
            batch_id=batch.id,
            record_sequence=sequence,
            raw_locator={"row": sequence},
            raw_record_sha256=_digest(f"raw-{scan}-{sequence}"),
            source_record_id=f"{scan}-{plugin}-{sequence}",
            source_occurrence_id=occurrence_id,
            source_record_fingerprint=_digest(f"source-{scan}-{sequence}"),
            normalized_contract_version=(2 if source_identity_cves is not None else 1),
            normalized_payload=payload,
            validation_state="INVALID" if invalid else "VALID",
            resolution_state="NOT_ATTEMPTED" if invalid else "MATCHED",
            resolved_asset_id=None if invalid else asset_id,
            publication_state="NOT_PUBLISHABLE" if invalid else "READY",
            validation_fingerprint=_digest(f"validation-{scan}-{sequence}"),
            resolution_fingerprint=(None if invalid else _digest(f"resolution-{scan}-{sequence}")),
        )
        records.append(record)
    session.add_all(records)
    session.flush()
    snapshot = TechnicalSnapshot(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        profile_run_id=profile.id,
        parser_run_id=parser.id,
        artifact_sha256=artifact_hash,
        structural_signature_version=1,
        structural_signature_sha256=profile.structural_signature_sha256,
        parser_key="block-b-csv",
        parser_version="1.0.0",
        mapping_version_id=case.mapping_id,
        mapping_descriptor_sha256=_digest(f"mapping-{case.source_code[-12:].lower()}"),
        normalization_key="normalized-record-v1",
        normalization_version="1.0.0",
        normalization_descriptor_sha256=_digest("normalized-v1"),
        normalized_schema_version=1,
        staging_manifest_sha256=_digest(f"staging-{scan}"),
        issue_manifest_sha256=_digest(f"issues-{scan}"),
        total_records=len(plugins),
        valid_records=valid_count,
        invalid_records=len(invalid_sequences),
        warning_count=0,
        error_count=len(invalid_sequences),
        snapshot_sha256=_digest(f"snapshot-{scan}-{uuid4()}"),
        state="CURRENT",
        created_by_principal_id=access.principal_id,
    )
    session.add(snapshot)
    session.flush()
    return batch, snapshot


def _compare_approve_publish(
    session: Session,
    access: TenantAccessContext,
    batch: ImportBatch,
):
    comparison = prepare_historical_comparison(
        session,
        access,
        import_id=batch.id,
        expected_version=batch.version_no,
        correlation_id=uuid4(),
    )
    approval = approve_import(
        session,
        access,
        import_id=batch.id,
        comparison_id=comparison.comparison.id,
        expected_version=comparison.batch.version_no,
        accept_warnings=False,
        correlation_id=uuid4(),
    )
    publication = publish_import(
        session,
        access,
        import_id=batch.id,
        expected_version=approval.batch.version_no,
        correlation_id=uuid4(),
    )
    return comparison, approval, publication


def test_historical_approval_publication_and_reconciliation(
    database_engines: tuple[Engine, Engine], historical_case: HistoricalCase
) -> None:
    app_engine, _ = database_engines
    access_a = _access(historical_case)
    access_b = _access(historical_case, tenant_b=True)
    with Session(app_engine, expire_on_commit=False) as session:
        transaction = session.begin()
        try:
            set_tenant_context(session.connection(), access_a.tenant_id)
            asset_a = Asset(
                tenant_id=access_a.tenant_id,
                display_name="Asset A",
                created_by_principal_id=access_a.principal_id,
                updated_by_principal_id=access_a.principal_id,
            )
            session.add(asset_a)
            session.flush()

            january, january_snapshot = _seed_batch(
                session,
                historical_case,
                access_a,
                asset_a.id,
                scan="january",
                plugins=("X", "Y", "Z"),
                observed_at=datetime(2026, 1, 15, tzinfo=UTC),
            )
            january_comparison = prepare_historical_comparison(
                session,
                access_a,
                import_id=january.id,
                expected_version=january.version_no,
                correlation_id=uuid4(),
            )
            assert (
                january_comparison.counts.new,
                january_comparison.counts.reobserved,
                january_comparison.counts.duplicate,
            ) == (3, 0, 0)
            with pytest.raises(InvalidBatchTransition, match="human approval"):
                publish_import(
                    session,
                    access_a,
                    import_id=january.id,
                    expected_version=january_comparison.batch.version_no,
                    correlation_id=uuid4(),
                )
            january_approval = approve_import(
                session,
                access_a,
                import_id=january.id,
                comparison_id=january_comparison.comparison.id,
                expected_version=january_comparison.batch.version_no,
                accept_warnings=False,
                correlation_id=uuid4(),
            )
            assert january_approval.approval.technical_snapshot_id == january_snapshot.id
            assert january_approval.approval.snapshot_sha256 == january_snapshot.snapshot_sha256
            assert (
                january_approval.approval.comparison_sha256
                == january_comparison.comparison.comparison_sha256
            )
            with pytest.raises(DBAPIError), session.begin_nested():
                session.execute(
                    sa.update(ImportApproval)
                    .where(ImportApproval.id == january_approval.approval.id)
                    .values(warnings_accepted=True)
                )
            january_publication = publish_import(
                session,
                access_a,
                import_id=january.id,
                expected_version=january_approval.batch.version_no,
                correlation_id=uuid4(),
            )
            assert january_publication.batch.state == "COMPLETED"
            assert january_publication.reconciliation.reconciled is True

            february, february_snapshot = _seed_batch(
                session,
                historical_case,
                access_a,
                asset_a.id,
                scan="february",
                plugins=("X", "Y", "Z", "W"),
                observed_at=datetime(2026, 2, 15, tzinfo=UTC),
            )
            february_comparison, february_approval, february_publication = _compare_approve_publish(
                session, access_a, february
            )
            assert (
                february_comparison.counts.new,
                february_comparison.counts.reobserved,
                february_comparison.counts.duplicate,
            ) == (1, 3, 0)
            assert february_approval.approval.technical_snapshot_id == february_snapshot.id
            assert february_publication.reconciliation.expected_records == 4
            assert february_publication.reconciliation.findings_created == 1
            assert february_publication.reconciliation.findings_reused == 3
            assert february_publication.reconciliation.observations_created == 4

            findings = tuple(
                session.scalars(sa.select(Finding).where(Finding.tenant_id == access_a.tenant_id))
            )
            observations = tuple(
                session.scalars(
                    sa.select(Observation).where(Observation.tenant_id == access_a.tenant_id)
                )
            )
            assert len(findings) == 4
            assert len(observations) == 7
            assert {finding.identity_basis for finding in findings} == {"SOURCE_PLUGIN_CONTEXT"}
            assert all(
                observation.import_batch_id is not None
                and observation.artifact_id is not None
                and observation.source_instance_id == historical_case.instance_a
                and observation.technical_snapshot_id is not None
                and observation.staging_record_id is not None
                for observation in observations
            )
            finding_by_plugin = {
                plugin: finding
                for plugin, finding in session.execute(
                    sa.select(Observation.plugin_id, Finding)
                    .join(
                        Finding,
                        sa.and_(
                            Finding.tenant_id == Observation.tenant_id,
                            Finding.id == Observation.finding_id,
                        ),
                    )
                    .where(
                        Observation.tenant_id == access_a.tenant_id,
                        Observation.import_batch_id == february.id,
                    )
                )
            }
            assert set(finding_by_plugin) == {"X", "Y", "Z", "W"}
            assert all(finding_by_plugin[key].version_no == 2 for key in ("X", "Y", "Z"))
            assert finding_by_plugin["W"].version_no == 1
            assert (
                session.scalar(
                    sa.select(sa.func.count())
                    .select_from(FindingReference)
                    .where(
                        FindingReference.tenant_id == access_a.tenant_id,
                        FindingReference.finding_id == finding_by_plugin["X"].id,
                    )
                )
                == 2
            )

            duplicate_batch, _ = _seed_batch(
                session,
                historical_case,
                access_a,
                asset_a.id,
                scan="duplicate",
                plugins=("X", "X"),
                observed_at=datetime(2026, 3, 1, tzinfo=UTC),
            )
            duplicate_comparison, _, duplicate_publication = _compare_approve_publish(
                session, access_a, duplicate_batch
            )
            assert (
                duplicate_comparison.counts.reobserved,
                duplicate_comparison.counts.duplicate,
            ) == (1, 1)
            assert duplicate_publication.reconciliation.expected_records == 2
            assert duplicate_publication.reconciliation.observations_created == 1
            assert (
                session.scalar(
                    sa.select(sa.func.count())
                    .select_from(Observation)
                    .where(
                        Observation.tenant_id == access_a.tenant_id,
                        Observation.import_batch_id == duplicate_batch.id,
                    )
                )
                == 1
            )
            assert (
                session.scalar(
                    sa.select(sa.func.count())
                    .select_from(Finding)
                    .where(Finding.tenant_id == access_a.tenant_id)
                )
                == 4
            )

            y_version = finding_by_plugin["Y"].version_no
            z_version = finding_by_plugin["Z"].version_no
            absence_batch, _ = _seed_batch(
                session,
                historical_case,
                access_a,
                asset_a.id,
                scan="absence",
                plugins=("X",),
                observed_at=datetime(2026, 4, 1, tzinfo=UTC),
            )
            absence_comparison, _, _ = _compare_approve_publish(session, access_a, absence_batch)
            assert absence_comparison.counts.reobserved == 1
            session.refresh(finding_by_plugin["Y"])
            session.refresh(finding_by_plugin["Z"])
            assert (finding_by_plugin["Y"].record_status, finding_by_plugin["Y"].version_no) == (
                "ACTIVE",
                y_version,
            )
            assert (finding_by_plugin["Z"].record_status, finding_by_plugin["Z"].version_no) == (
                "ACTIVE",
                z_version,
            )

            rejected_batch, _ = _seed_batch(
                session,
                historical_case,
                access_a,
                asset_a.id,
                scan="not-processable",
                plugins=(None, None),
                observed_at=datetime(2026, 5, 1, tzinfo=UTC),
                invalid_sequences=frozenset({2}),
            )
            rejected_comparison, _, rejected_publication = _compare_approve_publish(
                session, access_a, rejected_batch
            )
            assert (
                rejected_comparison.counts.rejected,
                rejected_comparison.counts.not_processable,
            ) == (1, 1)
            assert rejected_publication.batch.state == "COMPLETED_WITH_QUARANTINE"
            assert rejected_publication.reconciliation.expected_records == 2
            assert rejected_publication.reconciliation.observations_created == 0
            assert rejected_publication.reconciliation.reconciled is True

            informational_batch, _ = _seed_batch(
                session,
                historical_case,
                access_a,
                asset_a.id,
                scan="informational",
                plugins=("INFO",),
                observed_at=datetime(2026, 5, 15, tzinfo=UTC),
                informational_sequences=frozenset({1}),
            )
            informational_comparison, _, _ = _compare_approve_publish(
                session, access_a, informational_batch
            )
            assert (
                informational_comparison.counts.new,
                informational_comparison.counts.informational,
            ) == (1, 1)
            informational_finding = session.scalar(
                sa.select(Finding)
                .join(
                    Observation,
                    sa.and_(
                        Observation.tenant_id == Finding.tenant_id,
                        Observation.finding_id == Finding.id,
                    ),
                )
                .where(Observation.import_batch_id == informational_batch.id)
            )
            assert informational_finding is not None
            assert (
                informational_finding.finding_type,
                informational_finding.technical_severity,
            ) == ("INFORMATIONAL", None)

            drift_batch, drift_snapshot = _seed_batch(
                session,
                historical_case,
                access_a,
                asset_a.id,
                scan="history-drift",
                plugins=("DRIFT",),
                observed_at=datetime(2026, 6, 1, tzinfo=UTC),
            )
            drift_comparison = prepare_historical_comparison(
                session,
                access_a,
                import_id=drift_batch.id,
                expected_version=drift_batch.version_no,
                correlation_id=uuid4(),
            )
            assert drift_comparison.counts.new == 1
            with (
                pytest.raises(InvalidBatchTransition, match="historical state changed"),
                session.begin_nested(),
            ):
                drift_record = session.scalar(
                    sa.select(StagingRecord).where(
                        StagingRecord.tenant_id == access_a.tenant_id,
                        StagingRecord.batch_id == drift_batch.id,
                    )
                )
                drift_artifact = session.get(IngestionArtifact, drift_batch.artifact_id)
                assert drift_record is not None and drift_artifact is not None
                instance = session.get(SourceInstance, historical_case.instance_a)
                contract = session.get(SourceContract, historical_case.contract_id)
                assert instance is not None and contract is not None
                mapped = staging_record_to_observation_input(
                    drift_record,
                    authority=_SourceAuthority(
                        drift_artifact, instance, contract, historical_case.source_code
                    ),
                    snapshot=drift_snapshot,
                )
                publish_observation(
                    session,
                    access_a,
                    mapped.item,
                    correlation_id=uuid4(),
                    observation_sequence=1,
                )
                approval = approve_import(
                    session,
                    access_a,
                    import_id=drift_batch.id,
                    comparison_id=drift_comparison.comparison.id,
                    expected_version=drift_comparison.batch.version_no,
                    accept_warnings=False,
                    correlation_id=uuid4(),
                )
                publish_import(
                    session,
                    access_a,
                    import_id=drift_batch.id,
                    expected_version=approval.batch.version_no,
                    correlation_id=uuid4(),
                )

            set_tenant_context(session.connection(), access_b.tenant_id)
            asset_b = Asset(
                tenant_id=access_b.tenant_id,
                display_name="Asset A",
                created_by_principal_id=access_b.principal_id,
                updated_by_principal_id=access_b.principal_id,
            )
            session.add(asset_b)
            session.flush()
            tenant_b_batch, _ = _seed_batch(
                session,
                historical_case,
                access_b,
                asset_b.id,
                scan="tenant-b",
                plugins=("X",),
                observed_at=datetime(2026, 2, 15, tzinfo=UTC),
            )
            tenant_b_comparison = prepare_historical_comparison(
                session,
                access_b,
                import_id=tenant_b_batch.id,
                expected_version=tenant_b_batch.version_no,
                correlation_id=uuid4(),
            )
            assert (tenant_b_comparison.counts.new, tenant_b_comparison.counts.reobserved) == (
                1,
                0,
            )
        finally:
            transaction.rollback()


def test_greenbone_web_resource_identity_duplicate_reobserved_and_new(
    database_engines: tuple[Engine, Engine], historical_case: HistoricalCase
) -> None:
    app_engine, _ = database_engines
    access = _access(historical_case)

    def resource_fingerprint(path: str) -> str:
        sanitized = sanitize_description(f"Affected resource: http://192.168.50.10{path}")
        assert sanitized.affected_resource_fingerprint is not None
        return sanitized.affected_resource_fingerprint.hex()

    resource_a = resource_fingerprint("/resource-a")
    resource_b = resource_fingerprint("/resource-b")
    resource_c = resource_fingerprint("/resource-c")
    oid = "1.3.6.1.4.1.25623.1.0.141636"

    with Session(app_engine, expire_on_commit=False) as session:
        transaction = session.begin()
        try:
            set_tenant_context(session.connection(), access.tenant_id)
            asset = Asset(
                tenant_id=access.tenant_id,
                display_name="Greenbone web asset",
                created_by_principal_id=access.principal_id,
                updated_by_principal_id=access.principal_id,
            )
            session.add(asset)
            session.flush()

            first, _ = _seed_batch(
                session,
                historical_case,
                access,
                asset.id,
                scan="greenbone-web-first",
                plugins=(oid, oid, oid),
                observed_at=datetime(2026, 8, 20, tzinfo=UTC),
                affected_resource_fingerprints=(resource_a, resource_a, resource_b),
            )
            first_comparison, _, first_publication = _compare_approve_publish(
                session, access, first
            )
            assert (
                first_comparison.counts.new,
                first_comparison.counts.reobserved,
                first_comparison.counts.duplicate,
            ) == (2, 0, 1)
            assert first_publication.reconciliation.findings_created == 2
            assert first_publication.reconciliation.observations_created == 2

            second, _ = _seed_batch(
                session,
                historical_case,
                access,
                asset.id,
                scan="greenbone-web-second",
                plugins=(oid, oid),
                observed_at=datetime(2026, 8, 21, tzinfo=UTC),
                affected_resource_fingerprints=(resource_a, resource_c),
            )
            second_comparison, _, second_publication = _compare_approve_publish(
                session, access, second
            )
            assert (
                second_comparison.counts.new,
                second_comparison.counts.reobserved,
                second_comparison.counts.duplicate,
            ) == (1, 1, 0)
            assert second_publication.reconciliation.findings_created == 1
            assert second_publication.reconciliation.findings_reused == 1
            assert second_publication.reconciliation.observations_created == 2
            assert (
                session.scalar(
                    sa.select(sa.func.count())
                    .select_from(Finding)
                    .where(Finding.tenant_id == access.tenant_id)
                )
                == 3
            )
            assert (
                session.scalar(
                    sa.select(sa.func.count())
                    .select_from(Observation)
                    .where(Observation.tenant_id == access.tenant_id)
                )
                == 4
            )
        finally:
            transaction.rollback()


def test_source_contract_aggregates_distinct_evidence_without_inflating_findings(
    database_engines: tuple[Engine, Engine], historical_case: HistoricalCase
) -> None:
    app_engine, _ = database_engines
    access = _access(historical_case)
    plugin = "209652"
    cve = "CVE-2024-38819"

    with Session(app_engine, expire_on_commit=False) as session:
        transaction = session.begin()
        try:
            set_tenant_context(session.connection(), access.tenant_id)
            asset = Asset(
                tenant_id=access.tenant_id,
                display_name="Tenable evidence aggregation asset",
                created_by_principal_id=access.principal_id,
                updated_by_principal_id=access.principal_id,
            )
            session.add(asset)
            session.flush()

            first, _ = _seed_batch(
                session,
                historical_case,
                access,
                asset.id,
                scan="tenable-first",
                plugins=(plugin, plugin, plugin),
                observed_at=datetime(2026, 8, 20, tzinfo=UTC),
                source_identity_cves=(cve, cve, cve),
                evidence_keys=("path-a", "path-a", "path-b"),
            )
            first_comparison, _, first_publication = _compare_approve_publish(
                session, access, first
            )
            assert (
                first_comparison.counts.new,
                first_comparison.counts.reobserved,
                first_comparison.counts.evidence_variant,
                first_comparison.counts.duplicate,
            ) == (1, 0, 1, 1)
            assert first_publication.reconciliation.findings_created == 1
            assert first_publication.reconciliation.evidence_variant_count == 1
            assert first_publication.reconciliation.observations_created == 2

            second, _ = _seed_batch(
                session,
                historical_case,
                access,
                asset.id,
                scan="tenable-second",
                plugins=(plugin, plugin),
                observed_at=datetime(2026, 8, 21, tzinfo=UTC),
                source_identity_cves=(cve, cve),
                evidence_keys=("path-a", "path-c"),
            )
            second_comparison, _, second_publication = _compare_approve_publish(
                session, access, second
            )
            assert (
                second_comparison.counts.new,
                second_comparison.counts.reobserved,
                second_comparison.counts.evidence_variant,
                second_comparison.counts.duplicate,
            ) == (0, 1, 1, 0)
            assert second_publication.reconciliation.findings_created == 0
            assert second_publication.reconciliation.findings_reused == 1
            assert second_publication.reconciliation.observations_created == 2
            assert (
                session.scalar(
                    sa.select(sa.func.count())
                    .select_from(Finding)
                    .where(Finding.tenant_id == access.tenant_id)
                )
                == 1
            )
            assert (
                session.scalar(
                    sa.select(sa.func.count())
                    .select_from(Observation)
                    .where(Observation.tenant_id == access.tenant_id)
                )
                == 4
            )
        finally:
            transaction.rollback()


def test_historical_occurrences_reobserve_and_strong_replay(
    database_engines: tuple[Engine, Engine], historical_case: HistoricalCase
) -> None:
    app_engine, _ = database_engines
    access = _access(historical_case)
    occurrence_a = f"occurrence-{uuid4()}"
    occurrence_b = f"occurrence-{uuid4()}"

    with Session(app_engine, expire_on_commit=False) as session:
        transaction = session.begin()
        try:
            set_tenant_context(session.connection(), access.tenant_id)
            asset = Asset(
                tenant_id=access.tenant_id,
                display_name="Historical occurrence asset",
                created_by_principal_id=access.principal_id,
                updated_by_principal_id=access.principal_id,
            )
            session.add(asset)
            session.flush()
            first, _ = _seed_batch(
                session,
                historical_case,
                access,
                asset.id,
                scan="historical-occurrences",
                plugins=("AP-0014", "AP-0014"),
                observed_at=datetime(2026, 8, 20, tzinfo=UTC),
                source_identity_cves=(None, None),
                evidence_keys=("first", "second"),
                source_occurrence_ids=(occurrence_a, occurrence_b),
                evidence_aggregation="HISTORICAL_OCCURRENCES",
            )
            comparison, _, publication = _compare_approve_publish(session, access, first)
            assert (
                comparison.counts.new,
                comparison.counts.reobserved,
                comparison.counts.evidence_variant,
                comparison.counts.duplicate,
            ) == (1, 1, 0, 0)
            assert publication.reconciliation.findings_created == 1
            assert publication.reconciliation.findings_reused == 1
            assert publication.reconciliation.observations_created == 2

            replay, _ = _seed_batch(
                session,
                historical_case,
                access,
                asset.id,
                scan="historical-replay",
                plugins=("AP-0014",),
                observed_at=datetime(2026, 8, 21, tzinfo=UTC),
                source_identity_cves=(None,),
                evidence_keys=("changed-payload",),
                source_occurrence_ids=(occurrence_a,),
                evidence_aggregation="HISTORICAL_OCCURRENCES",
            )
            replay_comparison, _, replay_publication = _compare_approve_publish(
                session, access, replay
            )
            assert replay_comparison.counts.duplicate == 1
            assert replay_comparison.counts.reobserved == 0
            assert replay_publication.reconciliation.observations_created == 0
            assert (
                session.scalar(
                    sa.select(sa.func.count())
                    .select_from(Observation)
                    .where(
                        Observation.tenant_id == access.tenant_id,
                        Observation.source_occurrence_id == occurrence_a,
                    )
                )
                == 1
            )
        finally:
            transaction.rollback()
