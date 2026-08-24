"""Validación focal de eliminación permanente y deliberada de un tenant sintético."""

import hashlib
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session
from test_historical_publication_integration import (
    HistoricalCase,
    _access,
)
from test_historical_publication_integration import (
    historical_case as historical_case,
)

from tivm_core.admin.bootstrap_tenant import BootstrapArguments, InitialPassword, bootstrap
from tivm_core.core.config import get_settings
from tivm_core.main import app
from tivm_core.modules.asset_identity.models import Asset
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME
from tivm_core.modules.iam.tenant_context import set_tenant_context
from tivm_core.modules.ingestion.import_act_storage import LocalImportActStorage
from tivm_core.modules.ingestion.models import (
    HistoricalComparison,
    HistoricalComparisonRecord,
    ImportAct,
    ImportApproval,
    ImportBatch,
    ImportReconciliation,
    IngestionArtifact,
    ParserRun,
    ProfileRun,
    StagingRecord,
    TechnicalSnapshot,
)
from tivm_core.modules.ingestion.storage import LocalArtifactStorage, StoredArtifact
from tivm_core.modules.vulnerability_management.service import (
    FindingType,
    ObservationInput,
    TechnicalSeverity,
    publish_observation,
)

pytestmark = pytest.mark.integration

PASSWORD = "correct horse battery staple"
TENANT_TABLES = (
    "asset.asset_command_receipts",
    "asset.asset_events",
    "asset.asset_identifiers",
    "asset.assets",
    "detection.observations",
    "finding.command_receipts",
    "finding.finding_events",
    "finding.finding_references",
    "finding.findings",
    "iam.authorization_events",
    "iam.authorization_role_events",
    "iam.membership_roles",
    "iam.memberships",
    "iam.platform_audit_events",
    "iam.tenant_role_capabilities",
    "iam.tenant_roles",
    "ingestion.command_receipts",
    "ingestion.events",
    "ingestion.historical_comparison_records",
    "ingestion.historical_comparisons",
    "ingestion.import_acts",
    "ingestion.import_approvals",
    "ingestion.import_batches",
    "ingestion.import_reconciliations",
    "ingestion.ingestion_artifacts",
    "ingestion.parser_runs",
    "ingestion.profile_fields",
    "ingestion.profile_runs",
    "ingestion.staging_issues",
    "ingestion.staging_records",
    "ingestion.technical_snapshots",
    "source.source_instances",
    "source.tenant_mapping_versions",
)


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode()).digest()


def _bootstrap_identity(
    engine: Engine, label: str, *, platform_admin: bool = False
) -> tuple[UUID, UUID, str]:
    suffix = uuid4().hex[:12]
    with engine.begin() as connection:
        principal_id, tenant_id = connection.execute(text("SELECT uuidv7(),uuidv7()")).one()
        email = f"tenant-delete-{label}-{suffix}@example.test"
        bootstrap(
            connection,
            BootstrapArguments(
                operation_id=uuid4(),
                principal_id=principal_id,
                principal_email=email,
                principal_display_name=f"Tenant deletion {label}",
                tenant_id=tenant_id,
                tenant_slug=f"tenant-delete-{label}-{suffix}",
                tenant_display_name=f"Tenant deletion {label} home",
                tenant_legal_name=None,
                reason="focused tenant deletion validation",
                platform_admin=platform_admin,
            ),
            InitialPassword(PASSWORD),
        )
    return principal_id, tenant_id, email


def _client(email: str) -> TestClient:
    client = TestClient(app, base_url="https://testserver")
    response = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert response.status_code == 204
    return client


def _headers(client: TestClient, correlation_id: UUID | None = None) -> dict[str, str]:
    return {
        "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME],
        "X-Correlation-ID": str(correlation_id or uuid4()),
    }


def _seed_import_graph(
    session: Session,
    case: HistoricalCase,
    asset_id: UUID,
    stored_artifact: StoredArtifact,
) -> tuple[ImportBatch, TechnicalSnapshot, IngestionArtifact, StagingRecord]:
    access = _access(case)
    now = datetime.now(UTC)
    artifact = IngestionArtifact(
        tenant_id=access.tenant_id,
        source_instance_id=case.instance_a,
        original_filename="tenant-deletion.json",
        byte_size=stored_artifact.byte_size,
        declared_media_type="application/json",
        detected_media_type=stored_artifact.detected_media_type,
        sha256=stored_artifact.sha256,
        storage_provider="LOCAL_PRIVATE",
        storage_reference=stored_artifact.storage_reference,
        detected_format_kind="JSON",
        detection_outcome="KNOWN_CONTRACT",
        detector_key="tenant-deletion-test",
        detector_version="1.0.0",
        status="STORED",
        received_at=now,
        stored_at=now,
        received_by_principal_id=access.principal_id,
    )
    session.add(artifact)
    session.flush()
    batch = ImportBatch(
        tenant_id=access.tenant_id,
        artifact_id=artifact.id,
        source_instance_id=case.instance_a,
        source_contract_id=case.contract_id,
        processing_generation=1,
        state="ASSET_RESOLUTION_COMPLETED",
        requested_by_principal_id=access.principal_id,
        source_selection_method="HUMAN",
        source_selected_at=now,
        source_selected_by_principal_id=access.principal_id,
        total_records=1,
        parsed_records=1,
        valid_records=1,
        ready_records=1,
    )
    session.add(batch)
    session.flush()
    profile = ProfileRun(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        run_sequence=1,
        artifact_sha256=artifact.sha256,
        profiler_key="tenant-deletion-test",
        profiler_version="1.0.0",
        format_kind="JSON",
        structure_kind="STRUCTURAL",
        state="SUCCEEDED",
        structural_signature_version=1,
        structural_signature_sha256=_digest("tenant-deletion-structure"),
        record_count=1,
        field_count=1,
        value_count=1,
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
        parser_key="tenant-deletion-test",
        parser_version="1.0.0",
        normalized_schema_version=1,
        artifact_sha256=artifact.sha256,
        state="SUCCEEDED",
        total_records=1,
        valid_records=1,
        invalid_records=0,
        finished_at=now,
        executor_kind="HUMAN",
        executor_principal_id=access.principal_id,
    )
    session.add_all((profile, parser))
    session.flush()
    staging = StagingRecord(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        record_sequence=1,
        raw_locator={"record": 1},
        raw_record_sha256=_digest("tenant-deletion-raw"),
        source_record_id="tenant-deletion-record-1",
        source_occurrence_id="tenant-deletion-occurrence-1",
        source_record_fingerprint=_digest("tenant-deletion-record-1"),
        normalized_contract_version=1,
        normalized_payload={"schema": "tivm.normalized-record", "schema_version": 1},
        validation_state="VALID",
        resolution_state="MATCHED",
        resolved_asset_id=asset_id,
        publication_state="READY",
        validation_fingerprint=_digest("tenant-deletion-validation"),
        resolution_fingerprint=_digest("tenant-deletion-resolution"),
    )
    session.add(staging)
    session.flush()
    snapshot = TechnicalSnapshot(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        profile_run_id=profile.id,
        parser_run_id=parser.id,
        artifact_sha256=artifact.sha256,
        structural_signature_version=1,
        structural_signature_sha256=profile.structural_signature_sha256,
        parser_key="tenant-deletion-test",
        parser_version="1.0.0",
        mapping_version_id=case.mapping_id,
        mapping_descriptor_sha256=_digest("tenant-deletion-mapping"),
        normalization_key="normalized-record-v1",
        normalization_version="1.0.0",
        normalization_descriptor_sha256=_digest("tenant-deletion-normalization"),
        normalized_schema_version=1,
        staging_manifest_sha256=_digest("tenant-deletion-staging"),
        issue_manifest_sha256=_digest("tenant-deletion-issues"),
        total_records=1,
        valid_records=1,
        invalid_records=0,
        warning_count=0,
        error_count=0,
        snapshot_sha256=_digest("tenant-deletion-snapshot"),
        state="CURRENT",
        created_by_principal_id=access.principal_id,
    )
    session.add(snapshot)
    session.flush()
    return batch, snapshot, artifact, staging


def _seed_completed_import(
    app_engine: Engine,
    case: HistoricalCase,
    artifact_root: Path,
) -> tuple[Path, Path]:
    access = _access(case)
    now = datetime.now(UTC)
    artifact_storage = LocalArtifactStorage(artifact_root, maximum_bytes=1024 * 1024)
    stored_artifact = artifact_storage.finalize(
        artifact_storage.stage(
            BytesIO(b'{"synthetic":"tenant-deletion"}'),
            declared_media_type="application/json",
            original_filename="tenant-deletion.json",
        ),
        tenant_id=access.tenant_id,
    )
    with Session(app_engine, expire_on_commit=False) as session, session.begin():
        set_tenant_context(session.connection(), access.tenant_id)
        asset = Asset(
            tenant_id=access.tenant_id,
            display_name="Synthetic deletion asset",
            created_by_principal_id=access.principal_id,
            updated_by_principal_id=access.principal_id,
        )
        session.add(asset)
        session.flush()
        batch, snapshot, artifact, staging = _seed_import_graph(
            session, case, asset.id, stored_artifact
        )
        publication = publish_observation(
            session,
            access,
            ObservationInput(
                asset_id=asset.id,
                source_system=case.source_code,
                source_namespace="scanner-main",
                source_record_id="tenant-deletion-record-1",
                source_record_fingerprint=_digest("tenant-deletion-record-1"),
                source_occurrence_id="tenant-deletion-occurrence-1",
                plugin_namespace="synthetic",
                plugin_id="PLUGIN-1",
                reported_title="Synthetic deletion finding",
                reported_classification=None,
                normalized_finding_type=FindingType.ACTIONABLE,
                reported_severity="high",
                normalized_technical_severity=TechnicalSeverity.HIGH,
                reported_cvss_version=None,
                reported_cvss_vector=None,
                reported_cvss_base_score=None,
                reported_cvss_source=None,
                source_first_seen_at=None,
                source_last_seen_at=None,
                observed_at=now,
                received_at=now,
                evidence_payload={"safe": "synthetic"},
                evidence_reference=None,
                evidence_sha256=_digest("tenant-deletion-evidence"),
                service_port=443,
                service_protocol="tcp",
                affected_service="https",
                import_batch_id=batch.id,
                artifact_id=artifact.id,
                source_instance_id=batch.source_instance_id,
                technical_snapshot_id=snapshot.id,
                staging_record_id=staging.id,
            ),
            correlation_id=uuid4(),
        )
        assert publication.finding is not None
        comparison = HistoricalComparison(
            tenant_id=access.tenant_id,
            batch_id=batch.id,
            artifact_id=artifact.id,
            technical_snapshot_id=snapshot.id,
            source_instance_id=batch.source_instance_id,
            snapshot_sha256=snapshot.snapshot_sha256,
            history_basis_sha256=_digest("tenant-deletion-history"),
            comparison_sha256=_digest("tenant-deletion-comparison"),
            total_records=1,
            new_count=1,
            reobserved_count=0,
            evidence_variant_count=0,
            duplicate_count=0,
            rejected_count=0,
            not_processable_count=0,
            informational_count=0,
            matched_assets_count=1,
            unmatched_assets_count=0,
            warning_count=0,
            created_by_principal_id=access.principal_id,
        )
        session.add(comparison)
        session.flush()
        session.add(
            HistoricalComparisonRecord(
                tenant_id=access.tenant_id,
                comparison_id=comparison.id,
                batch_id=batch.id,
                staging_record_id=staging.id,
                record_sequence=1,
                result="NEW",
                is_informational=False,
                historical_identity_key=publication.observation.historical_identity_key,
                historical_identity_version=publication.observation.historical_identity_version,
            )
        )
        approval = ImportApproval(
            tenant_id=access.tenant_id,
            batch_id=batch.id,
            artifact_id=artifact.id,
            technical_snapshot_id=snapshot.id,
            comparison_id=comparison.id,
            snapshot_sha256=snapshot.snapshot_sha256,
            comparison_sha256=comparison.comparison_sha256,
            approval_sha256=_digest("tenant-deletion-approval"),
            warning_count=0,
            warnings_accepted=False,
            approved_by_principal_id=access.principal_id,
        )
        session.add(approval)
        session.flush()
        reconciliation = ImportReconciliation(
            tenant_id=access.tenant_id,
            batch_id=batch.id,
            technical_snapshot_id=snapshot.id,
            comparison_id=comparison.id,
            approval_id=approval.id,
            expected_records=1,
            new_count=1,
            reobserved_count=0,
            evidence_variant_count=0,
            duplicate_count=0,
            rejected_count=0,
            not_processable_count=0,
            informational_count=0,
            findings_created=1,
            findings_reused=0,
            observations_created=1,
            matched_assets_count=1,
            unmatched_assets_count=0,
            reconciliation_sha256=_digest("tenant-deletion-reconciliation"),
            reconciled=True,
        )
        session.add(reconciliation)
        session.flush()
        act_payload = b"%PDF-1.4\n% synthetic tenant deletion act\n%%EOF\n"
        stored_act = LocalImportActStorage(artifact_root).store_once(
            act_payload,
            tenant_id=access.tenant_id,
            batch_id=batch.id,
        )
        session.add(
            ImportAct(
                tenant_id=access.tenant_id,
                batch_id=batch.id,
                artifact_id=artifact.id,
                technical_snapshot_id=snapshot.id,
                comparison_id=comparison.id,
                approval_id=approval.id,
                reconciliation_id=reconciliation.id,
                storage_reference=stored_act.storage_reference,
                document_sha256=stored_act.sha256,
                source_manifest_sha256=_digest("tenant-deletion-manifest"),
                byte_size=stored_act.byte_size,
                document_version=2,
                generated_by_principal_id=access.principal_id,
            )
        )
        completed_at = datetime.now(UTC)
        batch.state = "COMPLETED"
        batch.publication_started_at = completed_at
        batch.completed_at = completed_at
        batch.published_records = 1
        session.flush()
    return (
        artifact_storage.path_for_reference(stored_artifact.storage_reference),
        LocalImportActStorage(artifact_root)._path(stored_act.storage_reference, access.tenant_id),
    )


def _seed_active_import(
    app_engine: Engine,
    case: HistoricalCase,
    artifact_root: Path,
) -> tuple[UUID, Path]:
    access = _access(case)
    artifact_storage = LocalArtifactStorage(artifact_root, maximum_bytes=1024 * 1024)
    stored = artifact_storage.finalize(
        artifact_storage.stage(
            BytesIO(b'{"synthetic":"active"}'),
            declared_media_type="application/json",
            original_filename="active.json",
        ),
        tenant_id=access.tenant_id,
    )
    with Session(app_engine, expire_on_commit=False) as session, session.begin():
        set_tenant_context(session.connection(), access.tenant_id)
        artifact = IngestionArtifact(
            tenant_id=access.tenant_id,
            original_filename="active.json",
            byte_size=stored.byte_size,
            declared_media_type="application/json",
            detected_media_type=stored.detected_media_type,
            sha256=stored.sha256,
            storage_provider="LOCAL_PRIVATE",
            storage_reference=stored.storage_reference,
            detected_format_kind="JSON",
            detection_outcome="PROFILING_ONLY",
            detector_key="tenant-deletion-test",
            detector_version="1.0.0",
            status="STORED",
            received_at=datetime.now(UTC),
            stored_at=datetime.now(UTC),
            received_by_principal_id=access.principal_id,
        )
        session.add(artifact)
        session.flush()
        batch = ImportBatch(
            tenant_id=access.tenant_id,
            artifact_id=artifact.id,
            processing_generation=1,
            state="RECEIVED",
            requested_by_principal_id=access.principal_id,
        )
        session.add(batch)
        session.flush()
        batch_id = batch.id
    return batch_id, artifact_storage.path_for_reference(stored.storage_reference)


def test_tenant_deletion_preview_authorization_and_lookup(
    database_engines: tuple[Engine, Engine],
    historical_case: HistoricalCase,
) -> None:
    _, migration_engine = database_engines
    _, _, admin_email = _bootstrap_identity(migration_engine, "preview-admin", platform_admin=True)
    _, _, normal_email = _bootstrap_identity(migration_engine, "preview-normal")
    target_access = _access(historical_case)

    with _client(admin_email) as admin, _client(normal_email) as normal:
        preview_response = admin.get(
            f"/api/v1/platform/tenants/{target_access.tenant_id}/deletion-preview"
        )
        assert preview_response.status_code == 200, preview_response.text
        preview = preview_response.json()
        assert preview["tenant_id"] == str(target_access.tenant_id)
        assert preview["tenant_slug"].startswith("block-b-a-")
        assert preview["confirmation_text"] == preview["tenant_slug"]
        assert preview["counts"]["source.source_instances"] == 1
        assert preview["counts"]["iam.memberships"] == 1

        missing_response = admin.get(f"/api/v1/platform/tenants/{uuid4()}/deletion-preview")
        assert missing_response.status_code == 404

        forbidden_response = normal.get(
            f"/api/v1/platform/tenants/{target_access.tenant_id}/deletion-preview"
        )
        assert forbidden_response.status_code == 403


def test_permanent_tenant_deletion_is_authorized_deliberate_and_idempotent(
    database_engines: tuple[Engine, Engine],
    historical_case: HistoricalCase,
    tmp_path: Path,
) -> None:
    app_engine, migration_engine = database_engines
    admin_principal, admin_home_tenant, admin_email = _bootstrap_identity(
        migration_engine, "admin", platform_admin=True
    )
    _, normal_home_tenant, normal_email = _bootstrap_identity(migration_engine, "normal")
    target_access = _access(historical_case)
    other_tenant = historical_case.tenant_b
    artifact_root = tmp_path / "private"
    original_path, act_path = _seed_completed_import(app_engine, historical_case, artifact_root)
    active_batch_id, active_original_path = _seed_active_import(
        app_engine, historical_case, artifact_root
    )
    settings = get_settings().model_copy(
        update={
            "artifact_storage_dir": artifact_root,
            "artifact_upload_max_bytes": 1024 * 1024,
        }
    )
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        with _client(admin_email) as admin, _client(normal_email) as normal:
            assert (
                normal.get(
                    f"/api/v1/platform/tenants/{target_access.tenant_id}/deletion-preview"
                ).status_code
                == 403
            )
            preview_response = admin.get(
                f"/api/v1/platform/tenants/{target_access.tenant_id}/deletion-preview"
            )
            assert preview_response.status_code == 200, preview_response.text
            preview = preview_response.json()
            assert preview["active_imports"] == 1
            assert preview["counts"]["asset.assets"] == 1
            assert preview["counts"]["finding.findings"] == 1
            assert preview["counts"]["detection.observations"] == 1
            assert preview["counts"]["ingestion.import_batches"] == 2
            assert preview["counts"]["ingestion.ingestion_artifacts"] == 2
            assert preview["counts"]["ingestion.import_acts"] == 1
            assert preview["counts"]["source.source_instances"] == 1
            assert preview["counts"]["iam.memberships"] == 1

            wrong = admin.request(
                "DELETE",
                f"/api/v1/platform/tenants/{target_access.tenant_id}",
                json={"confirmation_text": "wrong-slug", "reason": "approved synthetic test"},
                headers=_headers(admin),
            )
            assert wrong.status_code == 409
            blocked = admin.request(
                "DELETE",
                f"/api/v1/platform/tenants/{target_access.tenant_id}",
                json={
                    "confirmation_text": preview["confirmation_text"],
                    "reason": "approved synthetic test",
                },
                headers=_headers(admin),
            )
            assert blocked.status_code == 409

            with Session(app_engine) as session, session.begin():
                set_tenant_context(session.connection(), target_access.tenant_id)
                active_batch = session.get(ImportBatch, active_batch_id)
                assert active_batch is not None
                active_batch.state = "CANCELLED_BEFORE_PUBLISH"
                active_batch.completed_at = datetime.now(UTC)

            correlation_id = uuid4()
            payload = {
                "confirmation_text": preview["confirmation_text"],
                "reason": "approved synthetic test",
            }
            deleted = admin.request(
                "DELETE",
                f"/api/v1/platform/tenants/{target_access.tenant_id}",
                json=payload,
                headers=_headers(admin, correlation_id),
            )
            assert deleted.status_code == 200, deleted.text
            assert deleted.json()["result"] == "APPLIED"
            assert not original_path.exists()
            assert not active_original_path.exists()
            assert not act_path.exists()

            replay = admin.request(
                "DELETE",
                f"/api/v1/platform/tenants/{target_access.tenant_id}",
                json=payload,
                headers=_headers(admin, correlation_id),
            )
            assert replay.status_code == 200, replay.text
            assert replay.json()["result"] == "NO_CHANGE"

        with migration_engine.connect() as connection:
            assert (
                connection.scalar(
                    text("SELECT count(*) FROM iam.tenants WHERE id=:tenant"),
                    {"tenant": target_access.tenant_id},
                )
                == 0
            )
            for table in TENANT_TABLES:
                assert (
                    connection.scalar(
                        text(f"SELECT count(*) FROM {table} WHERE tenant_id=:tenant"),
                        {"tenant": target_access.tenant_id},
                    )
                    == 0
                ), table
            assert (
                connection.scalar(
                    text("SELECT count(*) FROM iam.principals WHERE id=:principal"),
                    {"principal": target_access.principal_id},
                )
                == 1
            )
            assert (
                connection.scalar(
                    text("SELECT count(*) FROM iam.principals WHERE id=:principal"),
                    {"principal": admin_principal},
                )
                == 1
            )
            assert (
                connection.scalar(
                    text("SELECT count(*) FROM iam.tenants WHERE id=:tenant"),
                    {"tenant": other_tenant},
                )
                == 1
            )
            assert (
                connection.scalar(
                    text("SELECT count(*) FROM iam.tenants WHERE id=:tenant"),
                    {"tenant": admin_home_tenant},
                )
                == 1
            )
            assert (
                connection.scalar(
                    text("SELECT count(*) FROM iam.tenants WHERE id=:tenant"),
                    {"tenant": normal_home_tenant},
                )
                == 1
            )
            assert (
                connection.scalar(
                    text("SELECT count(*) FROM source.source_systems WHERE id=:source"),
                    {"source": historical_case.source_system_id},
                )
                == 1
            )
            audit = connection.execute(
                text(
                    "SELECT tenant_id,subject_id,event_type,details->>'reason' AS reason "
                    "FROM iam.platform_audit_events WHERE correlation_id=:correlation"
                ),
                {"correlation": correlation_id},
            ).one()
            assert audit == (
                None,
                target_access.tenant_id,
                "TENANT_DELETED",
                "approved synthetic test",
            )
            assert (
                connection.scalar(
                    text(
                        "SELECT count(*) FROM iam.platform_audit_events "
                        "WHERE correlation_id=:correlation AND event_type='TENANT_DELETED'"
                    ),
                    {"correlation": correlation_id},
                )
                == 1
            )
            assert (
                connection.scalar(
                    text(
                        "SELECT count(*) FROM iam.tenant_deletion_operations "
                        "WHERE correlation_id=:correlation AND status='COMPLETED'"
                    ),
                    {"correlation": correlation_id},
                )
                == 1
            )
    finally:
        app.dependency_overrides.pop(get_settings, None)
