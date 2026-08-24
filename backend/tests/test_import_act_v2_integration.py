"""Validación focal del Acta final, sin repetir publicación ni comparación de Bloque B."""

import hashlib
import os
from datetime import UTC, datetime
from pathlib import Path

import sqlalchemy as sa
from fastapi import Response
from sqlalchemy import Engine
from sqlalchemy.orm import Session
from test_historical_publication_integration import (
    HistoricalCase,
    _access,
    _seed_batch,
)
from test_historical_publication_integration import (
    historical_case as historical_case,
)

from tivm_core.modules.asset_identity.models import Asset
from tivm_core.modules.iam.tenant_context import set_tenant_context
from tivm_core.modules.ingestion.http_imports import import_records
from tivm_core.modules.ingestion.import_act_service import (
    download_import_act,
    ensure_import_act,
    get_import_act,
)
from tivm_core.modules.ingestion.import_act_storage import LocalImportActStorage
from tivm_core.modules.ingestion.models import (
    HistoricalComparison,
    HistoricalComparisonRecord,
    ImportAct,
    ImportApproval,
    ImportReconciliation,
    StagingRecord,
)
from tivm_core.modules.ingestion.scanner_report_service import get_scanner_report_summary
from tivm_core.modules.ingestion.service import IngestionNotFound


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode()).digest()


def _assert_valid_pdf_xref(payload: bytes) -> None:
    marker = b"startxref\n"
    start = payload.rindex(marker) + len(marker)
    xref_offset = int(payload[start : payload.index(b"\n", start)])
    assert payload[xref_offset:].startswith(b"xref\n")
    xref_lines = payload[xref_offset:].splitlines()
    _, object_count = (int(value) for value in xref_lines[1].split())
    for object_id, entry in enumerate(xref_lines[3 : 3 + object_count - 1], start=1):
        offset = int(entry[:10])
        assert payload[offset:].startswith(f"{object_id} 0 obj\n".encode())


def test_completed_import_has_one_private_idempotent_act(
    database_engines: tuple[Engine, Engine],
    historical_case: HistoricalCase,
    tmp_path: Path,
) -> None:
    app_engine, _ = database_engines
    access = _access(historical_case)
    other_access = _access(historical_case, tenant_b=True)
    with Session(app_engine, expire_on_commit=False) as session:
        transaction = session.begin()
        try:
            set_tenant_context(session.connection(), access.tenant_id)
            asset = Asset(
                tenant_id=access.tenant_id,
                display_name="Acta asset",
                created_by_principal_id=access.principal_id,
                updated_by_principal_id=access.principal_id,
            )
            session.add(asset)
            session.flush()
            batch, snapshot = _seed_batch(
                session,
                historical_case,
                access,
                asset.id,
                scan="acta",
                plugins=("X",),
                observed_at=datetime(2026, 8, 23, tzinfo=UTC),
            )
            comparison = HistoricalComparison(
                tenant_id=access.tenant_id,
                batch_id=batch.id,
                artifact_id=batch.artifact_id,
                technical_snapshot_id=snapshot.id,
                source_instance_id=batch.source_instance_id,
                snapshot_sha256=snapshot.snapshot_sha256,
                history_basis_sha256=_digest("history"),
                comparison_sha256=_digest("comparison"),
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
            staging_record = session.scalar(
                sa.select(StagingRecord).where(StagingRecord.batch_id == batch.id)
            )
            assert staging_record is not None
            session.add(
                HistoricalComparisonRecord(
                    tenant_id=access.tenant_id,
                    comparison_id=comparison.id,
                    batch_id=batch.id,
                    staging_record_id=staging_record.id,
                    record_sequence=1,
                    result="NEW",
                    is_informational=False,
                    historical_identity_key=_digest("identity"),
                    historical_identity_version=1,
                )
            )
            session.flush()
            approval = ImportApproval(
                tenant_id=access.tenant_id,
                batch_id=batch.id,
                artifact_id=batch.artifact_id,
                technical_snapshot_id=snapshot.id,
                comparison_id=comparison.id,
                snapshot_sha256=snapshot.snapshot_sha256,
                comparison_sha256=comparison.comparison_sha256,
                approval_sha256=_digest("approval"),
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
                reconciliation_sha256=_digest("reconciliation"),
                reconciled=True,
            )
            session.add(reconciliation)
            now = datetime.now(UTC)
            batch.state = "COMPLETED"
            batch.publication_started_at = now
            batch.completed_at = now
            batch.published_records = 1
            session.flush()

            first = ensure_import_act(session, access, batch.id, artifact_storage_root=tmp_path)
            second = ensure_import_act(session, access, batch.id, artifact_storage_root=tmp_path)
            assert second == first
            assert (
                session.scalar(
                    sa.select(sa.func.count())
                    .select_from(ImportAct)
                    .where(
                        ImportAct.tenant_id == access.tenant_id,
                        ImportAct.batch_id == batch.id,
                    )
                )
                == 1
            )

            metadata, payload = download_import_act(
                session, access, batch.id, artifact_storage_root=tmp_path
            )
            assert metadata == first == get_import_act(session, access, batch.id)
            assert payload.startswith(b"%PDF-1.4") and payload.endswith(b"%%EOF\n")
            _assert_valid_pdf_xref(payload)
            assert b"A. IDENTIFICACION" in payload
            assert b"B. CUSTODIA" in payload
            assert b"C. RESULTADO RECONCILIADO" in payload
            assert b"E. TRAZABILIDAD Y APROBACION" in payload
            assert b"F. PROVENANCE" in payload
            assert len(payload) == first.byte_size
            assert hashlib.sha256(payload).hexdigest() == first.sha256

            act = session.scalar(sa.select(ImportAct).where(ImportAct.batch_id == batch.id))
            assert act is not None
            path = LocalImportActStorage(tmp_path)._path(act.storage_reference, access.tenant_id)
            assert os.stat(path).st_mode & 0o777 == 0o400
            report = get_scanner_report_summary(session, access, batch.id)
            assert report.act_available is True
            assert (report.new_records, report.reobserved_records) == (1, 0)
            assert report.original_filename == "acta.csv"
            records = import_records(batch.id, Response(), session, access, cursor=None, limit=50)
            assert records.items[0].comparison_result == "NEW"
            assert records.items[0].safe_issue_message is None

            set_tenant_context(session.connection(), other_access.tenant_id)
            try:
                get_import_act(session, other_access, batch.id)
            except IngestionNotFound:
                pass
            else:
                raise AssertionError("cross-tenant act access was not denied")
        finally:
            transaction.rollback()
