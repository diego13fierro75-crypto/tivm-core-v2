# ruff: noqa: E501
"""Generación y lectura verificable del Acta final de importación PDF v2."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload
from tivm_core.modules.ingestion.import_act_pdf import render_import_act
from tivm_core.modules.ingestion.import_act_storage import LocalImportActStorage
from tivm_core.modules.ingestion.models import ImportAct
from tivm_core.modules.ingestion.service import (
    CorrelationConflict,
    IngestionNotFound,
    InvalidBatchTransition,
    _require_transaction,
)

DOCUMENT_VERSION = 2


@dataclass(frozen=True, slots=True)
class ImportActMetadata:
    id: UUID
    import_id: UUID
    sha256: str
    byte_size: int
    document_version: int
    generated_at: datetime
    generated_by_principal_id: UUID


def _metadata(act: ImportAct) -> ImportActMetadata:
    return ImportActMetadata(
        id=act.id,
        import_id=act.batch_id,
        sha256=act.document_sha256.hex(),
        byte_size=act.byte_size,
        document_version=act.document_version,
        generated_at=act.generated_at,
        generated_by_principal_id=act.generated_by_principal_id,
    )


def _final_row(session: Session, access: TenantAccessContext, import_id: UUID) -> object:
    row = session.execute(
        sa.text(
            """
SELECT b.id AS batch_id,b.state,b.created_at,b.completed_at,b.artifact_id,
 a.original_filename,a.byte_size AS artifact_size,encode(a.sha256,'hex') AS artifact_sha256,
 a.detected_format_kind,a.received_at,a.stored_at,
 :tenant_name AS tenant_name,si.id AS source_instance_id,si.namespace AS source_namespace,
 si.display_name AS source_instance_name,ss.code AS source_code,ss.display_name AS source_name,
 sc.contract_code,sc.contract_version,sc.format_kind,
 b.requested_by_principal_id::text AS requested_by,
 hc.id AS comparison_id,encode(hc.comparison_sha256,'hex') AS comparison_sha256,
 hc.new_count,hc.reobserved_count,hc.evidence_variant_count,hc.duplicate_count,hc.rejected_count,
 hc.not_processable_count,hc.informational_count,hc.warning_count,
 ts.id AS snapshot_id,encode(ts.snapshot_sha256,'hex') AS snapshot_sha256,
 ts.parser_key,ts.parser_version,ts.normalization_key,ts.normalization_version,
 ts.normalized_schema_version,ts.valid_records,ts.invalid_records,ts.error_count,
 CASE WHEN ts.tenant_mapping_version_id IS NOT NULL THEN 'CUSTOM' ELSE 'BUILTIN' END AS mapping_kind,
 COALESCE(tmv.mapping_key,'builtin') AS mapping_key,
 COALESCE(tmv.version,mv.version) AS mapping_version,
 COALESCE(ts.tenant_mapping_version_id,ts.mapping_version_id)::text AS mapping_id,
 encode(ts.mapping_descriptor_sha256,'hex') AS mapping_sha256,
 ia.id AS approval_id,encode(ia.approval_sha256,'hex') AS approval_sha256,
 ia.approved_by_principal_id::text AS approved_by,ia.approved_at,ia.warnings_accepted,
 ir.id AS reconciliation_id,encode(ir.reconciliation_sha256,'hex') AS reconciliation_sha256,
 ir.expected_records,ir.findings_created,ir.findings_reused,ir.observations_created,
 ir.matched_assets_count,ir.unmatched_assets_count,ir.reconciled,
 COALESCE(issue_stats.warning_count,0) AS actual_warnings,
 COALESCE(issue_stats.error_count,0) AS actual_errors,
 COALESCE(issue_stats.not_promoted_count,0) AS not_promoted_count
FROM ingestion.import_batches b
JOIN ingestion.ingestion_artifacts a ON a.tenant_id=b.tenant_id AND a.id=b.artifact_id
JOIN source.source_instances si ON si.tenant_id=b.tenant_id AND si.id=b.source_instance_id
JOIN source.source_systems ss ON ss.id=si.source_system_id
JOIN source.source_contracts sc ON sc.id=b.source_contract_id
JOIN ingestion.historical_comparisons hc ON hc.tenant_id=b.tenant_id AND hc.batch_id=b.id
JOIN ingestion.technical_snapshots ts ON ts.tenant_id=b.tenant_id AND ts.id=hc.technical_snapshot_id
LEFT JOIN source.mapping_versions mv ON mv.id=ts.mapping_version_id
LEFT JOIN source.tenant_mapping_versions tmv ON tmv.tenant_id=b.tenant_id AND tmv.id=ts.tenant_mapping_version_id
JOIN ingestion.import_approvals ia ON ia.tenant_id=b.tenant_id AND ia.batch_id=b.id AND ia.comparison_id=hc.id AND ia.technical_snapshot_id=ts.id
JOIN ingestion.import_reconciliations ir ON ir.tenant_id=b.tenant_id AND ir.batch_id=b.id AND ir.approval_id=ia.id AND ir.comparison_id=hc.id AND ir.technical_snapshot_id=ts.id
LEFT JOIN LATERAL (
 SELECT count(*) FILTER (WHERE severity='WARNING') AS warning_count,
        count(*) FILTER (WHERE severity='ERROR') AS error_count,
        count(*) FILTER (
            WHERE disposition_effect IS NOT NULL OR issue_code LIKE '%NOT_PROMOTED%'
        ) AS not_promoted_count
 FROM ingestion.staging_issues issue
 WHERE issue.tenant_id=b.tenant_id AND issue.batch_id=b.id
) issue_stats ON true
WHERE b.tenant_id=:tenant_id AND b.id=:import_id
"""
        ),
        {
            "tenant_id": access.tenant_id,
            "tenant_name": access.tenant_display_name,
            "import_id": import_id,
        },
    ).one_or_none()
    if row is None:
        raise IngestionNotFound("completed import evidence not found")
    if row.state != "COMPLETED" or not row.reconciled or row.completed_at is None:
        raise InvalidBatchTransition("import act requires a completed reconciled import")
    if row.expected_records != (
        row.new_count
        + row.reobserved_count
        + row.evidence_variant_count
        + row.duplicate_count
        + row.rejected_count
        + row.not_processable_count
    ):
        raise CorrelationConflict("final reconciliation no longer matches comparison")
    return row


def _manifest(row: object) -> dict[str, object]:
    mapping = row._mapping  # type: ignore[attr-defined]
    return {key: value for key, value in mapping.items()}


def _lines(row: object) -> tuple[str, ...]:
    m = row._mapping  # type: ignore[attr-defined]
    return (
        "VULNPLATFORM - ACTA DE IMPORTACION PDF v2",
        "Evidencia final inmutable del modulo Importaciones",
        "",
        "A. IDENTIFICACION",
        f"ID de importacion: {m['batch_id']}",
        f"Tenant/cliente: {m['tenant_name']}",
        f"Fuente: {m['source_name']} ({m['source_code']}) / {m['source_instance_name']} [{m['source_namespace']}] / {m['source_instance_id']}",
        f"Archivo original: {m['original_filename']}",
        f"Tamano original: {m['artifact_size']} bytes",
        f"SHA-256 artifact: {m['artifact_sha256']}",
        f"Usuario importador: {m['requested_by']}",
        f"Usuario aprobador: {m['approved_by']}",
        f"Recepcion: {m['received_at']} | Cierre: {m['completed_at']}",
        f"Estado final: {m['state']}",
        "",
        "B. CUSTODIA",
        "Artifact original conservado: SI (storage privado; referencia no expuesta)",
        f"Formato detectado: {m['detected_format_kind']} | Contrato: {m['contract_code']} v{m['contract_version']}",
        f"Parser: {m['parser_key']} v{m['parser_version']}",
        f"Mapping: {m['mapping_kind']} {m['mapping_key']} v{m['mapping_version']} / {m['mapping_id']} | SHA-256: {m['mapping_sha256']}",
        f"Normalizacion: {m['normalization_key']} v{m['normalization_version']} | schema {m['normalized_schema_version']}",
        f"Technical snapshot: {m['snapshot_id']} | SHA-256: {m['snapshot_sha256']}",
        "",
        "C. RESULTADO RECONCILIADO",
        f"Unidades fuente: {m['expected_records']} | Validas: {m['valid_records']} | Invalidas: {m['invalid_records']}",
        f"NEW: {m['new_count']} | REOBSERVED: {m['reobserved_count']} | VARIANTES DE EVIDENCIA: {m['evidence_variant_count']}",
        f"DUPLICATE: {m['duplicate_count']}",
        f"REJECTED: {m['rejected_count']} | NOT_PROCESSABLE: {m['not_processable_count']} | INFORMATIONAL: {m['informational_count']}",
        f"Findings creados: {m['findings_created']} | Findings reutilizados: {m['findings_reused']}",
        f"Observaciones creadas: {m['observations_created']}",
        f"Activos correlacionados: {m['matched_assets_count']} | No correlacionados: {m['unmatched_assets_count']}",
        "",
        "D. CALIDAD / ANOMALIAS",
        f"Warnings aceptados: {m['actual_warnings']} ({'SI' if m['warnings_accepted'] else 'NO APLICA'})",
        f"Errores: {m['actual_errors']} | Campos no promovidos/anomalias: {m['not_promoted_count']}",
        f"Mapping custom: {'SI' if m['mapping_kind'] == 'CUSTOM' else 'NO'}",
        "",
        "E. TRAZABILIDAD Y APROBACION",
        f"Comparacion historica: {m['comparison_id']} | SHA-256: {m['comparison_sha256']}",
        f"Aprobacion: {m['approval_id']} | SHA-256: {m['approval_sha256']}",
        f"Actor/timestamp aprobacion: {m['approved_by']} / {m['approved_at']}",
        f"Reconciliacion: {m['reconciliation_id']} | SHA-256: {m['reconciliation_sha256']}",
        f"Publicacion/cierre: {m['completed_at']}",
        "",
        "F. PROVENANCE",
        "Directo del scanner/archivo: archivo, hash, referencias fuente y valores tecnicos reportados.",
        "Transformado/normalizado por TIVM: activo canonico, severidad tecnica, mapping y normalizacion.",
        "Derivado por TIVM: comparacion historica, clasificacion, findings, observaciones y reconciliacion.",
        "No utilizado/no promovido: conservado en custodia y contabilizado por issues; no se incluye evidencia raw.",
    )


def ensure_import_act(
    session: Session,
    access: TenantAccessContext,
    import_id: UUID,
    *,
    artifact_storage_root: Path,
) -> ImportActMetadata:
    _require_transaction(session)
    session.execute(
        sa.text("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(:key,0))"),
        {"key": f"import-act-v2:{access.tenant_id}:{import_id}"},
    )
    row = _final_row(session, access, import_id)
    manifest_sha256 = fingerprint_payload(_manifest(row))
    storage = LocalImportActStorage(artifact_storage_root)
    existing = session.scalar(
        sa.select(ImportAct).where(
            ImportAct.tenant_id == access.tenant_id, ImportAct.batch_id == import_id
        )
    )
    if existing is not None:
        if existing.source_manifest_sha256 != manifest_sha256:
            raise CorrelationConflict("final import data differs from immutable act")
        storage.read_verified(
            existing.storage_reference,
            tenant_id=access.tenant_id,
            expected_sha256=existing.document_sha256,
            expected_byte_size=existing.byte_size,
        )
        return _metadata(existing)

    payload = render_import_act(_lines(row))
    stored = storage.store_once(payload, tenant_id=access.tenant_id, batch_id=import_id)
    act = ImportAct(
        tenant_id=access.tenant_id,
        batch_id=import_id,
        artifact_id=row.artifact_id,
        technical_snapshot_id=row.snapshot_id,
        comparison_id=row.comparison_id,
        approval_id=row.approval_id,
        reconciliation_id=row.reconciliation_id,
        storage_reference=stored.storage_reference,
        document_sha256=stored.sha256,
        source_manifest_sha256=manifest_sha256,
        byte_size=stored.byte_size,
        document_version=DOCUMENT_VERSION,
        generated_by_principal_id=access.principal_id,
    )
    session.add(act)
    session.flush()
    return _metadata(act)


def get_import_act(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> ImportActMetadata:
    _require_transaction(session)
    act = session.scalar(
        sa.select(ImportAct).where(
            ImportAct.tenant_id == access.tenant_id, ImportAct.batch_id == import_id
        )
    )
    if act is None:
        raise IngestionNotFound("import act not found")
    return _metadata(act)


def download_import_act(
    session: Session,
    access: TenantAccessContext,
    import_id: UUID,
    *,
    artifact_storage_root: Path,
) -> tuple[ImportActMetadata, bytes]:
    _require_transaction(session)
    act = session.scalar(
        sa.select(ImportAct).where(
            ImportAct.tenant_id == access.tenant_id, ImportAct.batch_id == import_id
        )
    )
    if act is None:
        raise IngestionNotFound("import act not found")
    payload = LocalImportActStorage(artifact_storage_root).read_verified(
        act.storage_reference,
        tenant_id=access.tenant_id,
        expected_sha256=act.document_sha256,
        expected_byte_size=act.byte_size,
    )
    return _metadata(act), payload
