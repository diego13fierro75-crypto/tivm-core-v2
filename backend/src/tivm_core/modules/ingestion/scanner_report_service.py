"""Proyeccion de lectura segura para reportes de scanners tenant-scoped."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.asset_identity import service as asset_service
from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.service import (
    IngestionError,
    IngestionNotFound,
    InvalidIngestionInput,
    _require_transaction,
)
from tivm_core.modules.vulnerability_management import service as vulnerability_service

MAX_PAGE_SIZE = 100
INTEGRITY_ERROR_STATUS = "INTEGRITY_ERROR"
OPENVAS_PROJECTION_INCONSISTENT = "OPENVAS_REPORT_PROJECTION_INCONSISTENT"


class ScannerReportIntegrityError(IngestionError):
    """Invariante de coherencia roto en una importación concreta, no en el tenant."""

    def __init__(self, import_id: UUID, code: str) -> None:
        super().__init__(code)
        self.import_id = import_id
        self.code = code


@dataclass(frozen=True, slots=True)
class SeverityCounts:
    critical: int
    high: int
    medium: int
    low: int
    unknown: int


@dataclass(frozen=True, slots=True)
class ScannerReportSummary:
    import_id: UUID
    original_filename: str
    source_code: str
    source_display_name: str
    requested_by_display_name: str
    status: str
    created_at: datetime
    completed_at: datetime | None
    total_records: int
    valid_records: int
    rejected_records: int
    published_records: int
    quarantined_records: int
    unresolved_records: int
    ambiguous_records: int
    conflict_records: int
    cancelled_records: int
    resolved_assets_count: int
    severity_counts: SeverityCounts
    records_with_cve: int
    records_without_cve: int
    distinct_cve_count: int
    sensitive_evidence_records: int
    unsafe_url_not_promoted_count: int
    informational_records: int
    new_records: int
    reobserved_records: int
    evidence_variant_records: int
    duplicate_records: int
    not_processable_records: int
    findings_published_count: int
    act_available: bool
    integrity_error_code: str | None = None


@dataclass(frozen=True, slots=True)
class ScannerReportPage:
    items: tuple[ScannerReportSummary, ...]
    next_cursor: str | None


@dataclass(frozen=True, slots=True)
class EvidenceSensitivityCounts:
    credentials: int
    command_output: int
    long_banner_or_raw_response: int
    internal_url: int
    internal_path: int
    redaction_applied: int


@dataclass(frozen=True, slots=True)
class TechnicalContext:
    observed_from: datetime | None
    observed_to: datetime | None
    records_with_ip: int
    distinct_ip_count: int
    records_with_hostname: int
    distinct_hostname_count: int
    records_with_port: int
    distinct_port_count: int
    records_with_protocol: int
    distinct_protocol_count: int
    records_with_nominal_service: int
    distinct_nominal_service_count: int
    qod_min: Decimal | None
    qod_max: Decimal | None
    cvss_min: Decimal | None
    cvss_max: Decimal | None


@dataclass(frozen=True, slots=True)
class ObservedServiceContext:
    port: int | None
    protocol: str | None
    service: str | None


@dataclass(frozen=True, slots=True)
class DetectedAsset:
    resolved_asset_id: UUID
    display_name: str
    preferred_display_name: str
    source_asset_ids: tuple[str, ...]
    observed_ips: tuple[str, ...]
    observed_hostnames: tuple[str, ...]
    service_contexts: tuple[ObservedServiceContext, ...]
    severity_counts: SeverityCounts
    published_findings_count: int
    new_count: int
    reobserved_count: int
    informational_count: int


@dataclass(frozen=True, slots=True)
class IssueSummary:
    severity: str
    issue_code: str
    count: int


@dataclass(frozen=True, slots=True)
class ScannerReportDetail:
    summary: ScannerReportSummary
    technical_context: TechnicalContext
    evidence_sensitivity_counts: EvidenceSensitivityCounts
    assets: tuple[DetectedAsset, ...]
    issues: tuple[IssueSummary, ...]
    messages: tuple[str, ...]


_REPORT_SELECT = """
SELECT
    b.id AS import_id,
    a.original_filename,
    COALESCE(ss.code, 'UNCONFIRMED') AS source_code,
    COALESCE(ss.display_name, 'Fuente pendiente') AS source_display_name,
    b.requested_by_principal_id::text AS requested_by_display_name,
    CASE WHEN op.batch_id IS NOT NULL THEN
        CASE WHEN op.not_published_count > 0 THEN 'COMPLETED_WITH_QUARANTINE'
             ELSE 'COMPLETED' END
        ELSE b.state END AS status,
    b.created_at,
    COALESCE(op.committed_at, b.completed_at) AS completed_at,
    b.total_records,
    b.valid_records,
    CASE WHEN op.batch_id IS NOT NULL THEN 0
         ELSE COALESCE(hc.rejected_count, b.invalid_records) END AS rejected_records,
    CASE WHEN op.batch_id IS NOT NULL THEN oc.lineage_count
         ELSE b.published_records END AS published_records,
    b.quarantined_records,
    b.unresolved_records,
    b.ambiguous_records,
    b.conflict_records,
    b.cancelled_records,
    CASE WHEN op.batch_id IS NOT NULL THEN oc.resolved_assets_count
         ELSE COALESCE(records.resolved_assets_count, 0) END AS resolved_assets_count,
    COALESCE(records.critical, 0) AS critical,
    COALESCE(records.high, 0) AS high,
    COALESCE(records.medium, 0) AS medium,
    COALESCE(records.low, 0) AS low,
    COALESCE(records.unknown, 0) AS unknown,
    COALESCE(records.records_with_cve, 0) AS records_with_cve,
    GREATEST(COALESCE(records.staging_records, 0) - COALESCE(records.records_with_cve, 0), 0)
        AS records_without_cve,
    COALESCE(cves.distinct_cve_count, 0) AS distinct_cve_count,
    COALESCE(records.sensitive_evidence_records, 0) AS sensitive_evidence_records,
    COALESCE(issues.unsafe_url_not_promoted_count, 0) AS unsafe_url_not_promoted_count,
    CASE WHEN op.batch_id IS NOT NULL THEN op.informational_count
         ELSE COALESCE(records.informational_records, 0) END AS informational_records,
    CASE WHEN op.batch_id IS NOT NULL THEN oc.new_count
         ELSE COALESCE(hc.new_count, 0) END AS new_records,
    CASE WHEN op.batch_id IS NOT NULL THEN oc.reobserved_count
         ELSE COALESCE(hc.reobserved_count, 0) END AS reobserved_records,
    CASE WHEN op.batch_id IS NOT NULL THEN oc.evidence_variant_count
         ELSE COALESCE(hc.evidence_variant_count, 0) END AS evidence_variant_records,
    CASE WHEN op.batch_id IS NOT NULL THEN oc.duplicate_count
         ELSE COALESCE(hc.duplicate_count, b.duplicate_records, 0) END AS duplicate_records,
    CASE WHEN op.batch_id IS NOT NULL THEN op.not_published_count
         ELSE COALESCE(hc.not_processable_count, 0) END AS not_processable_records,
    CASE WHEN op.batch_id IS NOT NULL THEN op.findings_created
         ELSE COALESCE(ir.findings_created, 0) END AS findings_published_count,
    op.batch_id AS openvas_publication_batch_id,
    oc.lineage_count AS openvas_lineage_count,
    (act.id IS NOT NULL) AS act_available
FROM ingestion.import_batches b
JOIN ingestion.ingestion_artifacts a
  ON a.tenant_id=b.tenant_id AND a.id=b.artifact_id
LEFT JOIN source.source_instances si
  ON si.tenant_id = b.tenant_id AND si.id = b.source_instance_id
LEFT JOIN source.source_contracts sc ON sc.id = b.source_contract_id
LEFT JOIN source.source_systems ss
  ON ss.id = COALESCE(si.source_system_id, sc.source_system_id)
LEFT JOIN ingestion.historical_comparisons hc
  ON hc.tenant_id=b.tenant_id AND hc.batch_id=b.id
LEFT JOIN ingestion.import_reconciliations ir
  ON ir.tenant_id=b.tenant_id AND ir.batch_id=b.id
LEFT JOIN ingestion.import_acts act
  ON act.tenant_id=b.tenant_id AND act.batch_id=b.id
LEFT JOIN ingestion.openvas_publications op
  ON op.tenant_id=b.tenant_id AND op.batch_id=b.id AND op.state='PUBLISHED'
LEFT JOIN LATERAL (
    SELECT count(*) AS lineage_count,
        count(DISTINCT observation.asset_id) AS resolved_assets_count,
        count(*) FILTER (
            WHERE lineage.replay_state='NEW' AND finding.first_received_at >= b.created_at
        ) AS new_count,
        count(*) FILTER (
            WHERE lineage.replay_state='NEW' AND finding.first_received_at < b.created_at
        ) AS reobserved_count,
        count(*) FILTER (WHERE lineage.replay_state='EVIDENCE_VARIANT')
            AS evidence_variant_count,
        count(*) FILTER (WHERE lineage.replay_state='DUPLICATE') AS duplicate_count
    FROM ingestion.openvas_observation_lineage lineage
    JOIN detection.observations observation
      ON observation.tenant_id=lineage.tenant_id
     AND observation.id=lineage.observation_id
    JOIN finding.findings finding
      ON finding.tenant_id=observation.tenant_id
     AND finding.id=observation.finding_id
    WHERE lineage.tenant_id=b.tenant_id AND lineage.snapshot_id=op.snapshot_id
) oc ON true
LEFT JOIN LATERAL (
    SELECT
        count(*) AS staging_records,
        count(DISTINCT sr.resolved_asset_id)
            FILTER (WHERE sr.resolved_asset_id IS NOT NULL) AS resolved_assets_count,
        count(*) FILTER (
            WHERE sr.normalized_payload->>'normalized_technical_severity_candidate' = 'CRITICAL'
        ) AS critical,
        count(*) FILTER (
            WHERE sr.normalized_payload->>'normalized_technical_severity_candidate' = 'HIGH'
        ) AS high,
        count(*) FILTER (
            WHERE sr.normalized_payload->>'normalized_technical_severity_candidate' = 'MEDIUM'
        ) AS medium,
        count(*) FILTER (
            WHERE sr.normalized_payload->>'normalized_technical_severity_candidate' = 'LOW'
        ) AS low,
        count(*) FILTER (
            WHERE sr.normalized_payload->>'finding_type_candidate' IS NULL
               OR (
                   sr.normalized_payload->>'finding_type_candidate' = 'ACTIONABLE'
                   AND sr.normalized_payload->>'normalized_technical_severity_candidate' IS NULL
               )
        ) AS unknown,
        count(*) FILTER (
            WHERE EXISTS (
                SELECT 1
                FROM jsonb_array_elements(
                    COALESCE(sr.normalized_payload->'references', '[]'::jsonb)
                ) reference
                WHERE reference->>'identifier_type' = 'CVE'
            )
        ) AS records_with_cve,
        count(*) FILTER (
            WHERE sr.normalized_payload #>> '{evidence_sensitivity_flags,credentials}' = 'true'
               OR sr.normalized_payload #>> '{evidence_sensitivity_flags,command_output}' = 'true'
               OR sr.normalized_payload #>>
                    '{evidence_sensitivity_flags,long_banner_or_raw_response}' = 'true'
               OR sr.normalized_payload #>> '{evidence_sensitivity_flags,internal_url}' = 'true'
               OR sr.normalized_payload #>> '{evidence_sensitivity_flags,internal_path}' = 'true'
        ) AS sensitive_evidence_records,
        count(*) FILTER (
            WHERE sr.normalized_payload->>'finding_type_candidate' = 'INFORMATIONAL'
        ) AS informational_records
    FROM ingestion.staging_records sr
    WHERE sr.tenant_id = b.tenant_id AND sr.batch_id = b.id
) records ON true
LEFT JOIN LATERAL (
    SELECT count(DISTINCT reference->>'normalized_value') AS distinct_cve_count
    FROM ingestion.staging_records sr
    CROSS JOIN LATERAL jsonb_array_elements(
        COALESCE(sr.normalized_payload->'references', '[]'::jsonb)
    ) reference
    WHERE sr.tenant_id = b.tenant_id
      AND sr.batch_id = b.id
      AND reference->>'identifier_type' = 'CVE'
) cves ON true
LEFT JOIN LATERAL (
    SELECT count(*) AS unsafe_url_not_promoted_count
    FROM ingestion.staging_issues issue
    WHERE issue.tenant_id = b.tenant_id
      AND issue.batch_id = b.id
      AND issue.issue_code = 'SENSITIVE_URL_NOT_PROMOTED'
) issues ON true
"""


def _severity(row: object) -> SeverityCounts:
    mapping = row._mapping  # type: ignore[attr-defined]
    return SeverityCounts(
        critical=int(mapping["critical"]),
        high=int(mapping["high"]),
        medium=int(mapping["medium"]),
        low=int(mapping["low"]),
        unknown=int(mapping["unknown"]),
    )


def _summary(row: object) -> ScannerReportSummary:
    mapping = row._mapping  # type: ignore[attr-defined]
    integrity_error_code = None
    if mapping["openvas_publication_batch_id"] is not None:
        decisions = sum(
            int(mapping[key])
            for key in (
                "new_records",
                "reobserved_records",
                "evidence_variant_records",
                "duplicate_records",
            )
        )
        if (
            decisions != mapping["openvas_lineage_count"]
            or decisions + mapping["not_processable_records"] != mapping["total_records"]
            or decisions != mapping["valid_records"]
        ):
            # Sigue siendo un error de integridad, pero acotado a esta importación:
            # el listado del tenant no puede caer por un batch inconsistente.
            integrity_error_code = OPENVAS_PROJECTION_INCONSISTENT
    return ScannerReportSummary(
        import_id=mapping["import_id"],
        original_filename=mapping["original_filename"],
        source_code=mapping["source_code"],
        source_display_name=mapping["source_display_name"],
        requested_by_display_name=mapping["requested_by_display_name"],
        status=INTEGRITY_ERROR_STATUS if integrity_error_code else mapping["status"],
        created_at=mapping["created_at"],
        completed_at=mapping["completed_at"],
        total_records=int(mapping["total_records"]),
        valid_records=int(mapping["valid_records"]),
        rejected_records=int(mapping["rejected_records"]),
        published_records=int(mapping["published_records"]),
        quarantined_records=int(mapping["quarantined_records"]),
        unresolved_records=int(mapping["unresolved_records"]),
        ambiguous_records=int(mapping["ambiguous_records"]),
        conflict_records=int(mapping["conflict_records"]),
        cancelled_records=int(mapping["cancelled_records"]),
        resolved_assets_count=int(mapping["resolved_assets_count"]),
        severity_counts=_severity(row),
        records_with_cve=int(mapping["records_with_cve"]),
        records_without_cve=int(mapping["records_without_cve"]),
        distinct_cve_count=int(mapping["distinct_cve_count"]),
        sensitive_evidence_records=int(mapping["sensitive_evidence_records"]),
        unsafe_url_not_promoted_count=int(mapping["unsafe_url_not_promoted_count"]),
        informational_records=int(mapping["informational_records"]),
        new_records=int(mapping["new_records"]),
        reobserved_records=int(mapping["reobserved_records"]),
        evidence_variant_records=int(mapping["evidence_variant_records"]),
        duplicate_records=int(mapping["duplicate_records"]),
        not_processable_records=int(mapping["not_processable_records"]),
        findings_published_count=int(mapping["findings_published_count"]),
        act_available=bool(mapping["act_available"]),
        integrity_error_code=integrity_error_code,
    )


def _encode_cursor(value: UUID) -> str:
    return base64.urlsafe_b64encode(value.bytes).rstrip(b"=").decode()


def _decode_cursor(value: str | None) -> UUID | None:
    if value is None:
        return None
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        if len(decoded) != 16:
            raise ValueError
        return UUID(bytes=decoded)
    except (TypeError, ValueError) as exc:
        raise InvalidIngestionInput("invalid cursor") from exc


def list_scanner_reports(
    session: Session,
    access: TenantAccessContext,
    *,
    cursor: str | None,
    limit: int,
    status_group: str = "ALL",
) -> ScannerReportPage:
    _require_transaction(session)
    if not 1 <= limit <= MAX_PAGE_SIZE:
        raise InvalidIngestionInput("invalid page limit")
    status_filter = {
        "ALL": "",
        "IN_PROGRESS": (
            " AND op.batch_id IS NULL AND b.state NOT IN ('COMPLETED','COMPLETED_WITH_QUARANTINE',"
            "'FAILED_BEFORE_PUBLISH','CANCELLED_BEFORE_PUBLISH')"
        ),
        "COMPLETED": (
            " AND (op.batch_id IS NOT NULL OR b.state IN "
            "('COMPLETED','COMPLETED_WITH_QUARANTINE','FAILED_BEFORE_PUBLISH'))"
        ),
        "CANCELLED": " AND op.batch_id IS NULL AND b.state = 'CANCELLED_BEFORE_PUBLISH'",
    }.get(status_group)
    if status_filter is None:
        raise InvalidIngestionInput("invalid report status group")
    cursor_id = _decode_cursor(cursor)
    rows = tuple(
        session.execute(
            sa.text(
                _REPORT_SELECT
                + " WHERE b.tenant_id = :tenant_id "
                + status_filter
                + " AND (CAST(:cursor_id AS uuid) IS NULL OR b.id < CAST(:cursor_id AS uuid)) "
                + " ORDER BY b.id DESC LIMIT :fetch_limit"
            ),
            {
                "tenant_id": access.tenant_id,
                "cursor_id": cursor_id,
                "fetch_limit": limit + 1,
            },
        ).all()
    )
    items = tuple(_summary(row) for row in rows[:limit])
    return ScannerReportPage(
        items=items,
        next_cursor=_encode_cursor(items[-1].import_id) if len(rows) > limit and items else None,
    )


def get_scanner_report_summary(
    session: Session,
    access: TenantAccessContext,
    import_id: UUID,
) -> ScannerReportSummary:
    _require_transaction(session)
    row = session.execute(
        sa.text(_REPORT_SELECT + " WHERE b.tenant_id = :tenant_id AND b.id = :import_id"),
        {"tenant_id": access.tenant_id, "import_id": import_id},
    ).one_or_none()
    if row is None:
        raise IngestionNotFound("scanner report not found")
    return _summary(row)


def _technical_context(
    session: Session,
    access: TenantAccessContext,
    import_id: UUID,
) -> tuple[TechnicalContext, EvidenceSensitivityCounts]:
    row = session.execute(
        sa.text(
            """
            SELECT
                min(NULLIF(sr.normalized_payload #>> '{source_observed_at,value}', '')::timestamptz)
                    AS observed_from,
                max(NULLIF(sr.normalized_payload #>> '{source_observed_at,value}', '')::timestamptz)
                    AS observed_to,
                count(DISTINCT sr.id) FILTER (
                    WHERE identifier->>'identifier_type' = 'IP_ADDRESS'
                      AND identifier #>> '{value,value}' IS NOT NULL
                ) AS records_with_ip,
                count(DISTINCT identifier #>> '{value,value}') FILTER (
                    WHERE identifier->>'identifier_type' = 'IP_ADDRESS'
                ) AS distinct_ip_count,
                count(DISTINCT sr.id) FILTER (
                    WHERE identifier->>'identifier_type' IN ('HOSTNAME', 'FQDN')
                      AND identifier #>> '{value,value}' IS NOT NULL
                ) AS records_with_hostname,
                count(DISTINCT identifier #>> '{value,value}') FILTER (
                    WHERE identifier->>'identifier_type' IN ('HOSTNAME', 'FQDN')
                ) AS distinct_hostname_count,
                count(DISTINCT sr.id) FILTER (
                    WHERE sr.normalized_payload #>> '{service_context,port,value}' IS NOT NULL
                ) AS records_with_port,
                count(DISTINCT sr.normalized_payload #>> '{service_context,port,value}')
                    FILTER (
                        WHERE sr.normalized_payload #>> '{service_context,port,value}' IS NOT NULL
                    ) AS distinct_port_count,
                count(DISTINCT sr.id) FILTER (
                    WHERE sr.normalized_payload #>> '{service_context,protocol,value}' IS NOT NULL
                ) AS records_with_protocol,
                count(DISTINCT sr.normalized_payload #>> '{service_context,protocol,value}')
                    FILTER (
                        WHERE sr.normalized_payload #>>
                            '{service_context,protocol,value}' IS NOT NULL
                    ) AS distinct_protocol_count,
                count(DISTINCT sr.id) FILTER (
                    WHERE sr.normalized_payload #>> '{service_context,service,value}' IS NOT NULL
                ) AS records_with_nominal_service,
                count(DISTINCT sr.normalized_payload #>> '{service_context,service,value}')
                    FILTER (
                        WHERE sr.normalized_payload #>>
                            '{service_context,service,value}' IS NOT NULL
                    ) AS distinct_nominal_service_count,
                min(NULLIF(sr.normalized_payload #>> '{qod_value,value}', '')::numeric) AS qod_min,
                max(NULLIF(sr.normalized_payload #>> '{qod_value,value}', '')::numeric) AS qod_max,
                min(NULLIF(sr.normalized_payload #>> '{cvss_base_score,value}', '')::numeric)
                    AS cvss_min,
                max(NULLIF(sr.normalized_payload #>> '{cvss_base_score,value}', '')::numeric)
                    AS cvss_max,
                count(DISTINCT sr.id) FILTER (
                    WHERE sr.normalized_payload #>>
                        '{evidence_sensitivity_flags,credentials}' = 'true'
                ) AS credentials,
                count(DISTINCT sr.id) FILTER (
                    WHERE sr.normalized_payload #>>
                        '{evidence_sensitivity_flags,command_output}' = 'true'
                ) AS command_output,
                count(DISTINCT sr.id) FILTER (
                    WHERE sr.normalized_payload #>>
                        '{evidence_sensitivity_flags,long_banner_or_raw_response}' = 'true'
                ) AS long_banner_or_raw_response,
                count(DISTINCT sr.id) FILTER (
                    WHERE sr.normalized_payload #>>
                        '{evidence_sensitivity_flags,internal_url}' = 'true'
                ) AS internal_url,
                count(DISTINCT sr.id) FILTER (
                    WHERE sr.normalized_payload #>>
                        '{evidence_sensitivity_flags,internal_path}' = 'true'
                ) AS internal_path,
                count(DISTINCT sr.id) FILTER (
                    WHERE sr.normalized_payload #>>
                        '{evidence_sensitivity_flags,redaction_applied}' = 'true'
                ) AS redaction_applied
            FROM ingestion.staging_records sr
            LEFT JOIN LATERAL jsonb_array_elements(
                COALESCE(sr.normalized_payload->'observed_asset_identifiers', '[]'::jsonb)
            ) identifier ON true
            WHERE sr.tenant_id = :tenant_id AND sr.batch_id = :import_id
            """
        ),
        {"tenant_id": access.tenant_id, "import_id": import_id},
    ).one()
    mapping = row._mapping
    return (
        TechnicalContext(
            observed_from=mapping["observed_from"],
            observed_to=mapping["observed_to"],
            records_with_ip=int(mapping["records_with_ip"]),
            distinct_ip_count=int(mapping["distinct_ip_count"]),
            records_with_hostname=int(mapping["records_with_hostname"]),
            distinct_hostname_count=int(mapping["distinct_hostname_count"]),
            records_with_port=int(mapping["records_with_port"]),
            distinct_port_count=int(mapping["distinct_port_count"]),
            records_with_protocol=int(mapping["records_with_protocol"]),
            distinct_protocol_count=int(mapping["distinct_protocol_count"]),
            records_with_nominal_service=int(mapping["records_with_nominal_service"]),
            distinct_nominal_service_count=int(mapping["distinct_nominal_service_count"]),
            qod_min=mapping["qod_min"],
            qod_max=mapping["qod_max"],
            cvss_min=mapping["cvss_min"],
            cvss_max=mapping["cvss_max"],
        ),
        EvidenceSensitivityCounts(
            credentials=int(mapping["credentials"]),
            command_output=int(mapping["command_output"]),
            long_banner_or_raw_response=int(mapping["long_banner_or_raw_response"]),
            internal_url=int(mapping["internal_url"]),
            internal_path=int(mapping["internal_path"]),
            redaction_applied=int(mapping["redaction_applied"]),
        ),
    )


def _asset_rows(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> tuple[object, ...]:
    return tuple(
        session.execute(
            sa.text(
                """
                SELECT
                    sr.resolved_asset_id,
                    array_remove(array_agg(DISTINCT
                        sr.normalized_payload #>> '{source_asset_id,value}'), NULL)
                        AS source_asset_ids,
                    array_remove(array_agg(DISTINCT identifier #>> '{value,value}') FILTER (
                        WHERE identifier->>'identifier_type' = 'IP_ADDRESS'
                    ), NULL) AS observed_ips,
                    array_remove(array_agg(DISTINCT identifier #>> '{value,value}') FILTER (
                        WHERE identifier->>'identifier_type' IN ('HOSTNAME', 'FQDN')
                    ), NULL) AS observed_hostnames,
                    COALESCE(jsonb_agg(DISTINCT jsonb_build_object(
                        'port', NULLIF(
                            sr.normalized_payload #>> '{service_context,port,value}', ''
                        )::integer,
                        'protocol', sr.normalized_payload #>>
                            '{service_context,protocol,value}',
                        'service', sr.normalized_payload #>>
                            '{service_context,service,value}'
                    )) FILTER (
                        WHERE sr.normalized_payload #>> '{service_context,port,value}' IS NOT NULL
                           OR sr.normalized_payload #>>
                                '{service_context,protocol,value}' IS NOT NULL
                           OR sr.normalized_payload #>>
                                '{service_context,service,value}' IS NOT NULL
                    ), '[]'::jsonb) AS service_contexts,
                    array_agg(DISTINCT sr.id) AS correlation_ids
                    ,count(DISTINCT sr.id) FILTER (WHERE hcr.result='NEW') AS new_count
                    ,count(DISTINCT sr.id) FILTER (
                        WHERE hcr.result='REOBSERVED'
                    ) AS reobserved_count
                    ,count(DISTINCT sr.id) FILTER (
                        WHERE hcr.is_informational
                    ) AS informational_count
                FROM ingestion.staging_records sr
                LEFT JOIN ingestion.historical_comparison_records hcr
                  ON hcr.tenant_id=sr.tenant_id AND hcr.batch_id=sr.batch_id
                 AND hcr.staging_record_id=sr.id
                LEFT JOIN LATERAL jsonb_array_elements(
                    COALESCE(sr.normalized_payload->'observed_asset_identifiers', '[]'::jsonb)
                ) identifier ON true
                WHERE sr.tenant_id = :tenant_id
                  AND sr.batch_id = :import_id
                  AND sr.resolved_asset_id IS NOT NULL
                GROUP BY sr.resolved_asset_id
                ORDER BY sr.resolved_asset_id
                """
            ),
            {"tenant_id": access.tenant_id, "import_id": import_id},
        ).all()
    )


def _detected_assets(
    session: Session,
    access: TenantAccessContext,
    import_id: UUID,
) -> tuple[DetectedAsset, ...]:
    rows = _asset_rows(session, access, import_id)
    all_correlations = tuple(
        correlation for row in rows for correlation in row._mapping["correlation_ids"]
    )
    finding_counts = {
        item.asset_id: item
        for item in vulnerability_service.published_finding_counts_for_correlations(
            session, access, all_correlations
        )
    }
    result: list[DetectedAsset] = []
    for row in rows:
        mapping = row._mapping
        asset = asset_service.get_asset(session, access, mapping["resolved_asset_id"])
        source_asset_ids = tuple(sorted(mapping["source_asset_ids"] or ()))
        observed_ips = tuple(sorted(mapping["observed_ips"] or ()))
        observed_hostnames = tuple(sorted(mapping["observed_hostnames"] or ()))
        contexts = tuple(
            sorted(
                (
                    ObservedServiceContext(
                        port=item.get("port"),
                        protocol=item.get("protocol"),
                        service=item.get("service"),
                    )
                    for item in (mapping["service_contexts"] or ())
                ),
                key=lambda item: (
                    item.port is None,
                    item.port or 0,
                    item.protocol or "",
                    item.service or "",
                ),
            )
        )
        canonical = finding_counts.get(asset.id)
        severities = SeverityCounts(
            critical=canonical.critical if canonical else 0,
            high=canonical.high if canonical else 0,
            medium=canonical.medium if canonical else 0,
            low=canonical.low if canonical else 0,
            unknown=canonical.unknown if canonical else 0,
        )
        result.append(
            DetectedAsset(
                resolved_asset_id=asset.id,
                display_name=asset.display_name,
                preferred_display_name=(
                    observed_hostnames[0]
                    if observed_hostnames
                    else observed_ips[0]
                    if observed_ips
                    else asset.display_name
                ),
                source_asset_ids=source_asset_ids,
                observed_ips=observed_ips,
                observed_hostnames=observed_hostnames,
                service_contexts=contexts,
                severity_counts=severities,
                published_findings_count=canonical.total if canonical else 0,
                new_count=int(mapping["new_count"]),
                reobserved_count=int(mapping["reobserved_count"]),
                informational_count=int(mapping["informational_count"]),
            )
        )
    return tuple(result)


def _issue_summaries(
    session: Session,
    access: TenantAccessContext,
    import_id: UUID,
) -> tuple[IssueSummary, ...]:
    rows = session.execute(
        sa.text(
            """
            SELECT severity, issue_code, count(*) AS issue_count
            FROM ingestion.staging_issues
            WHERE tenant_id = :tenant_id AND batch_id = :import_id
            GROUP BY severity, issue_code
            ORDER BY severity, issue_code
            """
        ),
        {"tenant_id": access.tenant_id, "import_id": import_id},
    )
    return tuple(IssueSummary(row.severity, row.issue_code, int(row.issue_count)) for row in rows)


def get_scanner_report(
    session: Session,
    access: TenantAccessContext,
    import_id: UUID,
) -> ScannerReportDetail:
    _require_transaction(session)
    summary = get_scanner_report_summary(session, access, import_id)
    if summary.integrity_error_code is not None:
        raise ScannerReportIntegrityError(import_id, summary.integrity_error_code)
    technical_context, evidence_counts = _technical_context(session, access, import_id)
    messages: list[str] = []
    if summary.informational_records == 0:
        messages.append("Este import no generó informativos.")
    if (
        summary.total_records > 0
        and summary.published_records == summary.total_records
        and summary.unresolved_records == 0
        and summary.ambiguous_records == 0
        and summary.conflict_records == 0
        and summary.quarantined_records == 0
        and summary.cancelled_records == 0
    ):
        messages.append("Todos los registros fueron resueltos y publicados.")
    if summary.quarantined_records == 0:
        messages.append("No existen registros en cuarentena para este import.")
    return ScannerReportDetail(
        summary=summary,
        technical_context=technical_context,
        evidence_sensitivity_counts=evidence_counts,
        assets=_detected_assets(session, access, import_id),
        issues=_issue_summaries(session, access, import_id),
        messages=tuple(messages),
    )
