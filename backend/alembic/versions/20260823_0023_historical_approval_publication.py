# ruff: noqa: E501
"""Añade comparación histórica, aprobación exacta y reconciliación.

Revision ID: 20260823_0023
Revises: 20260817_0022
Create Date: 2026-08-23 18:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260823_0023"
down_revision: str | Sequence[str] | None = "20260817_0022"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"

OLD_STATES = (
    "RECEIVED",
    "AWAITING_SOURCE_SELECTION",
    "STORED",
    "PROFILING",
    "PROFILED",
    "AWAITING_MAPPING",
    "PARSING",
    "PARSED",
    "VALIDATING",
    "VALIDATED",
    "TECHNICAL_PREVIEW_READY",
    "RESOLVING_ASSETS",
    "ASSET_RESOLUTION_COMPLETED",
    "READY_TO_PUBLISH",
    "PUBLISHING",
    "COMPLETED",
    "COMPLETED_WITH_QUARANTINE",
    "PUBLICATION_INTERRUPTED",
    "FAILED_BEFORE_PUBLISH",
    "CANCELLED_BEFORE_PUBLISH",
)
NEW_STATES = (*OLD_STATES[:13], "HISTORICAL_COMPARISON_READY", *OLD_STATES[13:])
OLD_DISPOSITIONS = (
    "PUBLISHED",
    "REJECTED",
    "UNRESOLVED_ASSET",
    "AMBIGUOUS_ASSET",
    "CONFLICT",
    "QUARANTINED",
    "CANCELLED",
)


def _quoted(values: Sequence[str]) -> str:
    return ",".join(repr(value) for value in values)


def _require(expected: str, operation: str) -> None:
    if context.is_offline_mode():
        return
    user, current = (
        op.get_bind()
        .execute(sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)"))
        .one()
    )
    if user != MIGRATOR_ROLE or current != expected:
        raise RuntimeError(f"Historical publication {operation} precondition failed")


def _batch_constraints(states: Sequence[str], *, duplicate: bool) -> None:
    duplicate_nonnegative = " AND duplicate_records>=0" if duplicate else ""
    duplicate_upper = " AND duplicate_records<=total_records" if duplicate else ""
    duplicate_sum = "+duplicate_records" if duplicate else ""
    completed_sum = "published_records+duplicate_records" if duplicate else "published_records"
    op.create_check_constraint(
        "state",
        "import_batches",
        f"state IN ({_quoted(states)})",
        schema="ingestion",
    )
    op.create_check_constraint(
        "counters_nonnegative",
        "import_batches",
        "total_records>=0 AND parsed_records>=0 AND valid_records>=0 AND invalid_records>=0 "
        "AND unresolved_records>=0 AND ambiguous_records>=0 AND conflict_records>=0 "
        "AND quarantined_records>=0 AND ready_records>=0 AND published_records>=0 "
        f"AND cancelled_records>=0{duplicate_nonnegative}",
        schema="ingestion",
    )
    op.create_check_constraint(
        "counters_not_above_total",
        "import_batches",
        "parsed_records<=total_records AND valid_records<=total_records "
        "AND invalid_records<=total_records AND unresolved_records<=total_records "
        "AND ambiguous_records<=total_records AND conflict_records<=total_records "
        "AND quarantined_records<=total_records AND ready_records<=total_records "
        f"AND published_records<=total_records AND cancelled_records<=total_records{duplicate_upper}",
        schema="ingestion",
    )
    op.create_check_constraint(
        "terminal_dispositions_complete",
        "import_batches",
        "state NOT IN ('COMPLETED','COMPLETED_WITH_QUARANTINE','FAILED_BEFORE_PUBLISH',"
        "'CANCELLED_BEFORE_PUBLISH') OR total_records=invalid_records+unresolved_records+"
        f"ambiguous_records+conflict_records+quarantined_records+published_records{duplicate_sum}+"
        "cancelled_records",
        schema="ingestion",
    )
    op.create_check_constraint(
        "completed_all_published",
        "import_batches",
        f"state<>'COMPLETED' OR ({completed_sum}=total_records AND total_records>0)",
        schema="ingestion",
    )


def _drop_batch_constraints() -> None:
    for name in (
        "ck_import_batches_completed_all_published",
        "ck_import_batches_terminal_dispositions_complete",
        "ck_import_batches_counters_not_above_total",
        "ck_import_batches_counters_nonnegative",
        "ck_import_batches_state",
    ):
        op.drop_constraint(op.f(name), "import_batches", schema="ingestion", type_="check")


def upgrade() -> None:
    _require(str(down_revision), "upgrade")
    op.execute(
        "LOCK TABLE ingestion.import_batches,ingestion.staging_records,"
        "detection.observations,finding.findings IN ACCESS EXCLUSIVE MODE"
    )
    _drop_batch_constraints()
    op.add_column(
        "import_batches",
        sa.Column("duplicate_records", sa.Integer(), server_default=sa.text("0"), nullable=False),
        schema="ingestion",
    )
    _batch_constraints(NEW_STATES, duplicate=True)
    op.drop_constraint(
        op.f("ck_staging_records_final_disposition"),
        "staging_records",
        schema="ingestion",
        type_="check",
    )
    op.create_check_constraint(
        "final_disposition",
        "staging_records",
        f"final_disposition IS NULL OR final_disposition IN ({_quoted((*OLD_DISPOSITIONS, 'DUPLICATE'))})",
        schema="ingestion",
    )

    for name, type_ in (
        ("service_port", sa.Integer()),
        ("service_protocol", sa.String(32)),
        ("affected_service", sa.String(128)),
        ("historical_identity_key", sa.LargeBinary()),
        ("historical_identity_version", sa.SmallInteger()),
        ("provenance_version", sa.SmallInteger()),
        ("import_batch_id", sa.UUID()),
        ("artifact_id", sa.UUID()),
        ("source_instance_id", sa.UUID()),
        ("technical_snapshot_id", sa.UUID()),
        ("staging_record_id", sa.UUID()),
    ):
        op.add_column("observations", sa.Column(name, type_, nullable=True), schema="detection")
    op.create_foreign_key(
        "fk_observations_tenant_import_batch",
        "observations",
        "import_batches",
        ["tenant_id", "import_batch_id"],
        ["tenant_id", "id"],
        source_schema="detection",
        referent_schema="ingestion",
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_observations_tenant_artifact",
        "observations",
        "ingestion_artifacts",
        ["tenant_id", "artifact_id"],
        ["tenant_id", "id"],
        source_schema="detection",
        referent_schema="ingestion",
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_observations_tenant_source_instance",
        "observations",
        "source_instances",
        ["tenant_id", "source_instance_id"],
        ["tenant_id", "id"],
        source_schema="detection",
        referent_schema="source",
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_observations_tenant_technical_snapshot",
        "observations",
        "technical_snapshots",
        ["tenant_id", "technical_snapshot_id"],
        ["tenant_id", "id"],
        source_schema="detection",
        referent_schema="ingestion",
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_observations_tenant_staging_record",
        "observations",
        "staging_records",
        ["tenant_id", "staging_record_id", "import_batch_id"],
        ["tenant_id", "id", "batch_id"],
        source_schema="detection",
        referent_schema="ingestion",
        ondelete="RESTRICT",
    )
    op.create_unique_constraint(
        "uq_observations_tenant_import_staging",
        "observations",
        ["tenant_id", "import_batch_id", "staging_record_id"],
        schema="detection",
    )
    op.create_check_constraint(
        "historical_identity_key",
        "observations",
        "historical_identity_key IS NULL OR octet_length(historical_identity_key)=32",
        schema="detection",
    )
    op.create_check_constraint(
        "historical_identity_version",
        "observations",
        "historical_identity_version IS NULL OR historical_identity_version>=1",
        schema="detection",
    )
    op.create_check_constraint(
        "provenance",
        "observations",
        "(provenance_version IS NULL AND import_batch_id IS NULL AND artifact_id IS NULL "
        "AND source_instance_id IS NULL AND technical_snapshot_id IS NULL AND staging_record_id IS NULL) "
        "OR (provenance_version=1 AND import_batch_id IS NOT NULL AND artifact_id IS NOT NULL "
        "AND source_instance_id IS NOT NULL AND technical_snapshot_id IS NOT NULL "
        "AND staging_record_id IS NOT NULL)",
        schema="detection",
    )
    op.create_check_constraint(
        "port",
        "observations",
        "service_port IS NULL OR service_port BETWEEN 1 AND 65535",
        schema="detection",
    )
    op.create_index(
        "ix_observations_tenant_historical_identity",
        "observations",
        ["tenant_id", "historical_identity_version", "historical_identity_key"],
        schema="detection",
    )

    op.execute(
        """
CREATE TABLE ingestion.historical_comparisons (
 id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, batch_id uuid NOT NULL,
 artifact_id uuid NOT NULL, technical_snapshot_id uuid NOT NULL, source_instance_id uuid NOT NULL,
 snapshot_sha256 bytea NOT NULL, history_basis_sha256 bytea NOT NULL,
 comparison_sha256 bytea NOT NULL, total_records integer NOT NULL, new_count integer NOT NULL,
 reobserved_count integer NOT NULL, duplicate_count integer NOT NULL, rejected_count integer NOT NULL,
 not_processable_count integer NOT NULL, informational_count integer NOT NULL,
 matched_assets_count integer NOT NULL, unmatched_assets_count integer NOT NULL,
 warning_count integer NOT NULL, created_by_principal_id uuid NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_historical_comparisons PRIMARY KEY(id),
 CONSTRAINT fk_historical_comparisons_tenant_batch FOREIGN KEY(tenant_id,batch_id) REFERENCES ingestion.import_batches(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_historical_comparisons_tenant_artifact FOREIGN KEY(tenant_id,artifact_id) REFERENCES ingestion.ingestion_artifacts(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_historical_comparisons_tenant_snapshot FOREIGN KEY(tenant_id,technical_snapshot_id) REFERENCES ingestion.technical_snapshots(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_historical_comparisons_tenant_source_instance FOREIGN KEY(tenant_id,source_instance_id) REFERENCES source.source_instances(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_historical_comparisons_created_by_principal FOREIGN KEY(created_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT uq_historical_comparisons_tenant_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_historical_comparisons_tenant_batch_id UNIQUE(tenant_id,id,batch_id),
 CONSTRAINT uq_historical_comparisons_approval_scope UNIQUE(tenant_id,id,batch_id,artifact_id,technical_snapshot_id),
 CONSTRAINT uq_historical_comparisons_batch UNIQUE(tenant_id,batch_id),
 CONSTRAINT ck_historical_comparisons_hashes CHECK(octet_length(snapshot_sha256)=32 AND octet_length(history_basis_sha256)=32 AND octet_length(comparison_sha256)=32),
 CONSTRAINT ck_historical_comparisons_counts_nonnegative CHECK(total_records>=0 AND new_count>=0 AND reobserved_count>=0 AND duplicate_count>=0 AND rejected_count>=0 AND not_processable_count>=0 AND informational_count>=0 AND warning_count>=0 AND matched_assets_count>=0 AND unmatched_assets_count>=0),
 CONSTRAINT ck_historical_comparisons_accounting CHECK(total_records=new_count+reobserved_count+duplicate_count+rejected_count+not_processable_count),
 CONSTRAINT ck_historical_comparisons_informational_count CHECK(informational_count<=total_records));
CREATE INDEX ix_historical_comparisons_tenant_created ON ingestion.historical_comparisons(tenant_id,created_at DESC,id);

CREATE TABLE ingestion.historical_comparison_records (
 id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, comparison_id uuid NOT NULL,
 batch_id uuid NOT NULL, staging_record_id uuid NOT NULL, record_sequence integer NOT NULL,
 result varchar(24) NOT NULL, is_informational boolean DEFAULT false NOT NULL,
 historical_identity_key bytea, historical_identity_version smallint,
 matched_finding_id uuid, matched_finding_version bigint, matched_observation_id uuid,
 duplicate_of_staging_record_id uuid, reason_code varchar(100),
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_historical_comparison_records PRIMARY KEY(id),
 CONSTRAINT fk_historical_comparison_records_comparison FOREIGN KEY(tenant_id,comparison_id,batch_id) REFERENCES ingestion.historical_comparisons(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT fk_historical_comparison_records_staging FOREIGN KEY(tenant_id,staging_record_id,batch_id) REFERENCES ingestion.staging_records(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT fk_historical_comparison_records_duplicate FOREIGN KEY(tenant_id,duplicate_of_staging_record_id,batch_id) REFERENCES ingestion.staging_records(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT fk_historical_comparison_records_finding FOREIGN KEY(tenant_id,matched_finding_id) REFERENCES finding.findings(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_historical_comparison_records_observation FOREIGN KEY(tenant_id,matched_observation_id) REFERENCES detection.observations(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT uq_historical_comparison_records_staging UNIQUE(tenant_id,comparison_id,staging_record_id),
 CONSTRAINT ck_historical_comparison_records_result CHECK(result IN ('NEW','REOBSERVED','DUPLICATE','REJECTED','NOT_PROCESSABLE')),
 CONSTRAINT ck_historical_comparison_records_record_sequence CHECK(record_sequence>=1),
 CONSTRAINT ck_historical_comparison_records_identity_key CHECK(historical_identity_key IS NULL OR octet_length(historical_identity_key)=32),
 CONSTRAINT ck_historical_comparison_records_identity_version CHECK(historical_identity_version IS NULL OR historical_identity_version>=1),
 CONSTRAINT ck_historical_comparison_records_result_shape CHECK(
  (result='NEW' AND historical_identity_key IS NOT NULL AND historical_identity_version IS NOT NULL AND matched_finding_id IS NULL AND matched_finding_version IS NULL AND matched_observation_id IS NULL AND duplicate_of_staging_record_id IS NULL)
  OR (result='REOBSERVED' AND historical_identity_key IS NOT NULL AND historical_identity_version IS NOT NULL AND matched_finding_id IS NOT NULL AND matched_finding_version>=1 AND matched_observation_id IS NULL AND duplicate_of_staging_record_id IS NULL)
  OR (result='DUPLICATE' AND historical_identity_key IS NOT NULL AND historical_identity_version IS NOT NULL AND num_nonnulls(matched_observation_id,duplicate_of_staging_record_id)=1)
  OR (result IN ('REJECTED','NOT_PROCESSABLE') AND historical_identity_key IS NULL AND historical_identity_version IS NULL AND matched_finding_id IS NULL AND matched_finding_version IS NULL AND matched_observation_id IS NULL AND duplicate_of_staging_record_id IS NULL)));
CREATE INDEX ix_historical_comparison_records_result ON ingestion.historical_comparison_records(tenant_id,comparison_id,result,record_sequence);

CREATE TABLE ingestion.import_approvals (
 id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, batch_id uuid NOT NULL,
 artifact_id uuid NOT NULL, technical_snapshot_id uuid NOT NULL, comparison_id uuid NOT NULL,
 snapshot_sha256 bytea NOT NULL, comparison_sha256 bytea NOT NULL, approval_sha256 bytea NOT NULL,
 warning_count integer NOT NULL, warnings_accepted boolean NOT NULL,
 approved_by_principal_id uuid NOT NULL, approved_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_import_approvals PRIMARY KEY(id),
 CONSTRAINT fk_import_approvals_comparison_scope FOREIGN KEY(tenant_id,comparison_id,batch_id,artifact_id,technical_snapshot_id) REFERENCES ingestion.historical_comparisons(tenant_id,id,batch_id,artifact_id,technical_snapshot_id) ON DELETE RESTRICT,
 CONSTRAINT fk_import_approvals_approved_by_principal FOREIGN KEY(approved_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT uq_import_approvals_tenant_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_import_approvals_reconciliation_scope UNIQUE(tenant_id,id,batch_id,comparison_id,technical_snapshot_id),
 CONSTRAINT uq_import_approvals_batch UNIQUE(tenant_id,batch_id),
 CONSTRAINT ck_import_approvals_hashes CHECK(octet_length(snapshot_sha256)=32 AND octet_length(comparison_sha256)=32 AND octet_length(approval_sha256)=32),
 CONSTRAINT ck_import_approvals_warning_count CHECK(warning_count>=0),
 CONSTRAINT ck_import_approvals_warnings_accepted CHECK(warning_count=0 OR warnings_accepted));

CREATE TABLE ingestion.import_reconciliations (
 id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, batch_id uuid NOT NULL,
 technical_snapshot_id uuid NOT NULL, comparison_id uuid NOT NULL, approval_id uuid NOT NULL,
 expected_records integer NOT NULL, new_count integer NOT NULL, reobserved_count integer NOT NULL,
 duplicate_count integer NOT NULL, rejected_count integer NOT NULL, not_processable_count integer NOT NULL,
 informational_count integer NOT NULL, findings_created integer NOT NULL, findings_reused integer NOT NULL,
 observations_created integer NOT NULL, matched_assets_count integer NOT NULL,
 unmatched_assets_count integer NOT NULL, reconciliation_sha256 bytea NOT NULL,
 reconciled boolean NOT NULL, created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_import_reconciliations PRIMARY KEY(id),
 CONSTRAINT fk_import_reconciliations_approval_scope FOREIGN KEY(tenant_id,approval_id,batch_id,comparison_id,technical_snapshot_id) REFERENCES ingestion.import_approvals(tenant_id,id,batch_id,comparison_id,technical_snapshot_id) ON DELETE RESTRICT,
 CONSTRAINT uq_import_reconciliations_tenant_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_import_reconciliations_batch UNIQUE(tenant_id,batch_id),
 CONSTRAINT ck_import_reconciliations_counts_nonnegative CHECK(expected_records>=0 AND new_count>=0 AND reobserved_count>=0 AND duplicate_count>=0 AND rejected_count>=0 AND not_processable_count>=0 AND informational_count>=0 AND findings_created>=0 AND findings_reused>=0 AND observations_created>=0 AND matched_assets_count>=0 AND unmatched_assets_count>=0),
 CONSTRAINT ck_import_reconciliations_source_accounting CHECK(expected_records=new_count+reobserved_count+duplicate_count+rejected_count+not_processable_count),
 CONSTRAINT ck_import_reconciliations_publication_accounting CHECK(findings_created=new_count AND findings_reused=reobserved_count AND observations_created=new_count+reobserved_count),
 CONSTRAINT ck_import_reconciliations_reconciled CHECK(reconciled),
 CONSTRAINT ck_import_reconciliations_hash CHECK(octet_length(reconciliation_sha256)=32));
"""
    )
    op.execute(
        """
CREATE OR REPLACE FUNCTION finding.guard_finding_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
 OR NEW.asset_id IS DISTINCT FROM OLD.asset_id OR NEW.finding_type IS DISTINCT FROM OLD.finding_type
 OR NEW.identity_status IS DISTINCT FROM OLD.identity_status OR NEW.identity_basis IS DISTINCT FROM OLD.identity_basis
 OR NEW.deduplication_key IS DISTINCT FROM OLD.deduplication_key
 OR NEW.deduplication_version IS DISTINCT FROM OLD.deduplication_version
 THEN RAISE EXCEPTION 'finding identity is immutable' USING ERRCODE='23000'; END IF;
 RETURN NEW;
END $f$;
"""
    )
    for table in (
        "historical_comparisons",
        "historical_comparison_records",
        "import_approvals",
        "import_reconciliations",
    ):
        op.execute(f"ALTER TABLE ingestion.{table} OWNER TO {MIGRATOR_ROLE}")
        op.execute(f"ALTER TABLE ingestion.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE ingestion.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {table}_tenant_isolation ON ingestion.{table} TO {APP_ROLE} "
            "USING (tenant_id=iam.current_tenant_id()) WITH CHECK (tenant_id=iam.current_tenant_id())"
        )
        op.execute(
            f"CREATE POLICY {table}_migrator_maintenance ON ingestion.{table} TO {MIGRATOR_ROLE} "
            "USING (true) WITH CHECK (true)"
        )
        op.execute(f"REVOKE ALL ON TABLE ingestion.{table} FROM PUBLIC,{APP_ROLE}")
        op.execute(f"GRANT SELECT,INSERT ON TABLE ingestion.{table} TO {APP_ROLE}")
        op.execute(
            f"CREATE TRIGGER trg_{table}_append_only BEFORE UPDATE OR DELETE ON ingestion.{table} "
            "FOR EACH ROW EXECUTE FUNCTION ingestion.reject_append_only_mutation()"
        )


def downgrade() -> None:
    _require(revision, "downgrade")
    op.execute(
        "LOCK TABLE ingestion.import_reconciliations,ingestion.import_approvals,"
        "ingestion.historical_comparison_records,ingestion.historical_comparisons,"
        "detection.observations,ingestion.staging_records,ingestion.import_batches "
        "IN ACCESS EXCLUSIVE MODE"
    )
    op.execute(
        """
DO $guard$
BEGIN
 IF EXISTS(SELECT 1 FROM ingestion.import_reconciliations)
 OR EXISTS(SELECT 1 FROM ingestion.import_approvals)
 OR EXISTS(SELECT 1 FROM ingestion.historical_comparison_records)
 OR EXISTS(SELECT 1 FROM ingestion.historical_comparisons)
 OR EXISTS(SELECT 1 FROM detection.observations WHERE provenance_version IS NOT NULL OR historical_identity_key IS NOT NULL)
 OR EXISTS(SELECT 1 FROM ingestion.import_batches WHERE duplicate_records<>0 OR state='HISTORICAL_COMPARISON_READY')
 THEN RAISE EXCEPTION 'Historical publication downgrade refused: Block B evidence exists';
 END IF;
END $guard$;
"""
    )
    for table in (
        "import_reconciliations",
        "import_approvals",
        "historical_comparison_records",
        "historical_comparisons",
    ):
        op.drop_table(table, schema="ingestion")
    op.drop_index(
        op.f("ix_observations_tenant_historical_identity"),
        table_name="observations",
        schema="detection",
    )
    for name, type_ in (
        ("ck_observations_port", "check"),
        ("ck_observations_provenance", "check"),
        ("ck_observations_historical_identity_version", "check"),
        ("ck_observations_historical_identity_key", "check"),
        ("uq_observations_tenant_import_staging", "unique"),
        ("fk_observations_tenant_staging_record", "foreignkey"),
        ("fk_observations_tenant_technical_snapshot", "foreignkey"),
        ("fk_observations_tenant_source_instance", "foreignkey"),
        ("fk_observations_tenant_artifact", "foreignkey"),
        ("fk_observations_tenant_import_batch", "foreignkey"),
    ):
        op.drop_constraint(op.f(name), "observations", schema="detection", type_=type_)
    for name in (
        "staging_record_id",
        "technical_snapshot_id",
        "source_instance_id",
        "artifact_id",
        "import_batch_id",
        "provenance_version",
        "historical_identity_version",
        "historical_identity_key",
        "affected_service",
        "service_protocol",
        "service_port",
    ):
        op.drop_column("observations", name, schema="detection")
    op.drop_constraint(
        op.f("ck_staging_records_final_disposition"),
        "staging_records",
        schema="ingestion",
        type_="check",
    )
    op.create_check_constraint(
        "final_disposition",
        "staging_records",
        f"final_disposition IS NULL OR final_disposition IN ({_quoted(OLD_DISPOSITIONS)})",
        schema="ingestion",
    )
    _drop_batch_constraints()
    op.drop_column("import_batches", "duplicate_records", schema="ingestion")
    _batch_constraints(OLD_STATES, duplicate=False)
    op.execute(
        """
CREATE OR REPLACE FUNCTION finding.guard_finding_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
 OR NEW.asset_id IS DISTINCT FROM OLD.asset_id OR NEW.finding_type IS DISTINCT FROM OLD.finding_type
 THEN RAISE EXCEPTION 'finding identity is immutable' USING ERRCODE='23000'; END IF;
 RETURN NEW;
END $f$;
"""
    )
