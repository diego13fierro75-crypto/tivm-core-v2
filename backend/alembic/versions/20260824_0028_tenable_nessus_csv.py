# ruff: noqa: E501
"""Registra Tenable CSV y contabiliza variantes de evidencia consolidadas.

Revision ID: 20260824_0028
Revises: 20260824_0027
Create Date: 2026-08-24 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260824_0028"
down_revision: str | Sequence[str] | None = "20260824_0027"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
SOURCE_SYSTEM_ID = "1c7bcfd4-2f87-5996-b31a-1cc2cb366681"
SOURCE_CONTRACT_ID = "eb3a10a3-f2e8-55b7-8f2f-07c2be48a181"
MAPPING_VERSION_ID = "61715eb8-2c8e-5c3c-960c-166489005ff4"
CONTRACT_HASH = "c3c87f9f2eb882788ac5a5ae7c9666f2fcf4664cf2e04fffc1477824e6168e01"
MAPPING_HASH = "98302f6c88d480a445b5f5d213c0aff1bffdbeb33a6d1f56c81a56cdedb6c500"


def _require(expected: str, operation: str) -> None:
    if context.is_offline_mode():
        return
    user, current = (
        op.get_bind()
        .execute(sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)"))
        .one()
    )
    if user != MIGRATOR_ROLE or current != expected:
        raise RuntimeError(f"Tenable CSV {operation} precondition failed")


def _drop_accounting_constraints() -> None:
    for table, names in (
        (
            "historical_comparisons",
            ("counts_nonnegative", "accounting"),
        ),
        (
            "import_reconciliations",
            ("counts_nonnegative", "source_accounting", "publication_accounting"),
        ),
    ):
        for name in names:
            op.drop_constraint(op.f(f"ck_{table}_{name}"), table, schema="ingestion", type_="check")


def _create_accounting_constraints(*, evidence_variants: bool) -> None:
    evidence = "evidence_variant_count+" if evidence_variants else ""
    evidence_nonnegative = "AND evidence_variant_count>=0 " if evidence_variants else ""
    evidence_observations = "+evidence_variant_count" if evidence_variants else ""
    op.create_check_constraint(
        "counts_nonnegative",
        "historical_comparisons",
        "total_records>=0 AND new_count>=0 AND reobserved_count>=0 "
        f"{evidence_nonnegative}AND duplicate_count>=0 AND rejected_count>=0 "
        "AND not_processable_count>=0 AND informational_count>=0 AND warning_count>=0 "
        "AND matched_assets_count>=0 AND unmatched_assets_count>=0",
        schema="ingestion",
    )
    op.create_check_constraint(
        "accounting",
        "historical_comparisons",
        f"total_records=new_count+reobserved_count+{evidence}duplicate_count+"
        "rejected_count+not_processable_count",
        schema="ingestion",
    )
    op.create_check_constraint(
        "counts_nonnegative",
        "import_reconciliations",
        "expected_records>=0 AND new_count>=0 AND reobserved_count>=0 "
        f"{evidence_nonnegative}AND duplicate_count>=0 AND rejected_count>=0 "
        "AND not_processable_count>=0 AND informational_count>=0 AND findings_created>=0 "
        "AND findings_reused>=0 AND observations_created>=0 AND matched_assets_count>=0 "
        "AND unmatched_assets_count>=0",
        schema="ingestion",
    )
    op.create_check_constraint(
        "source_accounting",
        "import_reconciliations",
        f"expected_records=new_count+reobserved_count+{evidence}duplicate_count+"
        "rejected_count+not_processable_count",
        schema="ingestion",
    )
    op.create_check_constraint(
        "publication_accounting",
        "import_reconciliations",
        "findings_created=new_count AND findings_reused=reobserved_count "
        f"AND observations_created=new_count+reobserved_count{evidence_observations}",
        schema="ingestion",
    )


def _comparison_record_constraints(*, evidence_variants: bool) -> None:
    op.drop_constraint(
        op.f("ck_historical_comparison_records_result"),
        "historical_comparison_records",
        schema="ingestion",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_historical_comparison_records_result_shape"),
        "historical_comparison_records",
        schema="ingestion",
        type_="check",
    )
    consolidated_absent = (
        " AND consolidated_into_staging_record_id IS NULL" if evidence_variants else ""
    )
    evidence_result = ", 'EVIDENCE_VARIANT'" if evidence_variants else ""
    op.create_check_constraint(
        "result",
        "historical_comparison_records",
        f"result IN ('NEW','REOBSERVED','DUPLICATE','REJECTED','NOT_PROCESSABLE'{evidence_result})",
        schema="ingestion",
    )
    shape = (
        "(result='NEW' AND historical_identity_key IS NOT NULL "
        "AND historical_identity_version IS NOT NULL AND matched_finding_id IS NULL "
        "AND matched_finding_version IS NULL AND matched_observation_id IS NULL "
        f"AND duplicate_of_staging_record_id IS NULL{consolidated_absent}) OR "
        "(result='REOBSERVED' AND historical_identity_key IS NOT NULL "
        "AND historical_identity_version IS NOT NULL AND matched_finding_id IS NOT NULL "
        "AND matched_finding_version>=1 AND matched_observation_id IS NULL "
        f"AND duplicate_of_staging_record_id IS NULL{consolidated_absent}) OR "
        "(result='DUPLICATE' AND historical_identity_key IS NOT NULL "
        "AND historical_identity_version IS NOT NULL "
        "AND num_nonnulls(matched_observation_id,duplicate_of_staging_record_id)=1"
        f"{consolidated_absent}) OR "
    )
    if evidence_variants:
        shape += (
            "(result='EVIDENCE_VARIANT' AND historical_identity_key IS NOT NULL "
            "AND historical_identity_version IS NOT NULL AND matched_observation_id IS NULL "
            "AND duplicate_of_staging_record_id IS NULL "
            "AND consolidated_into_staging_record_id IS NOT NULL "
            "AND ((matched_finding_id IS NULL AND matched_finding_version IS NULL) OR "
            "(matched_finding_id IS NOT NULL AND matched_finding_version>=1))) OR "
        )
    shape += (
        "(result IN ('REJECTED','NOT_PROCESSABLE') AND historical_identity_key IS NULL "
        "AND historical_identity_version IS NULL AND matched_finding_id IS NULL "
        "AND matched_finding_version IS NULL AND matched_observation_id IS NULL "
        f"AND duplicate_of_staging_record_id IS NULL{consolidated_absent})"
    )
    op.create_check_constraint(
        "result_shape",
        "historical_comparison_records",
        shape,
        schema="ingestion",
    )


def upgrade() -> None:
    _require(str(down_revision), "upgrade")
    op.execute(
        "LOCK TABLE source.source_systems,source.source_contracts,source.mapping_versions,"
        "ingestion.historical_comparisons,ingestion.historical_comparison_records,"
        "ingestion.import_reconciliations,detection.observations IN ACCESS EXCLUSIVE MODE"
    )
    op.execute(
        f"""
DO $tenable$
BEGIN
 IF EXISTS (SELECT 1 FROM source.source_systems
            WHERE id='{SOURCE_SYSTEM_ID}'::uuid OR code='TENABLE_NESSUS_CSV')
 OR EXISTS (SELECT 1 FROM source.source_contracts
            WHERE id='{SOURCE_CONTRACT_ID}'::uuid
               OR (source_system_id='{SOURCE_SYSTEM_ID}'::uuid
                   AND contract_code='TENABLE_NESSUS_CSV' AND contract_version=1))
 OR EXISTS (SELECT 1 FROM source.mapping_versions
            WHERE id='{MAPPING_VERSION_ID}'::uuid
               OR (source_contract_id='{SOURCE_CONTRACT_ID}'::uuid AND version=1))
 THEN RAISE EXCEPTION 'Tenable CSV catalog identity already exists'; END IF;
END $tenable$;

INSERT INTO source.source_systems(id,code,display_name,source_kind,status,version_no)
VALUES('{SOURCE_SYSTEM_ID}'::uuid,'TENABLE_NESSUS_CSV','Tenable / Nessus CSV','FILE','ACTIVE',1);

INSERT INTO source.source_contracts(
 id,source_system_id,contract_code,contract_version,format_kind,
 normalized_schema_version,parser_key,parser_version,supports_strong_source_asset_id,
 descriptor_hash,status,version_no)
VALUES(
 '{SOURCE_CONTRACT_ID}'::uuid,'{SOURCE_SYSTEM_ID}'::uuid,'TENABLE_NESSUS_CSV',1,'CSV',
 2,'tenable-nessus-csv','1.0.0',true,decode('{CONTRACT_HASH}','hex'),'ACTIVE',1);

INSERT INTO source.mapping_versions(
 id,source_contract_id,version,normalized_schema_version,descriptor,
 descriptor_sha256,status,version_no)
VALUES(
 '{MAPPING_VERSION_ID}'::uuid,'{SOURCE_CONTRACT_ID}'::uuid,1,2,
 jsonb_build_object(
   'format','TENABLE_NESSUS_CSV','parser_key','tenable-nessus-csv',
   'contract_version',1,'mapping_version',1,'normalized_schema_version',2,
   'plugin_namespace','TENABLE_NESSUS_PLUGIN',
   'historical_identity_policy','TENABLE_PLUGIN_CVE_PORT_V1',
   'evidence_aggregation','WITHIN_FINDING'),
 decode('{MAPPING_HASH}','hex'),'ACTIVE',1);
"""
    )
    _drop_accounting_constraints()
    op.add_column(
        "historical_comparisons",
        sa.Column(
            "evidence_variant_count", sa.Integer(), server_default=sa.text("0"), nullable=False
        ),
        schema="ingestion",
    )
    op.add_column(
        "import_reconciliations",
        sa.Column(
            "evidence_variant_count", sa.Integer(), server_default=sa.text("0"), nullable=False
        ),
        schema="ingestion",
    )
    _create_accounting_constraints(evidence_variants=True)
    op.add_column(
        "historical_comparison_records",
        sa.Column("consolidated_into_staging_record_id", sa.UUID(), nullable=True),
        schema="ingestion",
    )
    op.create_foreign_key(
        "fk_historical_comparison_records_consolidated",
        "historical_comparison_records",
        "staging_records",
        ["tenant_id", "consolidated_into_staging_record_id", "batch_id"],
        ["tenant_id", "id", "batch_id"],
        source_schema="ingestion",
        referent_schema="ingestion",
        ondelete="RESTRICT",
    )
    _comparison_record_constraints(evidence_variants=True)
    op.drop_constraint(
        op.f("ck_observations_port"), "observations", schema="detection", type_="check"
    )
    op.create_check_constraint(
        "port",
        "observations",
        "service_port IS NULL OR service_port BETWEEN 0 AND 65535",
        schema="detection",
    )


def downgrade() -> None:
    _require(revision, "downgrade")
    op.execute(
        "LOCK TABLE source.source_instances,source.mapping_versions,source.source_contracts,"
        "source.source_systems,ingestion.parser_runs,ingestion.historical_comparisons,"
        "ingestion.historical_comparison_records,ingestion.import_reconciliations,"
        "detection.observations IN ACCESS EXCLUSIVE MODE"
    )
    op.execute(
        f"""
DO $tenable$
BEGIN
 IF EXISTS (SELECT 1 FROM source.source_instances
            WHERE source_system_id='{SOURCE_SYSTEM_ID}'::uuid
               OR source_contract_id='{SOURCE_CONTRACT_ID}'::uuid)
 OR EXISTS (SELECT 1 FROM ingestion.parser_runs
            WHERE source_contract_id='{SOURCE_CONTRACT_ID}'::uuid
               OR mapping_version_id='{MAPPING_VERSION_ID}'::uuid)
 OR EXISTS (SELECT 1 FROM ingestion.historical_comparisons WHERE evidence_variant_count<>0)
 OR EXISTS (SELECT 1 FROM ingestion.import_reconciliations WHERE evidence_variant_count<>0)
 OR EXISTS (SELECT 1 FROM ingestion.historical_comparison_records
            WHERE result='EVIDENCE_VARIANT' OR consolidated_into_staging_record_id IS NOT NULL)
 OR EXISTS (SELECT 1 FROM detection.observations WHERE service_port=0)
 THEN RAISE EXCEPTION 'Tenable CSV downgrade refused: dependent evidence exists'; END IF;
END $tenable$;
"""
    )
    op.drop_constraint(
        op.f("ck_observations_port"), "observations", schema="detection", type_="check"
    )
    op.create_check_constraint(
        "port",
        "observations",
        "service_port IS NULL OR service_port BETWEEN 1 AND 65535",
        schema="detection",
    )
    _comparison_record_constraints(evidence_variants=False)
    op.drop_constraint(
        "fk_historical_comparison_records_consolidated",
        "historical_comparison_records",
        schema="ingestion",
        type_="foreignkey",
    )
    op.drop_column(
        "historical_comparison_records",
        "consolidated_into_staging_record_id",
        schema="ingestion",
    )
    _drop_accounting_constraints()
    op.drop_column("import_reconciliations", "evidence_variant_count", schema="ingestion")
    op.drop_column("historical_comparisons", "evidence_variant_count", schema="ingestion")
    _create_accounting_constraints(evidence_variants=False)
    op.execute(
        f"""
DELETE FROM source.mapping_versions WHERE id='{MAPPING_VERSION_ID}'::uuid;
DELETE FROM source.source_contracts WHERE id='{SOURCE_CONTRACT_ID}'::uuid;
DELETE FROM source.source_systems WHERE id='{SOURCE_SYSTEM_ID}'::uuid;
"""
    )
