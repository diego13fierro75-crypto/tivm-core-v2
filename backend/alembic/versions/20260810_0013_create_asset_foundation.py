"""Crea el fundamento tenant-aware de activos HOST.

Revision ID: 20260810_0013
Revises: 20260809_0012
Create Date: 2026-08-10 00:00:01
"""

from __future__ import annotations

import importlib.util
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import context, op

revision: str = "20260810_0013"
down_revision: str | Sequence[str] | None = "20260809_0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
TABLES = ("assets", "asset_identifiers", "asset_command_receipts", "asset_events")
NEW_CAPABILITIES = (
    (
        "f868022f-4660-5425-99e5-3150479b6584",
        "assets.read",
        "Read canonical tenant assets.",
    ),
    (
        "c7185ede-57ad-5f8e-8235-2a6bb89aa983",
        "assets.manage",
        "Create and manage canonical tenant assets.",
    ),
    (
        "397bbb03-8c87-5ac6-8b77-b4908e888161",
        "assets.classify",
        "Classify canonical tenant asset criticality.",
    ),
)
NEW_CAPABILITY_CODES = tuple(item[1] for item in NEW_CAPABILITIES)


def _previous_roles_revision() -> ModuleType:
    """Carga el contrato inmutable 0009 para restaurar exactamente su función."""
    path = Path(__file__).with_name("20260801_0009_create_tenant_roles_and_capabilities.py")
    spec = importlib.util.spec_from_file_location("tivm_core_alembic_0009", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("D2 asset migration cannot load the IAM provisioning contract")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _capability_rows_sql(seed: tuple[tuple[str, str, str], ...]) -> str:
    return ",\n".join(
        "("
        + ",".join(
            (
                f"'{identifier}'",
                f"'{code}'",
                f"'{description}'",
                "'TENANT'",
                "true",
                "'ACTIVE'",
                "1",
            )
        )
        + ")"
        for identifier, code, description in seed
    )


def _role_function_sql(definition: str, *, asset_capabilities: bool) -> str:
    previous = _previous_roles_revision()
    original = definition
    if not asset_capabilities:
        return original.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)

    seed = tuple(previous.CAPABILITY_SEED) + NEW_CAPABILITIES
    capability_drift = f"""
    (SELECT pg_catalog.count(*) FROM iam.capabilities AS counted_capability) <> 14
    OR EXISTS (
        SELECT 1 FROM iam.capabilities AS stored_capability
         WHERE (
             stored_capability.id::text, stored_capability.code,
             stored_capability.description, stored_capability.scope,
             stored_capability.is_system, stored_capability.status,
             stored_capability.version_no
         ) NOT IN ({_capability_rows_sql(seed)})
    )"""
    tenant_drift = f"""
    ({capability_drift})
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_roles AS counted_role
         WHERE counted_role.tenant_id=p_tenant_id) <> 3
    OR EXISTS (
        SELECT 1 FROM iam.tenant_roles AS stored_role
         WHERE stored_role.tenant_id=p_tenant_id
           AND (
               stored_role.code, stored_role.display_name, stored_role.description,
               stored_role.is_system, stored_role.status, stored_role.version_no
           ) NOT IN (
               ('OWNER','Owner',
                'Full tenant authorization, including OWNER management.',true,'ACTIVE',1),
               ('TENANT_ADMIN','Tenant administrator',
                'Manages memberships and non-OWNER role assignments.',true,'ACTIVE',1),
               ('AUDITOR','Auditor',
                'Read-only access to memberships, roles, and authorization audit.',
                true,'ACTIVE',1)
           )
    )
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities AS counted_mapping
         WHERE counted_mapping.tenant_id=p_tenant_id) <> 31
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities AS owner_mapping
         JOIN iam.tenant_roles AS owner_role
           ON owner_role.id=owner_mapping.role_id
          AND owner_role.tenant_id=owner_mapping.tenant_id
        WHERE owner_mapping.tenant_id=p_tenant_id AND owner_role.code='OWNER') <> 14
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities AS admin_mapping
         JOIN iam.tenant_roles AS admin_role
           ON admin_role.id=admin_mapping.role_id
          AND admin_role.tenant_id=admin_mapping.tenant_id
        WHERE admin_mapping.tenant_id=p_tenant_id
          AND admin_role.code='TENANT_ADMIN') <> 13
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities AS auditor_mapping
         JOIN iam.tenant_roles AS auditor_role
           ON auditor_role.id=auditor_mapping.role_id
          AND auditor_role.tenant_id=auditor_mapping.tenant_id
        WHERE auditor_mapping.tenant_id=p_tenant_id AND auditor_role.code='AUDITOR') <> 4
    OR EXISTS (
        SELECT 1 FROM iam.tenant_role_capabilities AS stored_mapping
        LEFT JOIN iam.tenant_roles AS mapped_role
          ON mapped_role.id=stored_mapping.role_id
         AND mapped_role.tenant_id=stored_mapping.tenant_id
        LEFT JOIN iam.capabilities AS mapped_capability
          ON mapped_capability.id=stored_mapping.capability_id
        WHERE stored_mapping.tenant_id=p_tenant_id
          AND (
              mapped_role.code='OWNER'
              OR (mapped_role.code='TENANT_ADMIN'
                  AND mapped_capability.code<>'tenant.owners.manage')
              OR (mapped_role.code='AUDITOR' AND mapped_capability.code IN (
                  'tenant.memberships.read','tenant.roles.read',
                  'tenant.authorization.audit.read','assets.read'
              ))
          ) IS NOT TRUE
    )
    OR (SELECT pg_catalog.count(*) FROM iam.authorization_role_events AS provision_event
         WHERE provision_event.tenant_id=p_tenant_id
           AND provision_event.event_type='SYSTEM_ROLES_PROVISIONED') <> 1
    OR EXISTS (
        SELECT 1 FROM iam.tenant_role_capabilities AS stored_mapping
        JOIN iam.authorization_role_events AS provision_event
          ON provision_event.tenant_id=stored_mapping.tenant_id
         AND provision_event.event_type='SYSTEM_ROLES_PROVISIONED'
        WHERE stored_mapping.tenant_id=p_tenant_id
          AND stored_mapping.created_by_principal_id
              IS DISTINCT FROM provision_event.actor_principal_id
    )"""
    upgraded = original.replace(
        previous.CANONICAL_TENANT_PROVISIONING_DRIFT_SQL,
        tenant_drift,
    ).replace(previous.CANONICAL_CAPABILITY_DRIFT_SQL, capability_drift)
    upgraded = upgraded.replace(
        "'tenant.authorization.audit.read')",
        "'tenant.authorization.audit.read','assets.read')",
    ).replace("v_rows <> 24", "v_rows <> 31")
    return upgraded.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)


def _affected_role_functions(*, asset_capabilities: bool) -> tuple[tuple[str, str], ...]:
    previous = _previous_roles_revision()
    return tuple(
        (signature, _role_function_sql(definition, asset_capabilities=asset_capabilities))
        for signature, definition in previous.NEW_FUNCTIONS
        if previous.CANONICAL_TENANT_PROVISIONING_DRIFT_SQL in definition
        or previous.CANONICAL_CAPABILITY_DRIFT_SQL in definition
    )


def _require_migrator_and_revision(expected_revision: str, operation: str) -> None:
    if context.is_offline_mode():
        return
    connection = op.get_bind()
    current_user, current_revision = connection.execute(
        sa.text("SELECT current_user, (SELECT version_num FROM alembic_version)")
    ).one()
    if current_user != MIGRATOR_ROLE or current_revision != expected_revision:
        raise RuntimeError(f"D2 asset {operation} precondition failed")


def _create_tables() -> None:
    op.create_table(
        "assets",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("uuidv7()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_type", sa.String(16), server_default=sa.text("'HOST'"), nullable=False),
        sa.Column("display_name", sa.String(200), nullable=False),
        sa.Column(
            "display_name_normalized",
            sa.String(200),
            sa.Computed("lower(btrim(display_name))", persisted=True),
            nullable=False,
        ),
        sa.Column("environment", sa.String(100), nullable=True),
        sa.Column("location", sa.String(200), nullable=True),
        sa.Column("status", sa.String(16), server_default=sa.text("'ACTIVE'"), nullable=False),
        sa.Column("confidentiality", sa.SmallInteger(), nullable=True),
        sa.Column("integrity", sa.SmallInteger(), nullable=True),
        sa.Column("availability", sa.SmallInteger(), nullable=True),
        sa.Column(
            "criticality_level",
            sa.SmallInteger(),
            sa.Computed("greatest(confidentiality, integrity, availability)", persisted=True),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("created_by_principal_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("updated_by_principal_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("archived_by_principal_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("archive_reason", sa.String(500), nullable=True),
        sa.Column("version_no", sa.BigInteger(), server_default=sa.text("1"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_assets"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_assets_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_assets_created_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by_principal_id"],
            ["iam.principals.id"],
            name="fk_assets_updated_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["archived_by_principal_id"],
            ["iam.principals.id"],
            name="fk_assets_archived_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_assets_tenant_id_id"),
        sa.CheckConstraint("asset_type IN ('HOST')", name="asset_type"),
        sa.CheckConstraint(
            "char_length(btrim(display_name)) BETWEEN 1 AND 200", name="display_name"
        ),
        sa.CheckConstraint(
            "environment IS NULL OR char_length(btrim(environment)) BETWEEN 1 AND 100",
            name="environment",
        ),
        sa.CheckConstraint(
            "location IS NULL OR char_length(btrim(location)) BETWEEN 1 AND 200",
            name="location",
        ),
        sa.CheckConstraint("status IN ('ACTIVE','ARCHIVED')", name="status"),
        sa.CheckConstraint(
            "((confidentiality IS NULL AND integrity IS NULL AND availability IS NULL) OR "
            "(confidentiality BETWEEN 1 AND 4 AND integrity BETWEEN 1 AND 4 "
            "AND availability BETWEEN 1 AND 4)) IS TRUE",
            name="criticality_trio",
        ),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.CheckConstraint("updated_at >= created_at", name="updated_not_before_created"),
        sa.CheckConstraint(
            "archived_at IS NULL OR archived_at >= created_at", name="archived_not_before_created"
        ),
        sa.CheckConstraint(
            "((status='ACTIVE' AND archived_at IS NULL "
            "AND archived_by_principal_id IS NULL AND archive_reason IS NULL) OR "
            "(status='ARCHIVED' AND archived_at IS NOT NULL "
            "AND archived_by_principal_id IS NOT NULL "
            "AND char_length(btrim(archive_reason)) BETWEEN 1 AND 500)) IS TRUE",
            name="archive_state",
        ),
        schema="asset",
    )
    op.create_index(
        "ix_assets_tenant_status_id", "assets", ["tenant_id", "status", "id"], schema="asset"
    )
    op.create_index(
        "ix_assets_tenant_display_name_normalized",
        "assets",
        ["tenant_id", "display_name_normalized"],
        schema="asset",
    )
    op.create_index(
        "ix_assets_tenant_criticality_id",
        "assets",
        ["tenant_id", "criticality_level", "id"],
        schema="asset",
    )

    op.create_table(
        "asset_identifiers",
        sa.Column(
            "id", postgresql.UUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_system", sa.String(64), nullable=False),
        sa.Column("identifier_type", sa.String(32), nullable=False),
        sa.Column("raw_value", sa.String(1024), nullable=False),
        sa.Column("normalized_value", sa.String(1024), nullable=False),
        sa.Column(
            "first_observed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "last_observed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("status", sa.String(16), server_default=sa.text("'ACTIVE'"), nullable=False),
        sa.Column("source_reference", sa.String(500), nullable=True),
        sa.Column("correlation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_by_principal_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_asset_identifiers"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["asset.assets.tenant_id", "asset.assets.id"],
            name="fk_asset_identifiers_tenant_id_asset_id_assets",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_asset_identifiers_created_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "asset_id",
            "source_system",
            "identifier_type",
            "normalized_value",
            name="uq_asset_identifiers_exact_per_asset",
        ),
        sa.CheckConstraint(
            "identifier_type IN ('SOURCE_ASSET_ID','HOSTNAME','FQDN','IP_ADDRESS')",
            name="identifier_type",
        ),
        sa.CheckConstraint(
            "char_length(btrim(source_system)) BETWEEN 1 AND 64", name="source_system"
        ),
        sa.CheckConstraint("char_length(btrim(raw_value)) BETWEEN 1 AND 1024", name="raw_value"),
        sa.CheckConstraint(
            "char_length(btrim(normalized_value)) BETWEEN 1 AND 1024", name="normalized_value"
        ),
        sa.CheckConstraint("status IN ('ACTIVE','RETIRED')", name="status"),
        sa.CheckConstraint("first_observed_at <= last_observed_at", name="observed_chronology"),
        sa.CheckConstraint(
            "source_system <> 'MANUAL' OR created_by_principal_id IS NOT NULL", name="manual_actor"
        ),
        schema="asset",
    )
    op.create_index(
        "ix_asset_identifiers_tenant_asset",
        "asset_identifiers",
        ["tenant_id", "asset_id"],
        schema="asset",
    )
    op.create_index(
        "ix_asset_identifiers_tenant_normalized",
        "asset_identifiers",
        ["tenant_id", "normalized_value"],
        schema="asset",
    )
    op.create_index(
        "uq_asset_identifiers_strong_source",
        "asset_identifiers",
        ["tenant_id", "source_system", "identifier_type", "normalized_value"],
        unique=True,
        schema="asset",
        postgresql_where=sa.text("identifier_type = 'SOURCE_ASSET_ID'"),
    )

    op.create_table(
        "asset_command_receipts",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("correlation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("command_type", sa.String(64), nullable=False),
        sa.Column("request_fingerprint", sa.LargeBinary(), nullable=False),
        sa.Column(
            "fingerprint_version", sa.SmallInteger(), server_default=sa.text("1"), nullable=False
        ),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("result_version", sa.BigInteger(), nullable=False),
        sa.Column(
            "completed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("tenant_id", "correlation_id", name="pk_asset_command_receipts"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_asset_command_receipts_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["asset.assets.tenant_id", "asset.assets.id"],
            name="fk_asset_command_receipts_tenant_id_asset_id_assets",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "char_length(btrim(command_type)) BETWEEN 1 AND 64", name="command_type"
        ),
        sa.CheckConstraint(
            "octet_length(request_fingerprint) = 32", name="request_fingerprint_length"
        ),
        sa.CheckConstraint("fingerprint_version >= 1", name="fingerprint_version_gte_1"),
        sa.CheckConstraint("result_version >= 1", name="result_version_gte_1"),
        schema="asset",
    )
    op.create_index(
        "ix_asset_command_receipts_tenant_asset_completed",
        "asset_command_receipts",
        ["tenant_id", "asset_id", "completed_at"],
        schema="asset",
    )

    op.create_table(
        "asset_events",
        sa.Column(
            "id", postgresql.UUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("correlation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_sequence", sa.Integer(), nullable=False),
        sa.Column("event_type", sa.String(40), nullable=False),
        sa.Column("actor_principal_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("previous_version", sa.BigInteger(), nullable=True),
        sa.Column("new_version", sa.BigInteger(), nullable=False),
        sa.Column("request_payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("changes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("reason", sa.String(500), nullable=True),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_asset_events"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["asset.assets.tenant_id", "asset.assets.id"],
            name="fk_asset_events_tenant_id_asset_id_assets",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "correlation_id"],
            [
                "asset.asset_command_receipts.tenant_id",
                "asset.asset_command_receipts.correlation_id",
            ],
            name="fk_asset_events_tenant_id_correlation_id_receipts",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_asset_events_actor_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "correlation_id",
            "event_sequence",
            name="uq_asset_events_tenant_correlation_sequence",
        ),
        sa.CheckConstraint("event_sequence >= 1", name="event_sequence_gte_1"),
        sa.CheckConstraint(
            "event_type IN ('ASSET_CREATED','ASSET_IDENTIFIER_ATTACHED',"
            "'ASSET_CONTEXT_UPDATED','ASSET_CRITICALITY_UPDATED','ASSET_ARCHIVED','ASSET_RESTORED')",
            name="event_type",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(request_payload) = 'object'", name="request_payload_object"
        ),
        sa.CheckConstraint("jsonb_typeof(changes) = 'object'", name="changes_object"),
        sa.CheckConstraint(
            "((event_type='ASSET_CREATED' AND previous_version IS NULL AND new_version=1) OR "
            "(event_type='ASSET_IDENTIFIER_ATTACHED' AND previous_version=new_version "
            "AND new_version>=1) OR "
            "(event_type IN ('ASSET_CONTEXT_UPDATED','ASSET_CRITICALITY_UPDATED',"
            "'ASSET_ARCHIVED','ASSET_RESTORED') "
            "AND previous_version>=1 AND new_version=previous_version+1)) IS TRUE",
            name="version_transition",
        ),
        sa.CheckConstraint(
            "((event_type IN ('ASSET_ARCHIVED','ASSET_RESTORED') "
            "AND char_length(btrim(reason)) BETWEEN 1 AND 500) OR "
            "(event_type NOT IN ('ASSET_ARCHIVED','ASSET_RESTORED') AND reason IS NULL)) IS TRUE",
            name="reason",
        ),
        schema="asset",
    )
    op.create_index(
        "ix_asset_events_tenant_asset_occurred",
        "asset_events",
        ["tenant_id", "asset_id", "occurred_at"],
        schema="asset",
    )


def _configure_security() -> None:
    op.execute(
        """
        CREATE FUNCTION asset.guard_asset_identity() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $function$
        BEGIN
            IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
                RAISE EXCEPTION 'asset identity is immutable' USING ERRCODE='23000';
            END IF;
            RETURN NEW;
        END
        $function$;
        CREATE FUNCTION asset.reject_append_only_mutation() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $function$
        BEGIN
            RAISE EXCEPTION 'asset ledger is append-only' USING ERRCODE='23000';
        END
        $function$;
        CREATE TRIGGER trg_assets_immutable_identity BEFORE UPDATE ON asset.assets
        FOR EACH ROW EXECUTE FUNCTION asset.guard_asset_identity();
        CREATE TRIGGER trg_asset_receipts_append_only
        BEFORE UPDATE OR DELETE ON asset.asset_command_receipts
        FOR EACH ROW EXECUTE FUNCTION asset.reject_append_only_mutation();
        CREATE TRIGGER trg_asset_events_append_only
        BEFORE UPDATE OR DELETE ON asset.asset_events
        FOR EACH ROW EXECUTE FUNCTION asset.reject_append_only_mutation();
        """
    )
    for table in TABLES:
        op.execute(f"ALTER TABLE asset.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE asset.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {table}_tenant_isolation ON asset.{table} TO {APP_ROLE} "
            "USING (tenant_id = iam.current_tenant_id()) "
            "WITH CHECK (tenant_id = iam.current_tenant_id())"
        )
        op.execute(
            f"CREATE POLICY {table}_migrator_maintenance ON asset.{table} "
            f"TO {MIGRATOR_ROLE} USING (true) WITH CHECK (true)"
        )
        op.execute(f"REVOKE ALL ON TABLE asset.{table} FROM PUBLIC, {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON TABLE asset.assets TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT ON TABLE asset.asset_identifiers TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT ON TABLE asset.asset_command_receipts TO {APP_ROLE}")
    op.execute(f"GRANT INSERT ON TABLE asset.asset_events TO {APP_ROLE}")
    op.execute(f"GRANT SELECT (id, occurred_at) ON asset.asset_events TO {APP_ROLE}")
    op.execute(
        "REVOKE ALL ON FUNCTION asset.guard_asset_identity() FROM PUBLIC, tivm_core_app; "
        "REVOKE ALL ON FUNCTION asset.reject_append_only_mutation() FROM PUBLIC, tivm_core_app"
    )


def _upgrade_capabilities() -> None:
    op.drop_constraint(
        op.f("ck_capabilities_code_catalog"),
        "capabilities",
        schema="iam",
        type_="check",
    )
    all_codes = tuple(_previous_roles_revision().CAPABILITY_CODES) + NEW_CAPABILITY_CODES
    quoted = ",".join(f"'{code}'" for code in all_codes)
    op.create_check_constraint("code_catalog", "capabilities", f"code IN ({quoted})", schema="iam")
    for identifier, code, description in NEW_CAPABILITIES:
        op.execute(
            sa.text(
                "INSERT INTO iam.capabilities "
                "(id,code,description,scope,is_system,status,version_no) "
                "VALUES (CAST(:id AS uuid),:code,:description,'TENANT',true,'ACTIVE',1)"
            ).bindparams(id=identifier, code=code, description=description)
        )
    op.execute(
        """
        INSERT INTO iam.tenant_role_capabilities
            (tenant_id,role_id,capability_id,created_at,created_by_principal_id)
        SELECT role.tenant_id,role.id,capability.id,CURRENT_TIMESTAMP,NULL
          FROM iam.tenant_roles AS role
          JOIN iam.capabilities AS capability
            ON capability.code IN ('assets.read','assets.manage','assets.classify')
         WHERE role.status='ACTIVE'
           AND (role.code IN ('OWNER','TENANT_ADMIN')
                OR (role.code='AUDITOR' AND capability.code='assets.read'))
        """
    )
    op.execute(
        """
        UPDATE iam.memberships AS membership
           SET authorization_version=membership.authorization_version+1,
               updated_at=CURRENT_TIMESTAMP
         WHERE membership.status='ACTIVE'
           AND EXISTS (
               SELECT 1 FROM iam.membership_roles AS assignment
               JOIN iam.tenant_roles AS role
                 ON role.id=assignment.role_id AND role.tenant_id=assignment.tenant_id
              WHERE assignment.membership_id=membership.id
                AND assignment.tenant_id=membership.tenant_id
                AND assignment.status='ACTIVE'
                AND role.code IN ('OWNER','TENANT_ADMIN','AUDITOR')
           )
        """
    )
    for signature, definition in _affected_role_functions(asset_capabilities=True):
        op.execute(definition)
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC, {APP_ROLE}")


def upgrade() -> None:
    _require_migrator_and_revision(str(down_revision), "upgrade")
    _create_tables()
    _configure_security()
    _upgrade_capabilities()


def downgrade() -> None:
    _require_migrator_and_revision(revision, "downgrade")
    op.execute(
        "LOCK TABLE asset.asset_events, asset.asset_identifiers, "
        "asset.asset_command_receipts, asset.assets, iam.capabilities, "
        "iam.tenant_role_capabilities, iam.memberships IN ACCESS EXCLUSIVE MODE"
    )
    op.execute(
        """
        DO $guard$
        BEGIN
            IF EXISTS (SELECT 1 FROM asset.asset_events)
               OR EXISTS (SELECT 1 FROM asset.asset_identifiers)
               OR EXISTS (SELECT 1 FROM asset.asset_command_receipts)
               OR EXISTS (SELECT 1 FROM asset.assets) THEN
                RAISE EXCEPTION 'D2 asset downgrade refused: asset tables contain data';
            END IF;
            IF (SELECT count(*) FROM iam.capabilities
                 WHERE code IN ('assets.read','assets.manage','assets.classify')) <> 3 THEN
                RAISE EXCEPTION 'D2 asset downgrade refused: capability drift';
            END IF;
        END
        $guard$
        """
    )
    for table in reversed(TABLES):
        op.drop_table(table, schema="asset")
    op.execute("DROP FUNCTION asset.reject_append_only_mutation() RESTRICT")
    op.execute("DROP FUNCTION asset.guard_asset_identity() RESTRICT")

    op.execute(
        """
        UPDATE iam.memberships AS membership
           SET authorization_version=membership.authorization_version+1,
               updated_at=CURRENT_TIMESTAMP
         WHERE membership.status='ACTIVE'
           AND EXISTS (
               SELECT 1 FROM iam.membership_roles AS assignment
               JOIN iam.tenant_roles AS role
                 ON role.id=assignment.role_id AND role.tenant_id=assignment.tenant_id
              WHERE assignment.membership_id=membership.id
                AND assignment.tenant_id=membership.tenant_id
                AND assignment.status='ACTIVE'
                AND role.code IN ('OWNER','TENANT_ADMIN','AUDITOR')
           )
        """
    )
    op.execute(
        "DELETE FROM iam.tenant_role_capabilities WHERE capability_id IN "
        "(SELECT id FROM iam.capabilities "
        "WHERE code IN ('assets.read','assets.manage','assets.classify'))"
    )
    op.execute(
        "DELETE FROM iam.capabilities "
        "WHERE code IN ('assets.read','assets.manage','assets.classify')"
    )
    op.drop_constraint(
        op.f("ck_capabilities_code_catalog"),
        "capabilities",
        schema="iam",
        type_="check",
    )
    old_codes = tuple(_previous_roles_revision().CAPABILITY_CODES)
    quoted = ",".join(f"'{code}'" for code in old_codes)
    op.create_check_constraint("code_catalog", "capabilities", f"code IN ({quoted})", schema="iam")
    for signature, definition in _affected_role_functions(asset_capabilities=False):
        op.execute(definition)
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC, {APP_ROLE}")
