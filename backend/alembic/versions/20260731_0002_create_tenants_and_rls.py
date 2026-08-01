"""Crea tenants, contexto tenant y políticas RLS.

Revision ID: 20260731_0002
Revises: 20260731_0001
Create Date: 2026-07-31 00:00:01
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import context, op

revision: str = "20260731_0002"
down_revision: str | Sequence[str] | None = "20260731_0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"

CURRENT_TENANT_FUNCTION = """
CREATE FUNCTION iam.current_tenant_id()
RETURNS uuid
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $function$
    SELECT CASE
        WHEN pg_catalog.pg_input_is_valid(
            pg_catalog.current_setting('app.tenant_id', true),
            'uuid'
        )
        THEN pg_catalog.current_setting('app.tenant_id', true)::uuid
        ELSE NULL::uuid
    END
$function$
"""


def upgrade() -> None:
    """Crea la única entidad I1A y limita su acceso mediante RLS."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_migrator_role = preparer.quote(MIGRATOR_ROLE)
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
        if current_user != MIGRATOR_ROLE:
            raise RuntimeError("la revisión I1A debe ejecutarse como tivm_core_migrator")

    op.execute(CURRENT_TENANT_FUNCTION)
    op.execute("REVOKE ALL ON FUNCTION iam.current_tenant_id() FROM PUBLIC")
    op.execute(f"REVOKE ALL ON FUNCTION iam.current_tenant_id() FROM {quoted_app_role}")
    op.execute(f"GRANT EXECUTE ON FUNCTION iam.current_tenant_id() TO {quoted_app_role}")

    op.create_table(
        "tenants",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("uuidv7()"),
            nullable=False,
        ),
        sa.Column("slug", sa.String(length=63), nullable=False),
        sa.Column("display_name", sa.String(length=200), nullable=False),
        sa.Column("legal_name", sa.String(length=250), nullable=True),
        sa.Column(
            "status",
            sa.String(length=16),
            server_default=sa.text("'ACTIVE'"),
            nullable=False,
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
        sa.Column("version_no", sa.BigInteger(), server_default=sa.text("1"), nullable=False),
        sa.CheckConstraint(
            "char_length(slug) BETWEEN 3 AND 63 "
            "AND slug = lower(slug) "
            "AND slug ~ '^[a-z0-9][a-z0-9-]*[a-z0-9]$'",
            name="slug_format",
        ),
        sa.CheckConstraint(
            "char_length(btrim(display_name)) BETWEEN 1 AND 200",
            name="display_name_nonempty",
        ),
        sa.CheckConstraint(
            "status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')",
            name="status",
        ),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.PrimaryKeyConstraint("id", name="pk_tenants"),
        sa.UniqueConstraint("slug", name="uq_tenants_slug"),
        schema="iam",
    )

    op.execute("REVOKE ALL ON TABLE iam.tenants FROM PUBLIC")
    op.execute(f"REVOKE TRUNCATE, REFERENCES, TRIGGER ON TABLE iam.tenants FROM {quoted_app_role}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE iam.tenants TO {quoted_app_role}")
    op.execute(f"ALTER TABLE iam.tenants OWNER TO {quoted_migrator_role}")
    op.execute("ALTER TABLE iam.tenants ENABLE ROW LEVEL SECURITY")

    op.execute(
        "CREATE POLICY pol_tenants_select_tenant ON iam.tenants "
        f"FOR SELECT TO {quoted_app_role} "
        "USING (id = iam.current_tenant_id())"
    )
    op.execute(
        "CREATE POLICY pol_tenants_update_tenant ON iam.tenants "
        f"FOR UPDATE TO {quoted_app_role} "
        "USING (id = iam.current_tenant_id()) "
        "WITH CHECK (id = iam.current_tenant_id())"
    )
    op.execute(
        "CREATE POLICY pol_tenants_delete_tenant ON iam.tenants "
        f"FOR DELETE TO {quoted_app_role} "
        "USING (id = iam.current_tenant_id())"
    )


def downgrade() -> None:
    """Revierte I1A solamente si la tabla tenants está vacía."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
        if current_user != MIGRATOR_ROLE:
            raise RuntimeError("la revisión I1A debe revertirse como tivm_core_migrator")

    op.execute(
        """
DO $guard$
BEGIN
    IF EXISTS (SELECT 1 FROM iam.tenants) THEN
        RAISE EXCEPTION 'iam.tenants contiene filas; downgrade I1A rechazado';
    END IF;
END
$guard$
"""
    )
    op.execute("DROP POLICY pol_tenants_delete_tenant ON iam.tenants")
    op.execute("DROP POLICY pol_tenants_update_tenant ON iam.tenants")
    op.execute("DROP POLICY pol_tenants_select_tenant ON iam.tenants")
    op.execute("ALTER TABLE iam.tenants DISABLE ROW LEVEL SECURITY")
    op.drop_table("tenants", schema="iam")
    op.execute(f"REVOKE EXECUTE ON FUNCTION iam.current_tenant_id() FROM {quoted_app_role}")
    op.execute("DROP FUNCTION iam.current_tenant_id()")
