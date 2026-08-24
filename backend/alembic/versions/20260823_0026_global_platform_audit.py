"""Separa auditoría global de auditoría tenant-scoped.

Revision ID: 20260823_0026
Revises: 20260823_0025
Create Date: 2026-08-23 21:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260823_0026"
down_revision: str | Sequence[str] | None = "20260823_0025"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "tivm_core_app"
MIGRATOR_ROLE = "tivm_core_migrator"
SCOPE_CONSTRAINT = "ck_platform_audit_events_scope_matches_event_type"


def _require(expected: str) -> None:
    if context.is_offline_mode():
        return
    user, current = (
        op.get_bind()
        .execute(sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)"))
        .one()
    )
    if user != MIGRATOR_ROLE or current != expected:
        raise RuntimeError("0026 database precondition failed")


def _create_scoped_policies() -> None:
    op.execute(
        "CREATE POLICY platform_audit_tenant_isolation ON iam.platform_audit_events "
        f"FOR ALL TO {APP_ROLE},{MIGRATOR_ROLE} "
        "USING (tenant_id IS NOT NULL AND tenant_id = "
        "NULLIF(current_setting('app.tenant_id',true),'')::uuid) "
        "WITH CHECK (tenant_id IS NOT NULL AND tenant_id = "
        "NULLIF(current_setting('app.tenant_id',true),'')::uuid)"
    )
    op.execute(
        "CREATE POLICY platform_audit_global_migrator ON iam.platform_audit_events "
        f"FOR ALL TO {MIGRATOR_ROLE} USING (tenant_id IS NULL) "
        "WITH CHECK (tenant_id IS NULL)"
    )


def upgrade() -> None:
    _require(str(down_revision))
    op.execute("DROP POLICY platform_audit_tenant_isolation ON iam.platform_audit_events")
    op.alter_column("platform_audit_events", "tenant_id", schema="iam", nullable=True)
    op.create_check_constraint(
        op.f(SCOPE_CONSTRAINT),
        "platform_audit_events",
        "(event_type = 'PLATFORM_ADMIN_GRANTED' AND tenant_id IS NULL) OR "
        "(event_type <> 'PLATFORM_ADMIN_GRANTED' AND tenant_id IS NOT NULL)",
        schema="iam",
        postgresql_not_valid=True,
    )
    op.execute(f"ALTER TABLE iam.platform_audit_events VALIDATE CONSTRAINT {SCOPE_CONSTRAINT}")
    _create_scoped_policies()


def downgrade() -> None:
    _require(revision)
    op.execute(
        "DO $block$ BEGIN "
        "IF EXISTS (SELECT 1 FROM iam.platform_audit_events WHERE tenant_id IS NULL) THEN "
        "RAISE EXCEPTION '0026 downgrade cannot represent global audit events'; "
        "END IF; END $block$"
    )
    op.execute("DROP POLICY platform_audit_global_migrator ON iam.platform_audit_events")
    op.execute("DROP POLICY platform_audit_tenant_isolation ON iam.platform_audit_events")
    op.drop_constraint(
        op.f(SCOPE_CONSTRAINT),
        "platform_audit_events",
        schema="iam",
        type_="check",
    )
    op.alter_column("platform_audit_events", "tenant_id", schema="iam", nullable=False)
    op.execute(
        "CREATE POLICY platform_audit_tenant_isolation ON iam.platform_audit_events "
        "USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),'')::uuid) "
        "WITH CHECK (tenant_id = "
        "NULLIF(current_setting('app.tenant_id',true),'')::uuid)"
    )
