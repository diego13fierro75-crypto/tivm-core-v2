"""Crea los schemas canónicos y sus privilegios base.

Revision ID: 20260731_0001
Revises:
Create Date: 2026-07-31 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260731_0001"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
CANONICAL_SCHEMAS = (
    "iam",
    "source",
    "ingestion",
    "asset",
    "knowledge",
    "detection",
    "finding",
    "risk",
    "governance",
    "ops",
    "migration",
)


def upgrade() -> None:
    """Crea solamente los once schemas y privilegios para objetos futuros."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_migrator_role = preparer.quote(MIGRATOR_ROLE)
    quoted_app_role = preparer.quote(APP_ROLE)
    if not context.is_offline_mode():
        current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
        if current_user != MIGRATOR_ROLE:
            raise RuntimeError("la revisión inicial debe ejecutarse como tivm_core_migrator")

    for schema in CANONICAL_SCHEMAS:
        quoted_schema = preparer.quote(schema)
        op.execute(sa.schema.CreateSchema(schema))
        op.execute(f"REVOKE ALL ON SCHEMA {quoted_schema} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON SCHEMA {quoted_schema} FROM {quoted_app_role}")
        op.execute(f"GRANT USAGE ON SCHEMA {quoted_schema} TO {quoted_app_role}")
        op.execute(
            "ALTER DEFAULT PRIVILEGES "
            f"FOR ROLE {quoted_migrator_role} IN SCHEMA {quoted_schema} "
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {quoted_app_role}"
        )
        op.execute(
            "ALTER DEFAULT PRIVILEGES "
            f"FOR ROLE {quoted_migrator_role} IN SCHEMA {quoted_schema} "
            f"GRANT USAGE, SELECT ON SEQUENCES TO {quoted_app_role}"
        )
        op.execute(
            "ALTER DEFAULT PRIVILEGES "
            f"FOR ROLE {quoted_migrator_role} IN SCHEMA {quoted_schema} "
            "REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC"
        )


def downgrade() -> None:
    """Revierte los privilegios y elimina solo schemas que estén vacíos."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_migrator_role = preparer.quote(MIGRATOR_ROLE)
    quoted_app_role = preparer.quote(APP_ROLE)
    if not context.is_offline_mode():
        current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
        if current_user != MIGRATOR_ROLE:
            raise RuntimeError("la revisión inicial debe revertirse como tivm_core_migrator")

    for schema in reversed(CANONICAL_SCHEMAS):
        quoted_schema = preparer.quote(schema)
        op.execute(
            "ALTER DEFAULT PRIVILEGES "
            f"FOR ROLE {quoted_migrator_role} IN SCHEMA {quoted_schema} "
            f"REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM {quoted_app_role}"
        )
        op.execute(
            "ALTER DEFAULT PRIVILEGES "
            f"FOR ROLE {quoted_migrator_role} IN SCHEMA {quoted_schema} "
            f"REVOKE USAGE, SELECT ON SEQUENCES FROM {quoted_app_role}"
        )
        op.execute(
            "ALTER DEFAULT PRIVILEGES "
            f"FOR ROLE {quoted_migrator_role} IN SCHEMA {quoted_schema} "
            "GRANT EXECUTE ON FUNCTIONS TO PUBLIC"
        )
        op.execute(f"REVOKE USAGE ON SCHEMA {quoted_schema} FROM {quoted_app_role}")
        op.execute(f"DROP SCHEMA {quoted_schema} RESTRICT")
