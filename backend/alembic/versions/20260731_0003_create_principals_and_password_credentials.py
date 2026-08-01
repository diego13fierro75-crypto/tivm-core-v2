"""Crea principals humanos y credenciales de contraseña separadas.

Revision ID: 20260731_0003
Revises: 20260731_0002
Create Date: 2026-07-31 00:00:02
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import context, op

revision: str = "20260731_0003"
down_revision: str | Sequence[str] | None = "20260731_0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
TABLES = ("principals", "password_credentials")


def upgrade() -> None:
    """Crea el directorio global y permite solamente lectura al rol app."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_migrator_role = preparer.quote(MIGRATOR_ROLE)
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
        if current_user != MIGRATOR_ROLE:
            raise RuntimeError("la revisión I1B.1 debe ejecutarse como tivm_core_migrator")

    op.create_table(
        "principals",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("uuidv7()"),
            nullable=False,
        ),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column(
            "email_normalized",
            sa.String(length=320),
            sa.Computed("lower(email)", persisted=True),
            nullable=False,
        ),
        sa.Column("display_name", sa.String(length=200), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            server_default=sa.text("'ACTIVE'"),
            nullable=False,
        ),
        sa.Column("last_authenticated_at", sa.DateTime(timezone=True), nullable=True),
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
            "email = btrim(email) AND char_length(email) BETWEEN 3 AND 320",
            name="email_trimmed",
        ),
        sa.CheckConstraint(
            "email !~ '[[:space:]]' "
            "AND char_length(email) - char_length(replace(email, '@', '')) = 1 "
            "AND split_part(email, '@', 1) <> '' "
            "AND split_part(email, '@', 2) <> '' "
            "AND left(split_part(email, '@', 2), 1) <> '.' "
            "AND right(split_part(email, '@', 2), 1) <> '.'",
            name="email_structure",
        ),
        sa.CheckConstraint(
            "char_length(btrim(display_name)) BETWEEN 1 AND 200",
            name="display_name_nonempty",
        ),
        sa.CheckConstraint("status IN ('ACTIVE', 'DISABLED')", name="status"),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.PrimaryKeyConstraint("id", name="pk_principals"),
        sa.UniqueConstraint("email_normalized", name="uq_principals_email_normalized"),
        schema="iam",
    )

    op.create_table(
        "password_credentials",
        sa.Column("principal_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column(
            "password_changed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "must_change_password",
            sa.Boolean(),
            server_default=sa.false(),
            nullable=False,
        ),
        sa.Column("failed_attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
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
            "char_length(password_hash) BETWEEN 32 AND 1024 AND password_hash LIKE '$argon2id$%'",
            name="password_hash_argon2id",
        ),
        sa.CheckConstraint("failed_attempts >= 0", name="failed_attempts_nonnegative"),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.ForeignKeyConstraint(
            ["principal_id"],
            ["iam.principals.id"],
            name="fk_password_credentials_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("principal_id", name="pk_password_credentials"),
        schema="iam",
    )

    for table_name in TABLES:
        op.execute(f"ALTER TABLE iam.{table_name} OWNER TO {quoted_migrator_role}")
        op.execute(f"REVOKE ALL ON TABLE iam.{table_name} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON TABLE iam.{table_name} FROM {quoted_app_role}")
        op.execute(f"GRANT SELECT ON TABLE iam.{table_name} TO {quoted_app_role}")


def downgrade() -> None:
    """Revierte I1B.1 solamente si ambas tablas están vacías."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
        if current_user != MIGRATOR_ROLE:
            raise RuntimeError("la revisión I1B.1 debe revertirse como tivm_core_migrator")

    op.execute(
        """
DO $guard$
BEGIN
    IF EXISTS (SELECT 1 FROM iam.password_credentials) THEN
        RAISE EXCEPTION 'iam.password_credentials contiene filas; downgrade I1B.1 rechazado';
    END IF;
    IF EXISTS (SELECT 1 FROM iam.principals) THEN
        RAISE EXCEPTION 'iam.principals contiene filas; downgrade I1B.1 rechazado';
    END IF;
END
$guard$
"""
    )

    for table_name in reversed(TABLES):
        op.execute(f"REVOKE ALL ON TABLE iam.{table_name} FROM {quoted_app_role}")
        op.execute(f"REVOKE ALL ON TABLE iam.{table_name} FROM PUBLIC")
        op.drop_table(table_name, schema="iam")
