"""Añade estado transaccional y ledger de autenticación.

Revision ID: 20260731_0006
Revises: 20260731_0005
Create Date: 2026-07-31 00:00:05
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import context, op

revision: str = "20260731_0006"
down_revision: str | Sequence[str] | None = "20260731_0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
TABLE_NAME = "authentication_attempts"
BEGIN_SIGNATURE = "iam.begin_password_authentication(text)"
FINISH_SIGNATURE = "iam.finish_password_authentication(uuid, boolean, text, text)"
FUNCTION_SIGNATURES = (BEGIN_SIGNATURE, FINISH_SIGNATURE)
MAX_FAILED_ATTEMPTS = 5
LOCK_DURATION_SECONDS = 900
ARGON2ID_PHC_PATTERN = (
    r"^\$argon2id\$v=19\$m=65536,t=3,p=4\$"
    r"[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$"
)


def upgrade() -> None:
    """Crea la fase expand sin retirar el SELECT de credenciales."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_migrator_role = preparer.quote(MIGRATOR_ROLE)
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
        if current_user != MIGRATOR_ROLE:
            raise RuntimeError("la revisión I1B.2C.1 debe ejecutarse como tivm_core_migrator")

    op.create_table(
        TABLE_NAME,
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("uuidv7()"),
            nullable=False,
        ),
        sa.Column("principal_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("locked_at_start", sa.Boolean(), nullable=False),
        sa.Column("credential_present", sa.Boolean(), nullable=False),
        sa.Column("credential_version_no", sa.BigInteger(), nullable=True),
        sa.Column(
            "outcome",
            sa.String(length=32),
            server_default=sa.text("'PENDING'"),
            nullable=False,
        ),
        sa.Column("rehashed", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("failed_attempts_after", sa.Integer(), nullable=True),
        sa.Column("locked_until_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_authenticated_at_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("credential_version_no_after", sa.BigInteger(), nullable=True),
        sa.CheckConstraint(
            "outcome IN ('PENDING', 'SUCCESS', 'FAILURE', 'LOCKED', "
            "'DISABLED', 'NO_CREDENTIAL', 'STALE_CREDENTIAL')",
            name="outcome",
        ),
        sa.CheckConstraint(
            "(outcome = 'PENDING' AND finished_at IS NULL) OR "
            "(outcome <> 'PENDING' AND finished_at IS NOT NULL)",
            name="finished_state",
        ),
        sa.CheckConstraint(
            "finished_at IS NULL OR finished_at >= started_at",
            name="finished_not_before_started",
        ),
        sa.CheckConstraint(
            "NOT rehashed OR outcome = 'SUCCESS'",
            name="rehash_requires_success",
        ),
        sa.CheckConstraint(
            "failed_attempts_after IS NULL OR failed_attempts_after >= 0",
            name="failed_attempts_after_nonnegative",
        ),
        sa.CheckConstraint(
            "credential_version_no IS NULL OR credential_version_no >= 1",
            name="credential_version_no_gte_1",
        ),
        sa.CheckConstraint(
            "credential_version_no_after IS NULL OR credential_version_no_after >= 1",
            name="credential_version_no_after_gte_1",
        ),
        sa.CheckConstraint(
            "(credential_present = true AND credential_version_no IS NOT NULL) OR "
            "(credential_present = false AND credential_version_no IS NULL)",
            name="credential_presence",
        ),
        sa.CheckConstraint(
            "outcome = 'SUCCESS' OR last_authenticated_at_after IS NULL",
            name="negative_has_no_last_auth",
        ),
        sa.CheckConstraint(
            "outcome <> 'FAILURE' OR "
            "(credential_present = true AND rehashed = false "
            "AND failed_attempts_after BETWEEN 1 AND 4 "
            "AND locked_until_after IS NULL "
            "AND last_authenticated_at_after IS NULL "
            "AND credential_version_no_after IS NOT NULL)",
            name="failure_state",
        ),
        sa.CheckConstraint(
            "outcome <> 'LOCKED' OR "
            "(credential_present = true AND rehashed = false "
            "AND failed_attempts_after = 5 "
            "AND locked_until_after IS NOT NULL "
            "AND last_authenticated_at_after IS NULL "
            "AND credential_version_no_after IS NOT NULL)",
            name="locked_state",
        ),
        sa.CheckConstraint(
            "outcome <> 'NO_CREDENTIAL' OR "
            "(credential_present = false AND credential_version_no IS NULL "
            "AND credential_version_no_after IS NULL "
            "AND failed_attempts_after IS NULL "
            "AND locked_until_after IS NULL "
            "AND last_authenticated_at_after IS NULL AND rehashed = false)",
            name="no_credential_state",
        ),
        sa.CheckConstraint(
            "outcome <> 'SUCCESS' OR "
            "(credential_present = true AND credential_version_no IS NOT NULL "
            "AND credential_version_no_after IS NOT NULL "
            "AND failed_attempts_after = 0 AND locked_until_after IS NULL "
            "AND last_authenticated_at_after IS NOT NULL)",
            name="success_state",
        ),
        sa.CheckConstraint(
            "outcome <> 'PENDING' OR "
            "(rehashed = false AND failed_attempts_after IS NULL "
            "AND locked_until_after IS NULL AND last_authenticated_at_after IS NULL "
            "AND credential_version_no_after IS NULL)",
            name="pending_has_no_result",
        ),
        sa.ForeignKeyConstraint(
            ["principal_id"],
            ["iam.principals.id"],
            name="fk_authentication_attempts_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_authentication_attempts"),
        schema="iam",
    )
    op.create_index(
        "ix_authentication_attempts_principal_id",
        TABLE_NAME,
        ["principal_id"],
        schema="iam",
    )
    op.create_index(
        "ix_authentication_attempts_started_at",
        TABLE_NAME,
        ["started_at"],
        schema="iam",
    )
    op.create_index(
        "ix_authentication_attempts_outcome",
        TABLE_NAME,
        ["outcome"],
        schema="iam",
    )
    op.create_index(
        "ix_authentication_attempts_principal_id_started_at",
        TABLE_NAME,
        ["principal_id", "started_at"],
        schema="iam",
    )

    op.execute(f"ALTER TABLE iam.{TABLE_NAME} OWNER TO {quoted_migrator_role}")
    op.execute(f"REVOKE ALL ON TABLE iam.{TABLE_NAME} FROM PUBLIC")
    op.execute(f"REVOKE ALL ON TABLE iam.{TABLE_NAME} FROM {quoted_app_role}")

    op.execute(
        """
CREATE FUNCTION iam.begin_password_authentication(
    p_email_normalized text
) RETURNS TABLE (
    attempt_id uuid,
    principal_id uuid,
    principal_status text,
    password_hash text,
    credential_present boolean,
    failed_attempts integer,
    locked_until timestamp with time zone,
    locked_at_start boolean,
    credential_version_no bigint,
    started_at timestamp with time zone
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_now timestamp with time zone;
    v_attempt_id uuid;
    v_principal_id uuid;
    v_principal_status text;
    v_password_hash text;
    v_credential_present boolean;
    v_failed_attempts integer;
    v_locked_until timestamp with time zone;
    v_locked_at_start boolean;
    v_credential_version_no bigint;
BEGIN
    IF p_email_normalized IS NULL
       OR p_email_normalized <> pg_catalog.lower(pg_catalog.btrim(p_email_normalized))
       OR pg_catalog.char_length(p_email_normalized) NOT BETWEEN 3 AND 320
       OR p_email_normalized ~ '[[:space:]]'
       OR pg_catalog.char_length(p_email_normalized)
          - pg_catalog.char_length(pg_catalog.replace(p_email_normalized, '@', '')) <> 1
       OR pg_catalog.split_part(p_email_normalized, '@', 1) = ''
       OR pg_catalog.split_part(p_email_normalized, '@', 2) = ''
       OR pg_catalog.left(pg_catalog.split_part(p_email_normalized, '@', 2), 1) = '.'
       OR pg_catalog.right(pg_catalog.split_part(p_email_normalized, '@', 2), 1) = '.' THEN
        RAISE EXCEPTION 'invalid normalized email' USING ERRCODE = '22023';
    END IF;

    v_now := pg_catalog.clock_timestamp();
    SELECT stored_principal.id, stored_principal.status
    INTO v_principal_id, v_principal_status
    FROM iam.principals AS stored_principal
    WHERE stored_principal.email_normalized = p_email_normalized
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            NULL::uuid,
            NULL::uuid,
            NULL::text,
            NULL::text,
            false,
            NULL::integer,
            NULL::timestamp with time zone,
            false,
            NULL::bigint,
            v_now;
        RETURN;
    END IF;

    SELECT stored_credential.password_hash,
           stored_credential.failed_attempts,
           stored_credential.locked_until,
           stored_credential.version_no
    INTO v_password_hash,
         v_failed_attempts,
         v_locked_until,
         v_credential_version_no
    FROM iam.password_credentials AS stored_credential
    WHERE stored_credential.principal_id = v_principal_id
    FOR UPDATE;
    v_credential_present := FOUND;
    v_locked_at_start := v_credential_present
                         AND v_locked_until IS NOT NULL
                         AND v_locked_until > v_now;

    INSERT INTO iam.authentication_attempts (
        principal_id,
        started_at,
        locked_at_start,
        credential_present,
        credential_version_no,
        outcome
    ) VALUES (
        v_principal_id,
        v_now,
        v_locked_at_start,
        v_credential_present,
        CASE WHEN v_credential_present THEN v_credential_version_no ELSE NULL END,
        'PENDING'
    )
    RETURNING id INTO v_attempt_id;

    RETURN QUERY SELECT
        v_attempt_id,
        v_principal_id,
        v_principal_status,
        CASE WHEN v_credential_present THEN v_password_hash ELSE NULL END,
        v_credential_present,
        CASE WHEN v_credential_present THEN v_failed_attempts ELSE NULL END,
        CASE WHEN v_credential_present THEN v_locked_until ELSE NULL END,
        v_locked_at_start,
        CASE WHEN v_credential_present THEN v_credential_version_no ELSE NULL END,
        v_now;
END
$function$
"""
    )

    op.execute(
        f"""
CREATE FUNCTION iam.finish_password_authentication(
    p_attempt_id uuid,
    p_password_valid boolean,
    p_expected_password_hash text DEFAULT NULL,
    p_new_password_hash text DEFAULT NULL
) RETURNS TABLE (
    authenticated boolean,
    outcome text,
    principal_id uuid,
    failed_attempts integer,
    locked_until timestamp with time zone,
    last_authenticated_at timestamp with time zone,
    rehashed boolean,
    credential_version_no bigint
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_now timestamp with time zone;
    v_principal_id uuid;
    v_principal_status text;
    v_attempt_outcome text;
    v_attempt_locked_at_start boolean;
    v_attempt_credential_present boolean;
    v_attempt_credential_version_no bigint;
    v_current_credential_present boolean;
    v_current_password_hash text;
    v_current_failed_attempts integer;
    v_current_locked_until timestamp with time zone;
    v_current_credential_version_no bigint;
    v_outcome text;
    v_authenticated boolean := false;
    v_rehashed boolean := false;
    v_apply_rehash boolean := false;
    v_failed_attempts_after integer;
    v_locked_until_after timestamp with time zone;
    v_last_authenticated_at_after timestamp with time zone;
    v_credential_version_no_after bigint;
BEGIN
    IF p_attempt_id IS NULL OR p_password_valid IS NULL THEN
        RAISE EXCEPTION 'invalid authentication finalization' USING ERRCODE = '22023';
    END IF;

    v_now := pg_catalog.clock_timestamp();
    SELECT stored_attempt.principal_id,
           stored_attempt.outcome,
           stored_attempt.locked_at_start,
           stored_attempt.credential_present,
           stored_attempt.credential_version_no,
           stored_attempt.failed_attempts_after,
           stored_attempt.locked_until_after,
           stored_attempt.last_authenticated_at_after,
           stored_attempt.rehashed,
           stored_attempt.credential_version_no_after
    INTO v_principal_id,
         v_attempt_outcome,
         v_attempt_locked_at_start,
         v_attempt_credential_present,
         v_attempt_credential_version_no,
         v_failed_attempts_after,
         v_locked_until_after,
         v_last_authenticated_at_after,
         v_rehashed,
         v_credential_version_no_after
    FROM iam.authentication_attempts AS stored_attempt
    WHERE stored_attempt.id = p_attempt_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'invalid authentication attempt' USING ERRCODE = '22023';
    END IF;

    IF v_attempt_outcome <> 'PENDING' THEN
        RETURN QUERY SELECT
            v_attempt_outcome = 'SUCCESS',
            v_attempt_outcome,
            v_principal_id,
            v_failed_attempts_after,
            v_locked_until_after,
            v_last_authenticated_at_after,
            v_rehashed,
            v_credential_version_no_after;
        RETURN;
    END IF;

    SELECT stored_principal.status
    INTO v_principal_status
    FROM iam.principals AS stored_principal
    WHERE stored_principal.id = v_principal_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'authentication principal disappeared' USING ERRCODE = '23503';
    END IF;

    SELECT stored_credential.password_hash,
           stored_credential.failed_attempts,
           stored_credential.locked_until,
           stored_credential.version_no
    INTO v_current_password_hash,
         v_current_failed_attempts,
         v_current_locked_until,
         v_current_credential_version_no
    FROM iam.password_credentials AS stored_credential
    WHERE stored_credential.principal_id = v_principal_id
    FOR UPDATE;
    v_current_credential_present := FOUND;

    IF v_principal_status <> 'ACTIVE' THEN
        v_outcome := 'DISABLED';
    ELSIF v_attempt_credential_present <> v_current_credential_present THEN
        v_outcome := 'STALE_CREDENTIAL';
    ELSIF NOT v_current_credential_present THEN
        v_outcome := 'NO_CREDENTIAL';
    ELSIF v_attempt_credential_version_no IS DISTINCT FROM v_current_credential_version_no
          OR p_expected_password_hash IS NULL
          OR v_current_password_hash IS DISTINCT FROM p_expected_password_hash THEN
        v_outcome := 'STALE_CREDENTIAL';
    ELSIF v_attempt_locked_at_start THEN
        v_outcome := 'LOCKED';
    ELSIF NOT p_password_valid THEN
        IF v_current_locked_until IS NOT NULL AND v_current_locked_until <= v_now THEN
            v_failed_attempts_after := 1;
        ELSE
            v_failed_attempts_after := LEAST(
                v_current_failed_attempts + 1,
                {MAX_FAILED_ATTEMPTS}
            );
        END IF;
        IF v_failed_attempts_after >= {MAX_FAILED_ATTEMPTS} THEN
            v_outcome := 'LOCKED';
            v_locked_until_after := v_now
                + pg_catalog.make_interval(secs => {LOCK_DURATION_SECONDS});
        ELSE
            v_outcome := 'FAILURE';
            v_locked_until_after := NULL;
        END IF;
        UPDATE iam.password_credentials AS stored_credential
        SET failed_attempts = v_failed_attempts_after,
            locked_until = v_locked_until_after,
            updated_at = v_now,
            version_no = stored_credential.version_no + 1
        WHERE stored_credential.principal_id = v_principal_id
        RETURNING stored_credential.version_no
        INTO v_credential_version_no_after;
    ELSE
        IF p_new_password_hash IS NOT NULL
           AND p_new_password_hash !~ '{ARGON2ID_PHC_PATTERN}' THEN
            RAISE EXCEPTION 'invalid replacement password hash' USING ERRCODE = '22023';
        END IF;
        v_apply_rehash := p_new_password_hash IS NOT NULL
                          AND p_new_password_hash IS DISTINCT FROM v_current_password_hash;

        UPDATE iam.principals AS stored_principal
        SET last_authenticated_at = v_now,
            updated_at = v_now,
            version_no = stored_principal.version_no + 1
        WHERE stored_principal.id = v_principal_id;

        UPDATE iam.password_credentials AS stored_credential
        SET password_hash = CASE
                WHEN v_apply_rehash THEN p_new_password_hash
                ELSE stored_credential.password_hash
            END,
            failed_attempts = 0,
            locked_until = NULL,
            updated_at = v_now,
            version_no = stored_credential.version_no + 1
        WHERE stored_credential.principal_id = v_principal_id
        RETURNING stored_credential.version_no
        INTO v_credential_version_no_after;

        v_outcome := 'SUCCESS';
        v_authenticated := true;
        v_rehashed := v_apply_rehash;
        v_failed_attempts_after := 0;
        v_locked_until_after := NULL;
        v_last_authenticated_at_after := v_now;
    END IF;

    IF v_current_credential_present AND v_credential_version_no_after IS NULL THEN
        v_failed_attempts_after := v_current_failed_attempts;
        v_locked_until_after := v_current_locked_until;
        v_credential_version_no_after := v_current_credential_version_no;
    END IF;

    UPDATE iam.authentication_attempts AS stored_attempt
    SET finished_at = v_now,
        outcome = v_outcome,
        rehashed = v_rehashed,
        failed_attempts_after = v_failed_attempts_after,
        locked_until_after = v_locked_until_after,
        last_authenticated_at_after = v_last_authenticated_at_after,
        credential_version_no_after = v_credential_version_no_after
    WHERE stored_attempt.id = p_attempt_id;

    RETURN QUERY SELECT
        v_authenticated,
        v_outcome,
        v_principal_id,
        v_failed_attempts_after,
        v_locked_until_after,
        v_last_authenticated_at_after,
        v_rehashed,
        v_credential_version_no_after;
END
$function$
"""
    )

    for signature in FUNCTION_SIGNATURES:
        op.execute(f"ALTER FUNCTION {signature} OWNER TO {quoted_migrator_role}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app_role}")
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {quoted_app_role}")


def downgrade() -> None:
    """Revierte I1B.2C.1 solo cuando el ledger está vacío."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
        if current_user != MIGRATOR_ROLE:
            raise RuntimeError("la revisión I1B.2C.1 debe revertirse como tivm_core_migrator")

    op.execute("LOCK TABLE iam.authentication_attempts IN ACCESS EXCLUSIVE MODE")
    op.execute(
        """
DO $guard$
BEGIN
    IF EXISTS (SELECT 1 FROM iam.authentication_attempts) THEN
        RAISE EXCEPTION 'iam.authentication_attempts contiene filas; downgrade I1B.2C.1 rechazado';
    END IF;
END
$guard$
"""
    )

    for signature in reversed(FUNCTION_SIGNATURES):
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app_role}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"DROP FUNCTION {signature}")

    op.execute(f"REVOKE ALL ON TABLE iam.{TABLE_NAME} FROM {quoted_app_role}")
    op.execute(f"REVOKE ALL ON TABLE iam.{TABLE_NAME} FROM PUBLIC")
    op.drop_index(
        "ix_authentication_attempts_principal_id_started_at",
        table_name=TABLE_NAME,
        schema="iam",
    )
    op.drop_index(
        "ix_authentication_attempts_outcome",
        table_name=TABLE_NAME,
        schema="iam",
    )
    op.drop_index(
        "ix_authentication_attempts_started_at",
        table_name=TABLE_NAME,
        schema="iam",
    )
    op.drop_index(
        "ix_authentication_attempts_principal_id",
        table_name=TABLE_NAME,
        schema="iam",
    )
    op.drop_table(TABLE_NAME, schema="iam")
