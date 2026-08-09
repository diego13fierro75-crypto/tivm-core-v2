"""Orquestación transaccional del lifecycle global de seguridad IAM."""

from dataclasses import dataclass, field
from uuid import UUID

from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.passwords import hash_password, verify_password
from tivm_core.modules.iam.session_models import SessionKind
from tivm_core.modules.iam.session_tokens import (
    digest_token,
    generate_csrf_token,
    generate_session_token,
)
from tivm_core.modules.iam.sessions import IssuedSession


class LifecyclePersistenceError(RuntimeError):
    """Error sanitizado de persistencia lifecycle."""


class CredentialVerificationError(RuntimeError):
    """La proof de password actual no es válida."""


class LifecycleConflict(RuntimeError):
    """El snapshot dejó de ser vigente antes del write crítico."""


@dataclass(frozen=True, slots=True)
class PasswordChangeSnapshot:
    session_id: UUID
    principal_id: UUID
    session_version_no: int
    security_epoch: int
    credential_version_no: int
    password_hash: str = field(repr=False)
    must_change_password: bool


@dataclass(frozen=True, slots=True)
class PreparedPasswordChange:
    snapshot: PasswordChangeSnapshot
    new_password_hash: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class RevokeAllResult:
    result: str
    old_epoch: int | None
    new_epoch: int | None
    physical_revoked_count: int


def _require_transaction(connection: Connection) -> None:
    if not connection.in_transaction():
        raise RuntimeError("an active transaction is required")


def snapshot_password_change(
    connection: Connection,
    raw_session_token: str,
    raw_csrf_token: str,
    kind: SessionKind,
) -> PasswordChangeSnapshot | None:
    """Fase A corta: captura precondiciones sin retener locks durante Argon2."""
    _require_transaction(connection)
    try:
        row = (
            connection.execute(
                text(
                    "SELECT session_id,principal_id,session_version_no,security_epoch,"
                    "credential_version_no,password_hash,must_change_password "
                    "FROM iam.snapshot_password_change(:session_digest,:csrf_digest,:kind)"
                ),
                {
                    "session_digest": digest_token(raw_session_token),
                    "csrf_digest": digest_token(raw_csrf_token),
                    "kind": kind.value,
                },
            )
            .mappings()
            .one_or_none()
        )
    except (DBAPIError, ValueError) as error:
        raise LifecyclePersistenceError("lifecycle persistence unavailable") from error
    if row is None:
        return None
    return PasswordChangeSnapshot(**row)


def prepare_password_change(
    snapshot: PasswordChangeSnapshot,
    current_password: str,
    new_password: str,
) -> PreparedPasswordChange:
    """Fase B sin DB: verifica proof y calcula el nuevo Argon2id."""
    verification = verify_password(snapshot.password_hash, current_password)
    if not verification.valid or verification.malformed_hash:
        raise CredentialVerificationError("credential verification failed")
    if current_password == new_password:
        raise ValueError("new password must differ")
    return PreparedPasswordChange(snapshot=snapshot, new_password_hash=hash_password(new_password))


def apply_password_change(
    connection: Connection,
    prepared: PreparedPasswordChange,
    raw_session_token: str,
    raw_csrf_token: str,
    kind: SessionKind,
    correlation_id: UUID,
) -> tuple[str, UUID | None, int | None]:
    """Fase C causal: revalida bajo principal→session→credential y muta atómicamente."""
    _require_transaction(connection)
    snapshot = prepared.snapshot
    try:
        row = (
            connection.execute(
                text(
                    "SELECT result,principal_id,new_security_epoch FROM iam.apply_password_change("
                    ":session_id,:session_digest,:csrf_digest,:kind,:session_version,"
                    ":credential_version,:expected_hash,:expected_must_change,:new_hash,:correlation)"
                ),
                {
                    "session_id": snapshot.session_id,
                    "session_digest": digest_token(raw_session_token),
                    "csrf_digest": digest_token(raw_csrf_token),
                    "kind": kind.value,
                    "session_version": snapshot.session_version_no,
                    "credential_version": snapshot.credential_version_no,
                    "expected_hash": snapshot.password_hash,
                    "expected_must_change": snapshot.must_change_password,
                    "new_hash": prepared.new_password_hash,
                    "correlation": correlation_id,
                },
            )
            .mappings()
            .one()
        )
    except DBAPIError as error:
        raise LifecyclePersistenceError("lifecycle persistence unavailable") from error
    if row["result"] == "STALE_PRECONDITION":
        raise LifecycleConflict("operation conflict")
    return row["result"], row["principal_id"], row["new_security_epoch"]


def issue_after_password_change(
    connection: Connection, principal_id: UUID, correlation_id: UUID
) -> IssuedSession:
    """Emite una NORMAL en la segunda transacción ligada al evento causal."""
    _require_transaction(connection)
    session_token = generate_session_token()
    csrf_token = generate_csrf_token()
    try:
        row = (
            connection.execute(
                text(
                    "SELECT session_id,idle_expires_at,absolute_expires_at "
                    "FROM iam.issue_post_password_change_session("
                    ":principal_id,:correlation,:session_digest,:csrf_digest)"
                ),
                {
                    "principal_id": principal_id,
                    "correlation": correlation_id,
                    "session_digest": session_token.digest,
                    "csrf_digest": csrf_token.digest,
                },
            )
            .mappings()
            .one()
        )
    except DBAPIError as error:
        raise LifecyclePersistenceError("lifecycle persistence unavailable") from error
    return IssuedSession(
        session_id=row["session_id"],
        session_token=session_token.value,
        csrf_token=csrf_token.value,
        idle_expires_at=row["idle_expires_at"],
        absolute_expires_at=row["absolute_expires_at"],
    )


def revoke_one(
    connection: Connection,
    actor_principal_id: UUID,
    target_session_id: UUID,
    reason: str,
    correlation_id: UUID,
    source: str = "SYSTEM",
) -> str:
    """Primitiva interna; no cambia el epoch ni expone un endpoint."""
    _require_transaction(connection)
    try:
        return str(
            connection.execute(
                text(
                    "SELECT iam.revoke_one_auth_session("
                    ":actor,:session,:reason,:correlation,:source)"
                ),
                {
                    "actor": actor_principal_id,
                    "session": target_session_id,
                    "reason": reason,
                    "correlation": correlation_id,
                    "source": source,
                },
            ).scalar_one()
        )
    except DBAPIError as error:
        raise LifecyclePersistenceError("lifecycle persistence unavailable") from error


def revoke_all(
    connection: Connection,
    actor_principal_id: UUID,
    target_principal_id: UUID,
    reason: str,
    correlation_id: UUID,
    source: str = "SYSTEM",
) -> RevokeAllResult:
    """Primitiva global serializada por principal, sin superficie HTTP pública."""
    _require_transaction(connection)
    try:
        row = (
            connection.execute(
                text(
                    "SELECT result,old_epoch,new_epoch,physical_revoked_count "
                    "FROM iam.revoke_all_auth_sessions(:actor,:target,:reason,:correlation,:source)"
                ),
                {
                    "actor": actor_principal_id,
                    "target": target_principal_id,
                    "reason": reason,
                    "correlation": correlation_id,
                    "source": source,
                },
            )
            .mappings()
            .one()
        )
    except DBAPIError as error:
        raise LifecyclePersistenceError("lifecycle persistence unavailable") from error
    return RevokeAllResult(**row)


def disable_principal(
    connection: Connection,
    target_principal_id: UUID,
    expected_version: int,
    actor_principal_id: UUID,
    correlation_id: UUID,
    reason: str,
) -> str:
    """Aplica ACTIVE→DISABLED con epoch/revocación/audit atómicos."""
    _require_transaction(connection)
    try:
        return str(
            connection.execute(
                text("SELECT iam.disable_principal(:target,:version,:actor,:correlation,:reason)"),
                {
                    "target": target_principal_id,
                    "version": expected_version,
                    "actor": actor_principal_id,
                    "correlation": correlation_id,
                    "reason": reason,
                },
            ).scalar_one()
        )
    except DBAPIError as error:
        raise LifecyclePersistenceError("lifecycle persistence unavailable") from error


def require_credential_remediation(
    connection: Connection,
    target_principal_id: UUID,
    expected_principal_version: int,
    expected_credential_version: int,
    actor_principal_id: UUID,
    correlation_id: UUID,
    reason: str,
) -> str:
    """Activa remediación forzada e invalida toda sesión anterior."""
    _require_transaction(connection)
    try:
        return str(
            connection.execute(
                text(
                    "SELECT iam.require_credential_remediation(:target,:principal_version,"
                    ":credential_version,:actor,:correlation,:reason)"
                ),
                {
                    "target": target_principal_id,
                    "principal_version": expected_principal_version,
                    "credential_version": expected_credential_version,
                    "actor": actor_principal_id,
                    "correlation": correlation_id,
                    "reason": reason,
                },
            ).scalar_one()
        )
    except DBAPIError as error:
        raise LifecyclePersistenceError("lifecycle persistence unavailable") from error
