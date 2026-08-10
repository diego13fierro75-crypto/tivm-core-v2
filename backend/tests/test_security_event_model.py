"""Modelo append-only y sin secretos de security_events."""

from tivm_core.modules.iam.security_event_models import (
    SecurityEvent,
    SecurityEventSource,
    SecurityEventType,
)


def test_security_event_fields_and_constraints_are_exact() -> None:
    columns = SecurityEvent.__table__.c
    assert set(columns.keys()) == {
        "event_id",
        "occurred_at",
        "event_type",
        "actor_principal_id",
        "target_principal_id",
        "target_session_id",
        "reason",
        "correlation_id",
        "source",
        "previous_security_epoch",
        "new_security_epoch",
        "previous_principal_version_no",
        "new_principal_version_no",
        "previous_credential_version_no",
        "new_credential_version_no",
        "previous_session_version_no",
        "new_session_version_no",
    }
    assert columns.reason.nullable is True
    assert columns.target_principal_id.nullable is False
    assert columns.correlation_id.nullable is False
    names = {constraint.name for constraint in SecurityEvent.__table__.constraints}
    assert "uq_security_events_target_correlation_type" in names
    assert "ck_security_events_reason" in names


def test_event_domains_are_closed() -> None:
    assert {item.value for item in SecurityEventType} == {
        "SESSION_ISSUED",
        "SESSION_LOGOUT",
        "SESSION_REVOKED",
        "SESSION_REVOKE_ALL",
        "PASSWORD_CHANGED",
        "CREDENTIAL_REMEDIATION_REQUIRED",
        "PRINCIPAL_DISABLED",
        "PRINCIPAL_REENABLED",
    }
    assert {item.value for item in SecurityEventSource} == {"HTTP", "SYSTEM", "MIGRATION"}


def test_model_contains_no_secret_material() -> None:
    names = set(SecurityEvent.__table__.c)
    assert not names.intersection(
        {
            "session_token",
            "session_token_digest",
            "csrf_token",
            "csrf_token_digest",
            "password_hash",
        }
    )
