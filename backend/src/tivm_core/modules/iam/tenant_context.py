"""Contexto tenant transaccional para políticas PostgreSQL RLS."""

from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.engine import Connection

SET_TENANT_CONTEXT = sa.text("SELECT set_config('app.tenant_id', :tenant_id, true)")
GET_TENANT_CONTEXT = sa.text("SELECT iam.current_tenant_id()")


def set_tenant_context(connection: Connection, tenant_id: UUID | str) -> UUID:
    """Establece un UUID tenant solamente durante la transacción activa."""
    try:
        validated_tenant_id = UUID(str(tenant_id))
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("tenant_id must be a valid UUID") from exc

    if not connection.in_transaction():
        raise RuntimeError("tenant context requires an active transaction")

    connection.execute(SET_TENANT_CONTEXT, {"tenant_id": str(validated_tenant_id)})
    return validated_tenant_id


def get_tenant_context(connection: Connection) -> UUID | None:
    """Consulta el contexto actual únicamente para diagnóstico interno."""
    value = connection.scalar(GET_TENANT_CONTEXT)
    return value if value is None or isinstance(value, UUID) else UUID(str(value))
