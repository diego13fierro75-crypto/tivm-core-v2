"""Servicios internos mínimos del registro de fuentes, sin commit ni engine propios."""

import re
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.source_management.models import (
    SourceContract,
    SourceContractStatus,
    SourceInstance,
    SourceSystem,
    SourceSystemStatus,
)

_NAMESPACE = re.compile(r"[a-z][a-z0-9._:-]{0,63}", re.ASCII)


class SourceManagementError(RuntimeError):
    pass


class InvalidSourceInput(SourceManagementError):
    pass


class SourceCatalogUnavailable(SourceManagementError):
    pass


def _require_transaction(session: Session) -> None:
    if not session.in_transaction():
        raise RuntimeError("source management service requires an active transaction")


def normalize_source_namespace(value: str) -> str:
    normalized = value.strip().lower()
    if _NAMESPACE.fullmatch(normalized) is None:
        raise InvalidSourceInput("invalid source namespace")
    return normalized


def create_source_instance(
    session: Session,
    access: TenantAccessContext,
    *,
    source_system_id: UUID,
    source_contract_id: UUID,
    namespace: str,
    display_name: str,
) -> SourceInstance:
    """Crea una instancia tenant-aware contra un contrato global ACTIVE."""
    _require_transaction(session)
    display = display_name.strip()
    if not 1 <= len(display) <= 200:
        raise InvalidSourceInput("invalid source display name")
    normalized_namespace = normalize_source_namespace(namespace)
    system = session.scalar(
        sa.select(SourceSystem).where(
            SourceSystem.id == source_system_id,
            SourceSystem.status == SourceSystemStatus.ACTIVE,
        )
    )
    contract = session.scalar(
        sa.select(SourceContract).where(
            SourceContract.id == source_contract_id,
            SourceContract.source_system_id == source_system_id,
            SourceContract.status == SourceContractStatus.ACTIVE,
        )
    )
    if system is None or contract is None:
        raise SourceCatalogUnavailable("source catalog entry is not active")
    instance = SourceInstance(
        tenant_id=access.tenant_id,
        source_system_id=system.id,
        source_contract_id=contract.id,
        namespace=normalized_namespace,
        display_name=display,
        created_by_principal_id=access.principal_id,
    )
    session.add(instance)
    session.flush()
    return instance
