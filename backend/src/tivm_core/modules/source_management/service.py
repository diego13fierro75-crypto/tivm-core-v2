"""Servicios internos mínimos del registro de fuentes, sin commit ni engine propios."""

import hashlib
import re
from dataclasses import dataclass
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.source_management.builtin import (
    GREENBONE_GVM_XML_CONTRACT_CODE,
    GREENBONE_GVM_XML_NAMESPACE,
    GREENBONE_GVM_XML_SOURCE_CODE,
    TIVM_JSON_CONTRACT_CODE,
    TIVM_JSON_NAMESPACE,
    TIVM_JSON_SOURCE_CODE,
)
from tivm_core.modules.source_management.models import (
    SourceContract,
    SourceContractStatus,
    SourceInstance,
    SourceInstanceStatus,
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


@dataclass(frozen=True, slots=True)
class SourceCatalogItem:
    source_system_id: UUID
    source_code: str
    source_display_name: str
    source_contract_id: UUID
    contract_code: str
    contract_version: int
    format_kind: str


def list_source_catalog(session: Session) -> tuple[SourceCatalogItem, ...]:
    _require_transaction(session)
    rows = session.execute(
        sa.select(SourceSystem, SourceContract)
        .join(SourceContract, SourceContract.source_system_id == SourceSystem.id)
        .where(
            SourceSystem.status == SourceSystemStatus.ACTIVE,
            SourceContract.status == SourceContractStatus.ACTIVE,
        )
        .order_by(SourceSystem.code, SourceContract.contract_code, SourceContract.contract_version)
    )
    return tuple(
        SourceCatalogItem(
            system.id,
            system.code,
            system.display_name,
            contract.id,
            contract.contract_code,
            contract.contract_version,
            contract.format_kind,
        )
        for system, contract in rows
    )


def list_source_instances(
    session: Session, access: TenantAccessContext
) -> tuple[tuple[SourceInstance, SourceSystem, SourceContract], ...]:
    _require_transaction(session)
    return tuple(
        session.execute(
            sa.select(SourceInstance, SourceSystem, SourceContract)
            .join(SourceSystem, SourceSystem.id == SourceInstance.source_system_id)
            .join(SourceContract, SourceContract.id == SourceInstance.source_contract_id)
            .where(SourceInstance.tenant_id == access.tenant_id)
            .order_by(SourceInstance.namespace, SourceInstance.id)
        )
    )


def set_source_instance_status(
    session: Session,
    access: TenantAccessContext,
    *,
    source_instance_id: UUID,
    status: SourceInstanceStatus,
    expected_version: int,
) -> tuple[SourceInstance, str]:
    _require_transaction(session)
    instance = session.scalar(
        sa.select(SourceInstance)
        .where(
            SourceInstance.tenant_id == access.tenant_id,
            SourceInstance.id == source_instance_id,
        )
        .with_for_update()
    )
    if instance is None:
        raise SourceCatalogUnavailable("source instance not found")
    if instance.version_no != expected_version:
        raise InvalidSourceInput("source instance version is stale")
    previous = str(instance.status)
    instance.status = status
    instance.version_no += 1
    instance.updated_at = sa.func.current_timestamp()
    session.flush()
    return instance, previous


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


def ensure_default_json_source_instance(
    session: Session, access: TenantAccessContext
) -> SourceInstance:
    """Garantiza la instancia builtin por tenant sin aceptar autoridad del archivo."""
    _require_transaction(session)
    catalog = session.execute(
        sa.select(SourceSystem.id, SourceContract.id)
        .join(SourceContract, SourceContract.source_system_id == SourceSystem.id)
        .where(
            SourceSystem.code == TIVM_JSON_SOURCE_CODE,
            SourceSystem.status == SourceSystemStatus.ACTIVE,
            SourceContract.contract_code == TIVM_JSON_CONTRACT_CODE,
            SourceContract.contract_version == 1,
            SourceContract.status == SourceContractStatus.ACTIVE,
        )
    ).one_or_none()
    if catalog is None:
        raise SourceCatalogUnavailable("JSON TIVM v1 catalog is unavailable")
    system_id, contract_id = catalog
    session.execute(
        pg_insert(SourceInstance)
        .values(
            tenant_id=access.tenant_id,
            source_system_id=system_id,
            source_contract_id=contract_id,
            namespace=TIVM_JSON_NAMESPACE,
            display_name="JSON TIVM v1",
            created_by_principal_id=access.principal_id,
        )
        .on_conflict_do_nothing(index_elements=[SourceInstance.tenant_id, SourceInstance.namespace])
    )
    instance = session.scalar(
        sa.select(SourceInstance).where(
            SourceInstance.tenant_id == access.tenant_id,
            SourceInstance.namespace == TIVM_JSON_NAMESPACE,
            SourceInstance.source_system_id == system_id,
            SourceInstance.source_contract_id == contract_id,
        )
    )
    if instance is None:
        raise SourceCatalogUnavailable("default source namespace conflicts with another source")
    return instance


def ensure_default_greenbone_source_instance(
    session: Session, access: TenantAccessContext
) -> SourceInstance:
    """Garantiza una instancia Greenbone estable y aislada por tenant para el MVP."""
    _require_transaction(session)
    catalog = session.execute(
        sa.select(SourceSystem.id, SourceContract.id)
        .join(SourceContract, SourceContract.source_system_id == SourceSystem.id)
        .where(
            SourceSystem.code == GREENBONE_GVM_XML_SOURCE_CODE,
            SourceSystem.status == SourceSystemStatus.ACTIVE,
            SourceContract.contract_code == GREENBONE_GVM_XML_CONTRACT_CODE,
            SourceContract.contract_version == 1,
            SourceContract.status == SourceContractStatus.ACTIVE,
        )
    ).one_or_none()
    if catalog is None:
        raise SourceCatalogUnavailable("Greenbone GVM XML v1 catalog is unavailable")
    system_id, contract_id = catalog
    session.execute(
        pg_insert(SourceInstance)
        .values(
            tenant_id=access.tenant_id,
            source_system_id=system_id,
            source_contract_id=contract_id,
            namespace=GREENBONE_GVM_XML_NAMESPACE,
            display_name="Greenbone GVM XML",
            created_by_principal_id=access.principal_id,
        )
        .on_conflict_do_nothing(index_elements=[SourceInstance.tenant_id, SourceInstance.namespace])
    )
    instance = session.scalar(
        sa.select(SourceInstance).where(
            SourceInstance.tenant_id == access.tenant_id,
            SourceInstance.namespace == GREENBONE_GVM_XML_NAMESPACE,
            SourceInstance.source_system_id == system_id,
            SourceInstance.source_contract_id == contract_id,
        )
    )
    if instance is None:
        raise SourceCatalogUnavailable("default Greenbone namespace conflicts with another source")
    return instance


def supports_default_source_instance(
    source_code: str, contract_code: str, contract_version: int
) -> bool:
    """Indica si un contrato activo permite derivar un default solo desde catálogo."""
    return bool(source_code and contract_code and contract_version >= 1)


def _catalog_default_namespace(source_code: str, contract_code: str, contract_version: int) -> str:
    raw = (
        f"{source_code.lower().replace('_', '-')}-"
        f"{contract_code.lower().replace('_', '-')}-v{contract_version}"
    )
    if len(raw) <= 64:
        return raw
    digest = hashlib.sha256(raw.encode("ascii")).hexdigest()[:12]
    return f"{raw[:51].rstrip('-')}-{digest}"


def ensure_default_source_instance(
    session: Session,
    access: TenantAccessContext,
    *,
    source_contract_id: UUID,
) -> SourceInstance:
    """Crea únicamente defaults derivados del catálogo, nunca del artifact."""
    _require_transaction(session)
    catalog = session.execute(
        sa.select(SourceSystem, SourceContract)
        .join(SourceContract, SourceContract.source_system_id == SourceSystem.id)
        .where(
            SourceContract.id == source_contract_id,
            SourceContract.status == SourceContractStatus.ACTIVE,
            SourceSystem.status == SourceSystemStatus.ACTIVE,
        )
    ).one_or_none()
    if catalog is None:
        raise SourceCatalogUnavailable("source catalog entry is not active")
    system, contract = catalog
    if (
        system.code == GREENBONE_GVM_XML_SOURCE_CODE
        and contract.contract_code == GREENBONE_GVM_XML_CONTRACT_CODE
        and contract.contract_version == 1
    ):
        return ensure_default_greenbone_source_instance(session, access)
    if (
        system.code == TIVM_JSON_SOURCE_CODE
        and contract.contract_code == TIVM_JSON_CONTRACT_CODE
        and contract.contract_version == 1
    ):
        return ensure_default_json_source_instance(session, access)
    namespace = _catalog_default_namespace(
        system.code, contract.contract_code, contract.contract_version
    )
    display_name = system.display_name
    session.execute(
        pg_insert(SourceInstance)
        .values(
            tenant_id=access.tenant_id,
            source_system_id=system.id,
            source_contract_id=contract.id,
            namespace=namespace,
            display_name=display_name,
            created_by_principal_id=access.principal_id,
        )
        .on_conflict_do_nothing(index_elements=[SourceInstance.tenant_id, SourceInstance.namespace])
    )
    instance = session.scalar(
        sa.select(SourceInstance).where(
            SourceInstance.tenant_id == access.tenant_id,
            SourceInstance.namespace == namespace,
            SourceInstance.source_system_id == system.id,
            SourceInstance.source_contract_id == contract.id,
        )
    )
    if instance is None:
        raise SourceCatalogUnavailable("default source namespace conflicts with another source")
    return instance
