"""Coordinación exacta del cleanup privado posterior al borrado SQL tenant."""

from pathlib import Path

from tivm_core.modules.iam.tenant_access import TenantDeletionResult
from tivm_core.modules.ingestion.import_act_storage import LocalImportActStorage
from tivm_core.modules.ingestion.storage import LocalArtifactStorage


def delete_private_tenant_objects(
    result: TenantDeletionResult,
    *,
    artifact_storage_root: Path,
    maximum_artifact_bytes: int,
) -> None:
    artifact_storage = LocalArtifactStorage(
        artifact_storage_root,
        maximum_bytes=maximum_artifact_bytes,
    )
    act_storage = LocalImportActStorage(artifact_storage_root)
    for reference in result.artifact_references:
        artifact_storage.delete_for_tenant(reference, tenant_id=result.tenant_id)
    for reference in result.import_act_references:
        act_storage.delete(reference, tenant_id=result.tenant_id)
    artifact_storage.remove_empty_tenant_directory(result.tenant_id)
    act_storage.remove_empty_tenant_directory(result.tenant_id)
