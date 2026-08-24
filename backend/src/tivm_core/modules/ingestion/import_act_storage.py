"""Custodia privada e idempotente del Acta PDF v2."""

from __future__ import annotations

import hashlib
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid5


class ImportActStorageError(RuntimeError):
    pass


class ImportActIntegrityError(ImportActStorageError):
    pass


@dataclass(frozen=True, slots=True)
class StoredImportAct:
    storage_reference: str
    sha256: bytes
    byte_size: int


class LocalImportActStorage:
    NAMESPACE = UUID("6c72af1c-b71c-5de6-ae2e-aca5ebbd983f")

    def __init__(self, artifact_root: Path) -> None:
        self.root = artifact_root.expanduser().resolve(strict=False) / "import-acts-v2"

    def _path(self, reference: str, tenant_id: UUID) -> Path:
        parts = reference.split("/")
        if len(parts) != 3 or parts[0] != "v2" or parts[1] != str(tenant_id):
            raise ImportActStorageError("invalid import act reference")
        try:
            opaque_id = UUID(parts[2])
        except ValueError as exc:
            raise ImportActStorageError("invalid import act reference") from exc
        return self.root / str(tenant_id) / f"{opaque_id}.pdf"

    def store_once(self, payload: bytes, *, tenant_id: UUID, batch_id: UUID) -> StoredImportAct:
        digest = hashlib.sha256(payload).digest()
        opaque_id = uuid5(self.NAMESPACE, f"v2:{tenant_id}:{batch_id}")
        reference = f"v2/{tenant_id}/{opaque_id}"
        tenant_dir = self.root / str(tenant_id)
        tenant_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        os.chmod(tenant_dir, 0o700)
        target = self._path(reference, tenant_id)
        if target.exists():
            existing = target.read_bytes()
            if existing != payload:
                raise ImportActIntegrityError("existing import act differs from final data")
            return StoredImportAct(reference, digest, len(payload))
        descriptor, raw_path = tempfile.mkstemp(prefix="act-", dir=tenant_dir)
        temporary = Path(raw_path)
        try:
            os.chmod(temporary, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, target)
            except FileExistsError:
                existing = target.read_bytes()
                if existing != payload:
                    raise ImportActIntegrityError(
                        "concurrent import act differs from final data"
                    ) from None
            os.chmod(target, 0o400)
        except OSError as exc:
            raise ImportActStorageError("import act storage unavailable") from exc
        finally:
            temporary.unlink(missing_ok=True)
        return StoredImportAct(reference, digest, len(payload))

    def read_verified(
        self,
        reference: str,
        *,
        tenant_id: UUID,
        expected_sha256: bytes,
        expected_byte_size: int,
    ) -> bytes:
        try:
            payload = self._path(reference, tenant_id).read_bytes()
        except OSError as exc:
            raise ImportActStorageError("import act storage unavailable") from exc
        if (
            len(payload) != expected_byte_size
            or hashlib.sha256(payload).digest() != expected_sha256
        ):
            raise ImportActIntegrityError("import act integrity verification failed")
        return payload

    def delete(self, reference: str, *, tenant_id: UUID) -> None:
        try:
            self._path(reference, tenant_id).unlink(missing_ok=True)
        except OSError as exc:
            raise ImportActStorageError("import act storage unavailable") from exc

    def remove_empty_tenant_directory(self, tenant_id: UUID) -> None:
        try:
            (self.root / str(tenant_id)).rmdir()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ImportActStorageError("import act storage unavailable") from exc
