"""Storage local privado de artifacts; no usa filename como ruta."""

import hashlib
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
from uuid import UUID, uuid4


class ArtifactStorageError(RuntimeError):
    pass


class ArtifactTooLarge(ArtifactStorageError):
    pass


class UnsupportedArtifactType(ArtifactStorageError):
    pass


class ArtifactIntegrityError(ArtifactStorageError):
    pass


@dataclass(frozen=True)
class StagedArtifact:
    temporary_path: Path
    byte_size: int
    sha256: bytes
    detected_media_type: str


@dataclass(frozen=True)
class StoredArtifact:
    storage_reference: str
    byte_size: int
    sha256: bytes
    detected_media_type: str


class LocalArtifactStorage:
    CHUNK_SIZE = 64 * 1024
    JSON_MEDIA_TYPES = frozenset({"application/json", "application/tivm+json"})
    XML_MEDIA_TYPES = frozenset({"application/xml", "text/xml", "application/gvm+xml"})
    REJECTED_SUFFIXES = frozenset({".csv", ".xlsx", ".xls"})

    def __init__(self, root: Path, *, maximum_bytes: int) -> None:
        self.root = root.expanduser().resolve(strict=False)
        self.maximum_bytes = maximum_bytes

    def _prepare_root(self) -> Path:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        incoming = self.root / ".incoming"
        incoming.mkdir(mode=0o700, exist_ok=True)
        os.chmod(incoming, 0o700)
        return incoming

    @staticmethod
    def _detect_media_type(prefix: bytes) -> str:
        stripped = prefix.lstrip()
        if stripped.startswith((b"{", b"[")):
            return "application/json"
        if stripped.startswith(b"<"):
            return "application/xml"
        if stripped.startswith(b"PK\x03\x04"):
            return "application/zip"
        return "application/octet-stream"

    def stage(
        self,
        stream: BinaryIO,
        *,
        declared_media_type: str | None,
        original_filename: str,
        format_kind: str | None = "JSON",
    ) -> StagedArtifact:
        media_type = (declared_media_type or "").split(";", maxsplit=1)[0].strip().lower()
        suffix = Path(original_filename.replace("\\", "/")).suffix.lower()
        expected = format_kind.strip().upper() if format_kind is not None else None
        if expected is not None:
            allowed_media = self.JSON_MEDIA_TYPES if expected == "JSON" else self.XML_MEDIA_TYPES
            if expected not in {"JSON", "XML"} or media_type not in allowed_media:
                raise UnsupportedArtifactType("artifact media type does not match source contract")
            if suffix in self.REJECTED_SUFFIXES or (expected == "JSON" and suffix == ".xml"):
                raise UnsupportedArtifactType("artifact filename conflicts with source contract")
        incoming = self._prepare_root()
        descriptor, raw_path = tempfile.mkstemp(prefix="artifact-", dir=incoming)
        path = Path(raw_path)
        digest = hashlib.sha256()
        size = 0
        prefix = bytearray()
        try:
            os.chmod(path, 0o600)
            with os.fdopen(descriptor, "wb") as target:
                while chunk := stream.read(self.CHUNK_SIZE):
                    size += len(chunk)
                    if size > self.maximum_bytes:
                        raise ArtifactTooLarge("artifact exceeds configured limit")
                    if len(prefix) < 4096:
                        prefix.extend(chunk[: 4096 - len(prefix)])
                    digest.update(chunk)
                    target.write(chunk)
                target.flush()
                os.fsync(target.fileno())
            detected = self._detect_media_type(bytes(prefix))
            if expected is not None:
                expected_detected = "application/json" if expected == "JSON" else "application/xml"
                if detected != expected_detected:
                    raise UnsupportedArtifactType("artifact content does not match source contract")
            return StagedArtifact(path, size, digest.digest(), detected)
        except ArtifactStorageError:
            path.unlink(missing_ok=True)
            raise
        except OSError as exc:
            path.unlink(missing_ok=True)
            raise ArtifactStorageError("artifact storage unavailable") from exc

    def read(self, staged: StagedArtifact) -> bytes:
        return staged.temporary_path.read_bytes()

    def read_reference(self, storage_reference: str) -> bytes:
        try:
            return self.path_for_reference(storage_reference).read_bytes()
        except OSError as exc:
            raise ArtifactStorageError("artifact storage unavailable") from exc

    def read_verified(
        self,
        storage_reference: str,
        *,
        tenant_id: UUID,
        expected_sha256: bytes,
        expected_byte_size: int,
    ) -> bytes:
        if not storage_reference.startswith(f"{tenant_id}/"):
            raise ArtifactStorageError("artifact storage unavailable")
        payload = self.read_reference(storage_reference)
        digest_mismatch = hashlib.sha256(payload).digest() != expected_sha256
        if len(payload) != expected_byte_size or digest_mismatch:
            raise ArtifactIntegrityError("artifact integrity verification failed")
        return payload

    def path_for_reference(self, storage_reference: str) -> Path:
        parts = storage_reference.split("/")
        if len(parts) != 2:
            raise ArtifactStorageError("invalid storage reference")
        try:
            tenant_id, artifact_id = (UUID(part) for part in parts)
        except ValueError as exc:
            raise ArtifactStorageError("invalid storage reference") from exc
        path = self.root / str(tenant_id) / f"{artifact_id}.artifact"
        if not path.is_file():
            raise ArtifactStorageError("artifact storage unavailable")
        return path

    def finalize(self, staged: StagedArtifact, *, tenant_id: UUID) -> StoredArtifact:
        tenant_dir = self.root / str(tenant_id)
        tenant_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(tenant_dir, 0o700)
        opaque_id = uuid4()
        target = tenant_dir / f"{opaque_id}.artifact"
        os.replace(staged.temporary_path, target)
        os.chmod(target, 0o400)
        return StoredArtifact(
            f"{tenant_id}/{opaque_id}",
            staged.byte_size,
            staged.sha256,
            staged.detected_media_type,
        )

    def discard(self, staged: StagedArtifact) -> None:
        staged.temporary_path.unlink(missing_ok=True)

    def delete(self, storage_reference: str) -> None:
        parts = storage_reference.split("/")
        if len(parts) != 2:
            raise ArtifactStorageError("invalid storage reference")
        try:
            tenant_id, artifact_id = (UUID(part) for part in parts)
        except ValueError as exc:
            raise ArtifactStorageError("invalid storage reference") from exc
        target = self.root / str(tenant_id) / f"{artifact_id}.artifact"
        target.unlink(missing_ok=True)

    def delete_for_tenant(self, storage_reference: str, *, tenant_id: UUID) -> None:
        if not storage_reference.startswith(f"{tenant_id}/"):
            raise ArtifactStorageError("artifact storage unavailable")
        self.delete(storage_reference)

    def remove_empty_tenant_directory(self, tenant_id: UUID) -> None:
        try:
            (self.root / str(tenant_id)).rmdir()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ArtifactStorageError("artifact storage unavailable") from exc
