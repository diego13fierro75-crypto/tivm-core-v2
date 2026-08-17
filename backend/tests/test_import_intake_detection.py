"""Pruebas focalizadas de detección y custodia de FASE 1."""

from __future__ import annotations

import io
import os
import stat
import zipfile
from uuid import uuid4

import pytest

from tivm_core.modules.ingestion.artifact_detection import (
    ArtifactDetectionError,
    detect_artifact,
)
from tivm_core.modules.ingestion.storage import (
    ArtifactIntegrityError,
    LocalArtifactStorage,
)


def test_known_json_is_detected_from_content_and_filename_mismatch_is_warning(tmp_path) -> None:
    artifact = tmp_path / "report.xml"
    artifact.write_text('{"format":"TIVM_JSON","version":1,"records":[]}', encoding="utf-8")

    result = detect_artifact(artifact, artifact.name)

    assert result.format_kind == "JSON"
    assert result.outcome == "KNOWN_CONTRACT"
    assert result.profile_key == "TIVM_JSON"
    assert result.warnings == ("FILENAME_FORMAT_MISMATCH",)


def test_generic_csv_is_accepted_only_for_future_profiling(tmp_path) -> None:
    artifact = tmp_path / "unknown.data"
    artifact.write_text("host;port\nexample.test;443\n", encoding="utf-8")

    result = detect_artifact(artifact, artifact.name)

    assert result.format_kind == "CSV"
    assert result.outcome == "PROFILING_ONLY"
    assert result.warnings == ("FILENAME_FORMAT_MISMATCH",)


def test_xlsx_container_is_validated_without_openpyxl(tmp_path) -> None:
    artifact = tmp_path / "report.xlsx"
    with zipfile.ZipFile(artifact, "w") as workbook:
        workbook.writestr(
            "[Content_Types].xml",
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        )
        workbook.writestr(
            "xl/workbook.xml",
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>',
        )

    result = detect_artifact(artifact, artifact.name)

    assert result.format_kind == "XLSX"
    assert result.outcome == "PROFILING_ONLY"


def test_xlsx_unsafe_entries_are_quarantined(tmp_path) -> None:
    artifact = tmp_path / "unsafe.xlsx"
    symlink = zipfile.ZipInfo("xl/external-link")
    symlink.create_system = 3
    symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(artifact, "w") as workbook:
        workbook.writestr(
            "[Content_Types].xml",
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        )
        workbook.writestr(
            "xl/workbook.xml",
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>',
        )
        workbook.writestr(symlink, "target")

    result = detect_artifact(artifact, artifact.name)

    assert result.outcome == "QUARANTINED"
    assert result.quarantine_reason == "XLSX_UNSAFE_ENTRY"


def test_xls_and_executable_are_rejected_with_safe_codes(tmp_path) -> None:
    xls = tmp_path / "report.xls"
    xls.write_bytes(bytes.fromhex("D0CF11E0A1B11AE1") + b"legacy")
    executable = tmp_path / "payload.csv"
    executable.write_bytes(b"MZ" + b"\x00" * 32)

    with pytest.raises(ArtifactDetectionError, match="not enabled") as xls_error:
        detect_artifact(xls, xls.name)
    with pytest.raises(ArtifactDetectionError, match="Executable") as executable_error:
        detect_artifact(executable, executable.name)

    assert xls_error.value.code == "XLS_SUPPORT_NOT_ENABLED"
    assert executable_error.value.code == "DANGEROUS_BINARY_NOT_ALLOWED"


def test_unsafe_xml_is_preserved_as_quarantine_candidate(tmp_path) -> None:
    artifact = tmp_path / "report.xml"
    artifact.write_text('<!DOCTYPE report [<!ENTITY x "unsafe">]><report>&x;</report>')

    result = detect_artifact(artifact, artifact.name)

    assert result.format_kind == "XML"
    assert result.outcome == "QUARANTINED"
    assert result.quarantine_reason == "UNSAFE_XML_CONSTRUCT"


def test_private_storage_rechecks_hash_before_delivery(tmp_path) -> None:
    payload = b'{"format":"TIVM_JSON","version":1,"records":[]}'
    storage = LocalArtifactStorage(tmp_path / "private", maximum_bytes=len(payload) + 1)
    staged = storage.stage(
        io.BytesIO(payload),
        declared_media_type="application/octet-stream",
        original_filename="report.json",
        format_kind=None,
    )
    tenant_id = uuid4()
    stored = storage.finalize(staged, tenant_id=tenant_id)
    path = storage.path_for_reference(stored.storage_reference)

    assert os.stat(path).st_mode & 0o777 == 0o400
    assert (
        storage.read_verified(
            stored.storage_reference,
            tenant_id=tenant_id,
            expected_sha256=stored.sha256,
            expected_byte_size=stored.byte_size,
        )
        == payload
    )

    os.chmod(path, 0o600)
    path.write_bytes(payload + b"tampered")
    with pytest.raises(ArtifactIntegrityError):
        storage.read_verified(
            stored.storage_reference,
            tenant_id=tenant_id,
            expected_sha256=stored.sha256,
            expected_byte_size=stored.byte_size,
        )
