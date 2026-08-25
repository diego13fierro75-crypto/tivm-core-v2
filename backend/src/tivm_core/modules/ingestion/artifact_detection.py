"""Detección inicial determinista y segura de artifacts de importación."""

from __future__ import annotations

import csv
import json
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from uuid import UUID
from xml.etree import ElementTree as ET

from tivm_core.modules.ingestion.greenbone_gvm_xml import GreenboneXmlError, reject_unsafe_xml
from tivm_core.modules.ingestion.persistent_pentest_occurrence_csv import (
    detect_persistent_pentest_csv_encoding,
)
from tivm_core.modules.ingestion.tenable_nessus_csv import detect_tenable_csv_encoding
from tivm_core.modules.source_management.builtin import (
    GREENBONE_GVM_XML_SOURCE_CODE,
    GREENBONE_GVM_XML_SOURCE_CONTRACT_ID,
    PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_CODE,
    PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_CONTRACT_ID,
    TENABLE_NESSUS_CSV_SOURCE_CODE,
    TENABLE_NESSUS_CSV_SOURCE_CONTRACT_ID,
    TIVM_JSON_SOURCE_CODE,
    TIVM_JSON_SOURCE_CONTRACT_ID,
)

DETECTOR_KEY = "tivm-import-intake"
DETECTOR_VERSION = "1.0.0"
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_ZIP_ENTRIES = 10_000
MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_ZIP_COMPRESSION_RATIO = 200
MAX_XLSX_METADATA_BYTES = 2 * 1024 * 1024

_OLE_SIGNATURE = bytes.fromhex("D0CF11E0A1B11AE1")
_DANGEROUS_PREFIXES = (
    b"MZ",
    b"\x7fELF",
    b"\xca\xfe\xba\xbe",
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
)
_ARCHIVE_PREFIXES = (b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c", b"\x1f\x8b")
_FORMAT_SUFFIXES = {
    "JSON": frozenset({".json"}),
    "XML": frozenset({".xml"}),
    "CSV": frozenset({".csv", ".tsv"}),
    "XLSX": frozenset({".xlsx"}),
}


class ArtifactDetectionError(RuntimeError):
    def __init__(self, code: str, safe_message: str) -> None:
        super().__init__(safe_message)
        self.code = code
        self.safe_message = safe_message


@dataclass(frozen=True)
class DetectionResult:
    format_kind: str
    detected_media_type: str
    outcome: str
    profile_key: str | None = None
    profile_version: str | None = None
    source_contract_id: UUID | None = None
    quarantine_reason: str | None = None
    warnings: tuple[str, ...] = ()


def _with_filename_warning(result: DetectionResult, original_filename: str) -> DetectionResult:
    suffix = Path(original_filename.replace("\\", "/")).suffix.lower()
    expected = _FORMAT_SUFFIXES[result.format_kind]
    if not suffix or suffix in expected:
        return result
    return DetectionResult(
        format_kind=result.format_kind,
        detected_media_type=result.detected_media_type,
        outcome=result.outcome,
        profile_key=result.profile_key,
        profile_version=result.profile_version,
        source_contract_id=result.source_contract_id,
        quarantine_reason=result.quarantine_reason,
        warnings=(*result.warnings, "FILENAME_FORMAT_MISMATCH"),
    )


def _validate_json_shape(value: object) -> None:
    nodes = 0

    def visit(item: object, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if depth > MAX_JSON_DEPTH or nodes > MAX_JSON_NODES:
            raise ArtifactDetectionError(
                "JSON_STRUCTURE_LIMIT_EXCEEDED",
                "JSON structure exceeds safe intake limits.",
            )
        if isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str):
                    raise ArtifactDetectionError("INVALID_JSON", "JSON object keys must be text.")
                visit(child, depth + 1)
        elif isinstance(item, list):
            for child in item:
                visit(child, depth + 1)

    visit(value, 0)


def _detect_json(path: Path) -> DetectionResult:
    try:
        decoded = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return DetectionResult(
            "JSON",
            "application/json",
            "QUARANTINED",
            quarantine_reason="MALFORMED_JSON",
        )
    _validate_json_shape(decoded)
    if isinstance(decoded, dict) and decoded.get("format") == "TIVM_JSON":
        if decoded.get("version") != 1:
            return DetectionResult(
                "JSON",
                "application/json",
                "QUARANTINED",
                profile_key=TIVM_JSON_SOURCE_CODE,
                profile_version=str(decoded.get("version", "UNKNOWN"))[:64],
                quarantine_reason="UNSUPPORTED_JSON_CONTRACT",
            )
        return DetectionResult(
            "JSON",
            "application/json",
            "KNOWN_CONTRACT",
            profile_key=TIVM_JSON_SOURCE_CODE,
            profile_version="1",
            source_contract_id=TIVM_JSON_SOURCE_CONTRACT_ID,
        )
    return DetectionResult("JSON", "application/json", "PROFILING_ONLY")


def _local_name(tag: str) -> str:
    return tag.rsplit("}", maxsplit=1)[-1]


def _detect_xml(path: Path) -> DetectionResult:
    try:
        reject_unsafe_xml(path)
    except GreenboneXmlError as exc:
        return DetectionResult(
            "XML",
            "application/xml",
            "QUARANTINED",
            quarantine_reason=exc.code,
        )
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return DetectionResult(
            "XML",
            "application/xml",
            "QUARANTINED",
            quarantine_reason="MALFORMED_XML",
        )
    root_name = _local_name(root.tag)
    names = {_local_name(element.tag) for element in root.iter()}
    greenbone = (
        root_name in {"get_reports_response", "report"}
        and {
            "report_format",
            "results",
            "result",
        }
        <= names
    )
    if greenbone:
        return DetectionResult(
            "XML",
            "application/xml",
            "KNOWN_CONTRACT",
            profile_key=GREENBONE_GVM_XML_SOURCE_CODE,
            profile_version="1",
            source_contract_id=GREENBONE_GVM_XML_SOURCE_CONTRACT_ID,
        )
    return DetectionResult("XML", "application/xml", "PROFILING_ONLY")


def _safe_zip_member(name: str) -> bool:
    path = PurePosixPath(name.replace("\\", "/"))
    return not path.is_absolute() and ".." not in path.parts


def _detect_xlsx(path: Path) -> DetectionResult:
    try:
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ZIP_ENTRIES:
                raise ArtifactDetectionError(
                    "XLSX_ENTRY_LIMIT_EXCEEDED",
                    "Spreadsheet container exceeds safe entry limits.",
                )
            names = {entry.filename for entry in entries}
            if len(names) != len(entries):
                return DetectionResult(
                    "XLSX",
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    "QUARANTINED",
                    quarantine_reason="XLSX_DUPLICATE_ENTRY",
                )
            if "[Content_Types].xml" not in names or "xl/workbook.xml" not in names:
                raise ArtifactDetectionError(
                    "ARBITRARY_ZIP_NOT_ALLOWED", "ZIP archives are not accepted for import."
                )
            total = 0
            for entry in entries:
                if not _safe_zip_member(entry.filename):
                    return DetectionResult(
                        "XLSX",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        "QUARANTINED",
                        quarantine_reason="XLSX_UNSAFE_PATH",
                    )
                if stat.S_ISLNK(entry.external_attr >> 16):
                    return DetectionResult(
                        "XLSX",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        "QUARANTINED",
                        quarantine_reason="XLSX_UNSAFE_ENTRY",
                    )
                if entry.flag_bits & 0x1:
                    return DetectionResult(
                        "XLSX",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        "QUARANTINED",
                        quarantine_reason="ENCRYPTED_SPREADSHEET_NOT_ALLOWED",
                    )
                total += entry.file_size
                if total > MAX_ZIP_UNCOMPRESSED_BYTES or (
                    entry.compress_size > 0
                    and entry.file_size / entry.compress_size > MAX_ZIP_COMPRESSION_RATIO
                ):
                    return DetectionResult(
                        "XLSX",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        "QUARANTINED",
                        quarantine_reason="XLSX_EXPANSION_LIMIT_EXCEEDED",
                    )
            lowered = {name.lower() for name in names}
            if "xl/vbaproject.bin" in lowered:
                return DetectionResult(
                    "XLSX",
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    "QUARANTINED",
                    quarantine_reason="MACROS_NOT_ALLOWED",
                )
            if archive.testzip() is not None:
                return DetectionResult(
                    "XLSX",
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    "QUARANTINED",
                    quarantine_reason="XLSX_CONTAINER_INTEGRITY_FAILED",
                )
            metadata = archive.read("[Content_Types].xml")
            if len(metadata) > MAX_XLSX_METADATA_BYTES or b"macroenabled" in metadata.lower():
                return DetectionResult(
                    "XLSX",
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    "QUARANTINED",
                    quarantine_reason="MACROS_NOT_ALLOWED",
                )
    except ArtifactDetectionError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError):
        raise ArtifactDetectionError(
            "INVALID_XLSX_CONTAINER", "Spreadsheet container is not valid."
        ) from None
    return DetectionResult(
        "XLSX",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "PROFILING_ONLY",
    )


def _detect_csv(path: Path) -> DetectionResult | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    persistent_encoding = detect_persistent_pentest_csv_encoding(raw)
    if persistent_encoding is not None:
        return DetectionResult(
            "CSV",
            "text/csv",
            "KNOWN_CONTRACT",
            profile_key=PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_CODE,
            profile_version="1",
            source_contract_id=PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_CONTRACT_ID,
            warnings=(f"CSV_ENCODING_{persistent_encoding}",),
        )
    tenable_encoding = detect_tenable_csv_encoding(raw)
    if tenable_encoding is not None:
        return DetectionResult(
            "CSV",
            "text/csv",
            "KNOWN_CONTRACT",
            profile_key=TENABLE_NESSUS_CSV_SOURCE_CODE,
            profile_version="1",
            source_contract_id=TENABLE_NESSUS_CSV_SOURCE_CONTRACT_ID,
            warnings=(f"CSV_ENCODING_{tenable_encoding}",),
        )
    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    if not content or "\x00" in content:
        return None
    sample = content[:65536]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        rows = list(csv.reader(sample.splitlines(), dialect=dialect))[:20]
    except csv.Error:
        return None
    widths = [len(row) for row in rows if any(cell.strip() for cell in row)]
    if len(widths) < 2 or min(widths) < 2 or len(set(widths)) != 1:
        return None
    return DetectionResult("CSV", "text/csv", "PROFILING_ONLY")


def detect_artifact(path: Path, original_filename: str) -> DetectionResult:
    try:
        with path.open("rb") as stream:
            prefix = stream.read(4096)
    except OSError as exc:
        raise ArtifactDetectionError(
            "ARTIFACT_READ_FAILED", "Artifact could not be inspected."
        ) from exc
    if not prefix:
        raise ArtifactDetectionError("EMPTY_ARTIFACT", "Empty artifacts are not accepted.")
    stripped = prefix.lstrip()
    if prefix.startswith(_OLE_SIGNATURE):
        raise ArtifactDetectionError(
            "XLS_SUPPORT_NOT_ENABLED", "Legacy or encrypted spreadsheets are not enabled."
        )
    if any(prefix.startswith(marker) for marker in _DANGEROUS_PREFIXES):
        raise ArtifactDetectionError(
            "DANGEROUS_BINARY_NOT_ALLOWED", "Executable files are not accepted."
        )
    if prefix.startswith(b"%PDF"):
        raise ArtifactDetectionError("PDF_NOT_ALLOWED", "PDF files are not accepted for import.")
    if any(prefix.startswith(marker) for marker in _ARCHIVE_PREFIXES):
        raise ArtifactDetectionError("ARCHIVE_NOT_ALLOWED", "Archive files are not accepted.")
    if prefix.startswith(b"PK\x03\x04"):
        result = _detect_xlsx(path)
    elif stripped.startswith((b"{", b"[")):
        result = _detect_json(path)
    elif stripped.startswith(b"<"):
        result = _detect_xml(path)
    else:
        csv_result = _detect_csv(path)
        if csv_result is None:
            raise ArtifactDetectionError(
                "UNSUPPORTED_OR_UNKNOWN_CONTENT", "Artifact content is not supported."
            )
        result = csv_result
    return _with_filename_warning(result, original_filename)
