"""Identidades estables del catálogo de fuentes builtin."""

import hashlib
import json
from uuid import UUID

TIVM_JSON_SOURCE_SYSTEM_ID = UUID("54d1a9b7-5cbe-58a7-9021-1578d842a4b9")
TIVM_JSON_SOURCE_CONTRACT_ID = UUID("f805e72e-3b0d-5200-9dfa-e62070ccc5d6")
TIVM_JSON_MAPPING_VERSION_ID = UUID("4777c305-b4bb-5096-833e-5d621d3e2895")
TIVM_JSON_SOURCE_CODE = "TIVM_JSON"
TIVM_JSON_CONTRACT_CODE = "TIVM_JSON"
TIVM_JSON_NAMESPACE = "tivm-json-v1"
TIVM_JSON_PARSER_KEY = "tivm-json"
TIVM_JSON_PARSER_VERSION = "1.0.0"
TIVM_JSON_SCHEMA_VERSION = 1
TIVM_JSON_MAPPING_VERSION = 1
TIVM_JSON_CONTRACT_DESCRIPTOR: dict[str, object] = {
    "contract_code": TIVM_JSON_CONTRACT_CODE,
    "contract_version": 1,
    "format_kind": "JSON",
    "normalized_schema_version": TIVM_JSON_SCHEMA_VERSION,
    "parser_key": TIVM_JSON_PARSER_KEY,
    "parser_version": TIVM_JSON_PARSER_VERSION,
}
TIVM_JSON_MAPPING_DESCRIPTOR: dict[str, object] = {
    "format": TIVM_JSON_SOURCE_CODE,
    "parser_key": TIVM_JSON_PARSER_KEY,
    "contract_version": 1,
    "normalized_schema_version": TIVM_JSON_SCHEMA_VERSION,
}
TIVM_JSON_CONTRACT_DESCRIPTOR_SHA256 = bytes.fromhex(
    "1cd0aea18b51616c30a73721fc7441d5a851b73308a1979bbb7fb83ba3bd7b26"
)
TIVM_JSON_MAPPING_DESCRIPTOR_SHA256 = bytes.fromhex(
    "2c67286bd2d1fc327058b131ec99ec804a6fe94952f1455f9e3dc3a036f1f3ef"
)

GREENBONE_GVM_XML_SOURCE_SYSTEM_ID = UUID("af6f4873-cdd7-5fa5-a7db-f304636a625c")
GREENBONE_GVM_XML_SOURCE_CONTRACT_ID = UUID("9c52aa72-ccf6-587f-954f-5623962231f7")
GREENBONE_GVM_XML_MAPPING_VERSION_ID = UUID("11fc2261-5313-5ed0-b842-4e97bb9f22c6")
GREENBONE_GVM_XML_SOURCE_CODE = "GREENBONE_GVM_XML"
GREENBONE_GVM_XML_CONTRACT_CODE = "GREENBONE_GVM_XML"
GREENBONE_GVM_XML_NAMESPACE = "greenbone-gvm-default"
GREENBONE_GVM_XML_PARSER_KEY = "greenbone-gvm-xml"
GREENBONE_GVM_XML_PARSER_VERSION = "1.0.0"
GREENBONE_GVM_XML_SCHEMA_VERSION = 2
GREENBONE_GVM_XML_MAPPING_VERSION = 1
GREENBONE_GVM_XML_CONTRACT_DESCRIPTOR: dict[str, object] = {
    "contract_code": GREENBONE_GVM_XML_CONTRACT_CODE,
    "contract_version": 1,
    "format_kind": "XML",
    "normalized_schema_version": GREENBONE_GVM_XML_SCHEMA_VERSION,
    "parser_key": GREENBONE_GVM_XML_PARSER_KEY,
    "parser_version": GREENBONE_GVM_XML_PARSER_VERSION,
    "supported_gmp_major_versions": [22],
    "validated_gmp_versions": ["22.7"],
    "result_path": "/report/report/results/result",
    "supports_strong_source_asset_id": True,
}
GREENBONE_GVM_XML_MAPPING_DESCRIPTOR: dict[str, object] = {
    "format": GREENBONE_GVM_XML_SOURCE_CODE,
    "parser_key": GREENBONE_GVM_XML_PARSER_KEY,
    "contract_version": 1,
    "mapping_version": GREENBONE_GVM_XML_MAPPING_VERSION,
    "normalized_schema_version": GREENBONE_GVM_XML_SCHEMA_VERSION,
    "plugin_namespace": "GREENBONE_NVT",
}
GREENBONE_GVM_XML_CONTRACT_DESCRIPTOR_SHA256 = bytes.fromhex(
    "f06f3df27191cddffb5616c0cd4721e3e39b94fe01373f9ede522505687d9e71"
)
GREENBONE_GVM_XML_MAPPING_DESCRIPTOR_SHA256 = bytes.fromhex(
    "00f415dcd1fdabaa8b63ef98780044ebc7cc2b1806cfc43beafb2ec881e8aa10"
)


TENABLE_NESSUS_CSV_SOURCE_SYSTEM_ID = UUID("1c7bcfd4-2f87-5996-b31a-1cc2cb366681")
TENABLE_NESSUS_CSV_SOURCE_CONTRACT_ID = UUID("eb3a10a3-f2e8-55b7-8f2f-07c2be48a181")
TENABLE_NESSUS_CSV_MAPPING_VERSION_ID = UUID("61715eb8-2c8e-5c3c-960c-166489005ff4")
TENABLE_NESSUS_CSV_SOURCE_CODE = "TENABLE_NESSUS_CSV"
TENABLE_NESSUS_CSV_CONTRACT_CODE = "TENABLE_NESSUS_CSV"
TENABLE_NESSUS_CSV_PARSER_KEY = "tenable-nessus-csv"
TENABLE_NESSUS_CSV_PARSER_VERSION = "1.0.0"
TENABLE_NESSUS_CSV_SCHEMA_VERSION = 2
TENABLE_NESSUS_CSV_MAPPING_VERSION = 1
TENABLE_NESSUS_CSV_CONTRACT_DESCRIPTOR: dict[str, object] = {
    "contract_code": TENABLE_NESSUS_CSV_CONTRACT_CODE,
    "contract_version": 1,
    "format_kind": "CSV",
    "normalized_schema_version": TENABLE_NESSUS_CSV_SCHEMA_VERSION,
    "parser_key": TENABLE_NESSUS_CSV_PARSER_KEY,
    "parser_version": TENABLE_NESSUS_CSV_PARSER_VERSION,
    "supports_strong_source_asset_id": True,
    "signature": "TENABLE_NESSUS_CSV_COLUMNS_V1",
    "supported_encodings": ["UTF-8", "UTF-8-SIG", "WINDOWS-1252"],
}
TENABLE_NESSUS_CSV_MAPPING_DESCRIPTOR: dict[str, object] = {
    "format": TENABLE_NESSUS_CSV_SOURCE_CODE,
    "parser_key": TENABLE_NESSUS_CSV_PARSER_KEY,
    "contract_version": 1,
    "mapping_version": TENABLE_NESSUS_CSV_MAPPING_VERSION,
    "normalized_schema_version": TENABLE_NESSUS_CSV_SCHEMA_VERSION,
    "plugin_namespace": "TENABLE_NESSUS_PLUGIN",
    "historical_identity_policy": "TENABLE_PLUGIN_CVE_PORT_V1",
    "evidence_aggregation": "WITHIN_FINDING",
}


def _descriptor_sha256(value: dict[str, object]) -> bytes:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
    ).digest()


TENABLE_NESSUS_CSV_CONTRACT_DESCRIPTOR_SHA256 = _descriptor_sha256(
    TENABLE_NESSUS_CSV_CONTRACT_DESCRIPTOR
)
TENABLE_NESSUS_CSV_MAPPING_DESCRIPTOR_SHA256 = _descriptor_sha256(
    TENABLE_NESSUS_CSV_MAPPING_DESCRIPTOR
)


PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_SYSTEM_ID = UUID("c8ac0b19-a48f-5b98-81fd-122a26fdcf27")
PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_CONTRACT_ID = UUID("b5b3a4c8-d5ff-5cef-a986-b46cba329bf8")
PERSISTENT_PENTEST_OCCURRENCE_CSV_MAPPING_VERSION_ID = UUID("fffdd3f7-6d29-5039-9c37-38c6716b4f24")
PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_CODE = "PERSISTENT_PENTEST_OCCURRENCE_CSV"
PERSISTENT_PENTEST_OCCURRENCE_CSV_CONTRACT_CODE = "PERSISTENT_PENTEST_OCCURRENCE_CSV"
PERSISTENT_PENTEST_OCCURRENCE_CSV_PARSER_KEY = "persistent-pentest-occurrence-csv"
PERSISTENT_PENTEST_OCCURRENCE_CSV_PARSER_VERSION = "1.0.0"
PERSISTENT_PENTEST_OCCURRENCE_CSV_SCHEMA_VERSION = 2
PERSISTENT_PENTEST_OCCURRENCE_CSV_MAPPING_VERSION = 1
PERSISTENT_PENTEST_OCCURRENCE_CSV_CONTRACT_DESCRIPTOR: dict[str, object] = {
    "contract_code": PERSISTENT_PENTEST_OCCURRENCE_CSV_CONTRACT_CODE,
    "contract_version": 1,
    "format_kind": "CSV",
    "normalized_schema_version": PERSISTENT_PENTEST_OCCURRENCE_CSV_SCHEMA_VERSION,
    "parser_key": PERSISTENT_PENTEST_OCCURRENCE_CSV_PARSER_KEY,
    "parser_version": PERSISTENT_PENTEST_OCCURRENCE_CSV_PARSER_VERSION,
    "signature": "PERSISTENT_PENTEST_OCCURRENCE_CSV_COLUMNS_V1",
    "supported_delimiters": [";"],
    "supported_encodings": ["WINDOWS-1252", "UTF-8", "UTF-8-SIG"],
}
PERSISTENT_PENTEST_OCCURRENCE_CSV_MAPPING_DESCRIPTOR: dict[str, object] = {
    "format": PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_CODE,
    "parser_key": PERSISTENT_PENTEST_OCCURRENCE_CSV_PARSER_KEY,
    "contract_version": 1,
    "mapping_version": PERSISTENT_PENTEST_OCCURRENCE_CSV_MAPPING_VERSION,
    "normalized_schema_version": PERSISTENT_PENTEST_OCCURRENCE_CSV_SCHEMA_VERSION,
    "plugin_namespace": "PERSISTENT_PENTEST_VULNERABILITY",
    "historical_identity_policy": "SOURCE_DEFINITION_AFFECTED_RESOURCE_V1",
    "evidence_aggregation": "HISTORICAL_OCCURRENCES",
}
PERSISTENT_PENTEST_OCCURRENCE_CSV_CONTRACT_DESCRIPTOR_SHA256 = _descriptor_sha256(
    PERSISTENT_PENTEST_OCCURRENCE_CSV_CONTRACT_DESCRIPTOR
)
PERSISTENT_PENTEST_OCCURRENCE_CSV_MAPPING_DESCRIPTOR_SHA256 = _descriptor_sha256(
    PERSISTENT_PENTEST_OCCURRENCE_CSV_MAPPING_DESCRIPTOR
)


GENERIC_FILE_SOURCE_SYSTEM_ID = UUID("61285389-3c86-5cd1-8acd-84448eacee13")
GENERIC_FILE_SOURCE_CODE = "GENERIC_FILE"
GENERIC_DECLARATIVE_PARSER_KEY = "generic-declarative"
GENERIC_DECLARATIVE_PARSER_VERSION = "1.0.0"
GENERIC_NORMALIZED_SCHEMA_VERSION = 2

GENERIC_CSV_SOURCE_CONTRACT_ID = UUID("9989f7d2-99c0-55bc-9ede-876ed8818be2")
GENERIC_JSON_SOURCE_CONTRACT_ID = UUID("ce536dd9-700a-5568-b783-23db6e39c8cf")
GENERIC_XML_SOURCE_CONTRACT_ID = UUID("9bc557fe-c618-5d85-ba9a-64202f5bf521")

GENERIC_CONTRACTS: dict[str, tuple[UUID, str]] = {
    "CSV": (GENERIC_CSV_SOURCE_CONTRACT_ID, "GENERIC_CSV"),
    "JSON": (GENERIC_JSON_SOURCE_CONTRACT_ID, "GENERIC_JSON"),
    "XML": (GENERIC_XML_SOURCE_CONTRACT_ID, "GENERIC_XML"),
}


def generic_contract_descriptor(format_kind: str, contract_code: str) -> dict[str, object]:
    return {
        "contract_code": contract_code,
        "contract_version": 1,
        "format": format_kind,
        "parser_key": GENERIC_DECLARATIVE_PARSER_KEY,
        "parser_version": GENERIC_DECLARATIVE_PARSER_VERSION,
        "normalized_schema_versions": [1, 2],
    }


GENERIC_CONTRACT_DESCRIPTOR_SHA256: dict[str, bytes] = {
    format_kind: hashlib.sha256(
        json.dumps(
            generic_contract_descriptor(format_kind, contract_code),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    ).digest()
    for format_kind, (_, contract_code) in GENERIC_CONTRACTS.items()
}
