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
