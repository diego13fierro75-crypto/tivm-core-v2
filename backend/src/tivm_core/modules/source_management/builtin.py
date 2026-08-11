"""Identidades estables del formato controlado JSON TIVM v1."""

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
