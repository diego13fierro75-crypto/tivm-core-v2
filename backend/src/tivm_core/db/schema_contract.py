"""Contrato físico observable con el rol de aplicación, independiente de Alembic."""

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum
from threading import Lock

from sqlalchemy import Engine, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.sql.sqltypes import (
    UUID,
    BigInteger,
    Boolean,
    DateTime,
    Integer,
    LargeBinary,
    Numeric,
    SmallInteger,
    String,
    Text,
)

from tivm_core.db.session import get_app_engine
from tivm_core.modules.asset_identity.models import Asset, AssetIdentifier
from tivm_core.modules.ingestion.models import ImportBatch, IngestionArtifact, StagingRecord
from tivm_core.modules.source_management.models import SourceInstance, SourceSystem
from tivm_core.modules.vulnerability_management.models import Finding, FindingReference, Observation

SCHEMA_CONTRACT_ID = "TIVM_SCHEMA_CONTRACT_0029_V1"
EXPECTED_MODEL_METADATA_SHA256 = "41c0c671bba4463b3744739f44ba4b8c753255dbc83ba252fe726ab1d9f003ad"


class SchemaStatus(StrEnum):
    COMPATIBLE = "COMPATIBLE"
    DATABASE_UNAVAILABLE = "DATABASE_UNAVAILABLE"
    SCHEMA_METADATA_UNAVAILABLE = "SCHEMA_METADATA_UNAVAILABLE"
    SCHEMA_CONTRACT_INCOMPATIBLE = "SCHEMA_CONTRACT_INCOMPATIBLE"


@dataclass(frozen=True)
class SchemaIssue:
    code: str
    relation: str
    column: str | None = None


@dataclass(frozen=True)
class SchemaResult:
    status: SchemaStatus
    issues: tuple[SchemaIssue, ...] = ()

    def payload(self) -> dict[str, object]:
        """Devuelve solo nombres de esquema conocidos y códigos estables."""
        return {
            "status": "ready" if self.status == SchemaStatus.COMPATIBLE else "unavailable",
            "service": "tivm-core-v2",
            "code": self.status.value,
            "schema_contract": SCHEMA_CONTRACT_ID,
            "issues": [
                {"code": issue.code, "relation": issue.relation, "column": issue.column}
                for issue in self.issues
            ],
        }


RELEVANT_MODELS = (
    Finding,
    FindingReference,
    Observation,
    Asset,
    AssetIdentifier,
    SourceInstance,
    SourceSystem,
    ImportBatch,
    IngestionArtifact,
    StagingRecord,
)


def _postgres_type(column_type: object) -> str:
    """Expresa el tipo nativo que informa information_schema.udt_name."""
    if isinstance(column_type, UUID):
        return "uuid"
    if isinstance(column_type, JSONB):
        return "jsonb"
    if isinstance(column_type, Text):
        return "text"
    if isinstance(column_type, String):
        return "varchar"
    if isinstance(column_type, DateTime):
        return "timestamptz" if column_type.timezone else "timestamp"
    if isinstance(column_type, LargeBinary):
        return "bytea"
    if isinstance(column_type, SmallInteger):
        return "int2"
    if isinstance(column_type, BigInteger):
        return "int8"
    if isinstance(column_type, Integer):
        return "int4"
    if isinstance(column_type, Boolean):
        return "bool"
    if isinstance(column_type, Numeric):
        return "numeric"
    raise TypeError(f"Unsupported mapped PostgreSQL type: {type(column_type).__name__}")


def model_metadata_sha256() -> str:
    """Ancla schema, tabla, columna, tipo y nullabilidad de modelos críticos."""
    signature = sorted(
        (
            model.__table__.schema,
            model.__table__.name,
            column.name,
            _postgres_type(column.type),
            column.nullable,
        )
        for model in RELEVANT_MODELS
        for column in model.__table__.columns
    )
    return hashlib.sha256(json.dumps(signature, separators=(",", ":")).encode()).hexdigest()


REQUIRED_COLUMNS = {
    (model.__table__.schema, model.__table__.name): {
        column.name: (
            _postgres_type(column.type),
            False
            if (model.__table__.schema, model.__table__.name, column.name)
            == ("finding", "findings", "deduplication_version")
            else column.nullable,
        )
        for column in model.__table__.columns
    }
    for model in RELEVANT_MODELS
}
REQUIRED_TABLES = frozenset(REQUIRED_COLUMNS)
FORBIDDEN_COLUMN_SPECS: dict[tuple[str, str, str], tuple[str, bool]] = {
    ("asset", "asset_identifiers", "identifier_namespace"): ("varchar", True),
    ("asset", "asset_identifiers", "identity_strength"): ("varchar", True),
    ("asset", "asset_identifiers", "normalizer_key"): ("varchar", True),
    ("asset", "asset_identifiers", "normalizer_version"): ("int2", True),
    ("asset", "asset_identifiers", "source_instance_id"): ("uuid", True),
    ("detection", "observations", "canonical_staging_record_id"): ("uuid", True),
    ("detection", "observations", "definition_identity_sha256"): ("bytea", True),
    ("detection", "observations", "definition_identity_version"): ("int2", True),
    ("detection", "observations", "exposure_identity_sha256"): ("bytea", True),
    ("detection", "observations", "exposure_identity_version"): ("int2", True),
    ("detection", "observations", "finding_identity_scheme"): ("varchar", True),
    ("detection", "observations", "finding_identity_sha256"): ("bytea", True),
    ("detection", "observations", "finding_identity_version"): ("int2", True),
    ("detection", "observations", "occurrence_strategy"): ("varchar", True),
    ("detection", "observations", "provenance_v2_snapshot_id"): ("uuid", True),
    ("detection", "observations", "source_asset_identity_sha256"): ("bytea", True),
    ("detection", "observations", "source_asset_identity_version"): ("int2", True),
    ("detection", "observations", "source_occurrence_fingerprint_sha256"): ("bytea", True),
    ("detection", "observations", "source_occurrence_fingerprint_version"): ("int2", True),
    ("detection", "observations", "source_occurrence_identity_sha256"): ("bytea", True),
    ("detection", "observations", "source_occurrence_identity_version"): ("int2", True),
    ("detection", "observations", "source_timestamp_manifest_sha256"): ("bytea", True),
    ("finding", "findings", "definition_identity_sha256"): ("bytea", True),
    ("finding", "findings", "definition_identity_version"): ("int2", True),
    ("finding", "findings", "exposure_identity_sha256"): ("bytea", True),
    ("finding", "findings", "exposure_identity_version"): ("int2", True),
    ("finding", "findings", "finding_identity_scheme"): ("varchar", True),
    ("finding", "findings", "finding_identity_sha256"): ("bytea", True),
    ("finding", "findings", "finding_identity_version"): ("int2", True),
}
FORBIDDEN_COLUMNS = frozenset(FORBIDDEN_COLUMN_SPECS)
EXPECTED_MARKER_METADATA_SHA256 = "25f7c9c8f063fa295429be89b3bcb17f559bc31e885a39d0fad61f43b975c10e"
FORBIDDEN_TABLES: frozenset[tuple[str, str]] = frozenset(
    {
        ("source", "intelligence_source_configs"),
        ("iam", "principal_platform_capabilities"),
        ("ingestion", "technical_snapshots_v2"),
    }
)
SCHEMAS = tuple(sorted({schema for schema, _ in REQUIRED_TABLES | FORBIDDEN_TABLES}))


def marker_metadata_sha256() -> str:
    """Ancla ubicación, tipo y nullabilidad de marcadores posteriores a 0029."""
    signature = sorted(
        (schema, table, column, typ, nullable)
        for (schema, table, column), (typ, nullable) in FORBIDDEN_COLUMN_SPECS.items()
    )
    return hashlib.sha256(json.dumps(signature, separators=(",", ":")).encode()).hexdigest()


_INFORMATION_SCHEMA_QUERY = text(
    "SELECT table_schema, table_name, column_name, udt_name, is_nullable = 'YES' "
    "FROM information_schema.columns WHERE table_schema = ANY(:schemas)"
)
_CATALOG_QUERY = text(
    "SELECT n.nspname, c.relname, a.attname, t.typname, NOT a.attnotnull "
    "FROM pg_catalog.pg_namespace n "
    "JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid "
    "JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid "
    "JOIN pg_catalog.pg_type t ON t.oid = a.atttypid "
    "WHERE n.nspname = ANY(:schemas) AND c.relkind IN ('r', 'p') "
    "AND a.attnum > 0 AND NOT a.attisdropped"
)


def evaluate_metadata(
    visible_rows: list[tuple[str, str, str, str, bool]],
    catalog_rows: list[tuple[str, str, str, str, bool]],
) -> SchemaResult:
    """Compara metadatos visibles con el contrato sin leer filas de negocio."""
    visible = {(s, t, c): (typ, nullable) for s, t, c, typ, nullable in visible_rows}
    catalog = {(s, t, c): (typ, nullable) for s, t, c, typ, nullable in catalog_rows}
    catalog_tables = {(s, t) for s, t, _ in catalog}
    issues: list[SchemaIssue] = []
    metadata_hidden = False

    for schema, table in sorted(REQUIRED_TABLES):
        relation = f"{schema}.{table}"
        if (schema, table) not in catalog_tables:
            issues.append(SchemaIssue("MISSING_TABLE", relation))
            continue
        if not any((s, t) == (schema, table) for s, t, _ in visible):
            metadata_hidden = True
            continue
        for column, expected in REQUIRED_COLUMNS.get((schema, table), {}).items():
            key = (schema, table, column)
            if key not in catalog:
                issues.append(SchemaIssue("MISSING_COLUMN", relation, column))
            elif key not in visible:
                metadata_hidden = True
            elif visible[key][0] != expected[0] or catalog[key][0] != expected[0]:
                issues.append(SchemaIssue("INCOMPATIBLE_TYPE", relation, column))
            elif visible[key][1] != expected[1] or catalog[key][1] != expected[1]:
                issues.append(SchemaIssue("INCOMPATIBLE_NULLABILITY", relation, column))

    for schema, table, column in sorted(FORBIDDEN_COLUMNS):
        if (schema, table, column) in catalog:
            issues.append(SchemaIssue("FORBIDDEN_MARKER_PRESENT", f"{schema}.{table}", column))
    for schema, table in sorted(FORBIDDEN_TABLES):
        if (schema, table) in catalog_tables:
            issues.append(SchemaIssue("FORBIDDEN_MARKER_PRESENT", f"{schema}.{table}"))

    if metadata_hidden:
        return SchemaResult(
            SchemaStatus.SCHEMA_METADATA_UNAVAILABLE,
            (SchemaIssue("METADATA_NOT_VISIBLE", "schema_metadata"),),
        )
    if issues:
        return SchemaResult(SchemaStatus.SCHEMA_CONTRACT_INCOMPATIBLE, tuple(issues))
    return SchemaResult(SchemaStatus.COMPATIBLE)


def inspect_schema_contract(engine: Engine | None = None) -> SchemaResult:
    """Inspecciona el catálogo en una transacción exclusivamente READ ONLY."""
    try:
        selected_engine = engine if engine is not None else get_app_engine()
        with selected_engine.connect() as connection, connection.begin():
            connection.execute(text("SET TRANSACTION READ ONLY"))
            connection.execute(text("SET LOCAL statement_timeout = '2s'"))
            connection.execute(text("SET LOCAL lock_timeout = '1s'"))
            visible = connection.execute(
                _INFORMATION_SCHEMA_QUERY, {"schemas": list(SCHEMAS)}
            ).all()
            catalog = connection.execute(_CATALOG_QUERY, {"schemas": list(SCHEMAS)}).all()
    except SQLAlchemyError as exc:
        sqlstate = getattr(getattr(exc, "orig", None), "sqlstate", None)
        if sqlstate == "57014":
            return SchemaResult(
                SchemaStatus.SCHEMA_METADATA_UNAVAILABLE,
                (SchemaIssue("METADATA_TIMEOUT", "schema_metadata"),),
            )
        if sqlstate == "42501":
            return SchemaResult(
                SchemaStatus.SCHEMA_METADATA_UNAVAILABLE,
                (SchemaIssue("METADATA_PERMISSION_DENIED", "schema_metadata"),),
            )
        if isinstance(exc, OperationalError) or (sqlstate and sqlstate.startswith("08")):
            return SchemaResult(SchemaStatus.DATABASE_UNAVAILABLE)
        return SchemaResult(
            SchemaStatus.SCHEMA_METADATA_UNAVAILABLE,
            (SchemaIssue("METADATA_QUERY_FAILED", "schema_metadata"),),
        )
    except ValueError:
        return SchemaResult(SchemaStatus.DATABASE_UNAVAILABLE)
    return evaluate_metadata(visible, catalog)


_cached_result: SchemaResult | None = None
_cache_lock = Lock()


def get_schema_contract_result(*, refresh: bool = False) -> SchemaResult:
    """Cachea el último probe; arranque y readiness fuerzan una nueva lectura."""
    global _cached_result
    with _cache_lock:
        if refresh or _cached_result is None:
            _cached_result = inspect_schema_contract()
        return _cached_result
