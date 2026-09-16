"""Contrato físico observable con el rol de aplicación, independiente de Alembic."""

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


REQUIRED_COLUMNS = {
    (model.__table__.schema, model.__table__.name): {
        column.name: _postgres_type(column.type) for column in model.__table__.columns
    }
    for model in RELEVANT_MODELS
}
REQUIRED_TABLES = frozenset(REQUIRED_COLUMNS)
FORBIDDEN_COLUMNS: frozenset[tuple[str, str, str]] = frozenset(
    {
        ("asset", "asset_identifiers", column)
        for column in (
            "source_instance_id",
            "identifier_namespace",
            "normalizer_key",
            "normalizer_version",
            "identity_strength",
        )
    }
    | {
        ("finding", "findings", column)
        for column in (
            "definition_identity_version",
            "definition_identity_sha256",
            "exposure_identity_version",
            "exposure_identity_sha256",
            "finding_identity_scheme",
            "finding_identity_version",
            "finding_identity_sha256",
        )
    }
    | {
        ("detection", "observations", column)
        for column in (
            "provenance_v2_snapshot_id",
            "canonical_staging_record_id",
            "definition_identity_version",
            "definition_identity_sha256",
            "exposure_identity_version",
            "exposure_identity_sha256",
            "source_asset_identity_version",
            "source_asset_identity_sha256",
            "finding_identity_scheme",
            "finding_identity_version",
            "finding_identity_sha256",
            "occurrence_strategy",
            "source_occurrence_identity_version",
            "source_occurrence_identity_sha256",
            "source_occurrence_fingerprint_version",
            "source_occurrence_fingerprint_sha256",
            "source_timestamp_manifest_sha256",
        )
    }
)
FORBIDDEN_TABLES: frozenset[tuple[str, str]] = frozenset(
    {
        ("source", "intelligence_source_configs"),
        ("iam", "principal_platform_capabilities"),
        ("ingestion", "technical_snapshots_v2"),
    }
)
SCHEMAS = tuple(sorted({schema for schema, _ in REQUIRED_TABLES | FORBIDDEN_TABLES}))

_INFORMATION_SCHEMA_QUERY = text(
    "SELECT table_schema, table_name, column_name, udt_name "
    "FROM information_schema.columns WHERE table_schema = ANY(:schemas)"
)
_CATALOG_QUERY = text(
    "SELECT n.nspname, c.relname, a.attname, t.typname "
    "FROM pg_catalog.pg_namespace n "
    "JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid "
    "JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid "
    "JOIN pg_catalog.pg_type t ON t.oid = a.atttypid "
    "WHERE n.nspname = ANY(:schemas) AND c.relkind IN ('r', 'p') "
    "AND a.attnum > 0 AND NOT a.attisdropped"
)


def evaluate_metadata(
    visible_rows: list[tuple[str, str, str, str]],
    catalog_rows: list[tuple[str, str, str, str]],
) -> SchemaResult:
    """Compara metadatos visibles con el contrato sin leer filas de negocio."""
    visible = {(s, t, c): typ for s, t, c, typ in visible_rows}
    catalog = {(s, t, c): typ for s, t, c, typ in catalog_rows}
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
        for column, expected_type in REQUIRED_COLUMNS.get((schema, table), {}).items():
            key = (schema, table, column)
            if key not in catalog:
                issues.append(SchemaIssue("MISSING_COLUMN", relation, column))
            elif key not in visible:
                metadata_hidden = True
            elif visible[key] != expected_type or catalog[key] != expected_type:
                issues.append(SchemaIssue("INCOMPATIBLE_TYPE", relation, column))

    for schema, table, column in sorted(FORBIDDEN_COLUMNS):
        if (schema, table, column) in catalog:
            issues.append(SchemaIssue("FORBIDDEN_MARKER_PRESENT", f"{schema}.{table}", column))
    for schema, table in sorted(FORBIDDEN_TABLES):
        if (schema, table) in catalog_tables:
            issues.append(SchemaIssue("FORBIDDEN_MARKER_PRESENT", f"{schema}.{table}"))

    if issues:
        return SchemaResult(SchemaStatus.SCHEMA_CONTRACT_INCOMPATIBLE, tuple(issues))
    if metadata_hidden:
        return SchemaResult(SchemaStatus.SCHEMA_METADATA_UNAVAILABLE)
    return SchemaResult(SchemaStatus.COMPATIBLE)


def inspect_schema_contract(engine: Engine | None = None) -> SchemaResult:
    """Inspecciona el catálogo en una transacción exclusivamente READ ONLY."""
    try:
        selected_engine = engine if engine is not None else get_app_engine()
        with selected_engine.connect() as connection, connection.begin():
            connection.execute(text("SET TRANSACTION READ ONLY"))
            visible = connection.execute(
                _INFORMATION_SCHEMA_QUERY, {"schemas": list(SCHEMAS)}
            ).all()
            catalog = connection.execute(_CATALOG_QUERY, {"schemas": list(SCHEMAS)}).all()
    except OperationalError:
        return SchemaResult(SchemaStatus.DATABASE_UNAVAILABLE)
    except (SQLAlchemyError, ValueError):
        return SchemaResult(SchemaStatus.SCHEMA_METADATA_UNAVAILABLE)
    return evaluate_metadata(visible, catalog)


_cached_result: SchemaResult | None = None
_cache_lock = Lock()


def get_schema_contract_result() -> SchemaResult:
    """Fija resultados físicos; permite reintentar errores transitorios."""
    global _cached_result
    with _cache_lock:
        if _cached_result is None:
            result = inspect_schema_contract()
            if result.status in {
                SchemaStatus.COMPATIBLE,
                SchemaStatus.SCHEMA_CONTRACT_INCOMPATIBLE,
            }:
                _cached_result = result
            return result
        return _cached_result
