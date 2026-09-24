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
from tivm_core.modules.ingestion.models import (
    ImportBatch,
    IngestionArtifact,
    StagingIssue,
    StagingRecord,
)
from tivm_core.modules.ingestion.openvas_models import (
    OpenvasContextualBinding,
    OpenvasDefinition,
    OpenvasObservationLineage,
    OpenvasPublication,
)
from tivm_core.modules.ingestion.universal_models import (
    ImportBatchUniversalContract,
    MultiscannerCsvSourceTimestamp,
    StagingCanonicalObservation,
    StagingClassificationMaterialization,
    TechnicalSnapshotV2,
    TechnicalSnapshotV2IssueMember,
    TechnicalSnapshotV2RecordMember,
)
from tivm_core.modules.source_management.models import SourceInstance, SourceSystem
from tivm_core.modules.vulnerability_management.models import Finding, FindingReference, Observation

SCHEMA_CONTRACT_ID = "TIVM_SCHEMA_CONTRACT_0034_V1"
EXPECTED_MODEL_METADATA_SHA256 = "a2e0f19c588091dc9d7b3e7de426d4bfb09dbce9c9510952b240566c249e66f0"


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
    StagingIssue,
    ImportBatchUniversalContract,
    StagingCanonicalObservation,
    MultiscannerCsvSourceTimestamp,
    StagingClassificationMaterialization,
    TechnicalSnapshotV2,
    TechnicalSnapshotV2RecordMember,
    TechnicalSnapshotV2IssueMember,
    OpenvasContextualBinding,
    OpenvasDefinition,
    OpenvasObservationLineage,
    OpenvasPublication,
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
        column.name: (_postgres_type(column.type), column.nullable)
        for column in model.__table__.columns
    }
    for model in RELEVANT_MODELS
}
REQUIRED_TABLES = frozenset(REQUIRED_COLUMNS)
FORBIDDEN_COLUMNS: frozenset[tuple[str, str, str]] = frozenset()
FORBIDDEN_TABLES: frozenset[tuple[str, str]] = frozenset()
SCHEMAS = tuple(sorted({schema for schema, _ in REQUIRED_TABLES | FORBIDDEN_TABLES}))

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

_PHYSICAL_0033_QUERY = text("""
SELECT
 to_regprocedure(
  'ingestion.insert_multiscanner_csv_row_v1(uuid,uuid,uuid,bytea,bytea)') IS NOT NULL,
 to_regprocedure('ingestion.compare_multiscanner_csv_replay_v1(uuid,uuid,uuid)') IS NOT NULL,
 to_regprocedure('ingestion.finalize_technical_snapshot_v2(uuid,uuid,bytea,uuid)') IS NOT NULL,
 COALESCE((SELECT relrowsecurity AND relforcerowsecurity FROM pg_catalog.pg_class
  WHERE oid=to_regclass('ingestion.multiscanner_csv_source_timestamps')),false),
 (SELECT count(*)=2 FROM pg_catalog.pg_policies
  WHERE schemaname='ingestion' AND tablename='multiscanner_csv_source_timestamps'),
 (SELECT count(*)=3 FROM pg_catalog.pg_constraint
  WHERE conrelid=to_regclass('ingestion.staging_canonical_observations')
   AND conname IN ('ck_stg_canon_schema','ck_stg_canon_occurrence_strategy',
                   'ck_stg_canon_multiscanner_shape')),
 to_regclass('ingestion.universal_source_manifests') IS NOT NULL
""")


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
            physical_0033 = connection.execute(_PHYSICAL_0033_QUERY).one()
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
    result = evaluate_metadata(visible, catalog)
    if result.status is not SchemaStatus.COMPATIBLE:
        return result
    physical_names = (
        "CONTROLLED_INSERT",
        "REPLAY_COMPARISON",
        "SNAPSHOT_FINALIZER",
        "RLS_FORCE",
        "RLS_POLICIES",
        "CONDITIONAL_CHECKS",
        "UNIVERSAL_MANIFEST_REGISTRY",
    )
    issues = tuple(
        SchemaIssue("MISSING_0033_INVARIANT", name)
        for name, available in zip(physical_names, physical_0033, strict=True)
        if not available
    )
    return SchemaResult(SchemaStatus.SCHEMA_CONTRACT_INCOMPATIBLE, issues) if issues else result


_cached_result: SchemaResult | None = None
_cache_lock = Lock()


def get_schema_contract_result(*, refresh: bool = False) -> SchemaResult:
    """Cachea el último probe; arranque y readiness fuerzan una nueva lectura."""
    global _cached_result
    with _cache_lock:
        if refresh or _cached_result is None:
            _cached_result = inspect_schema_contract()
        return _cached_result
