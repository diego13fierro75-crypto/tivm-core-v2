"""Contrato focalizado de la revisión física Intelligence runtime 0030."""

import os
import subprocess
import sys
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory

from tivm_core.db.base import Base
from tivm_core.modules.ingestion.intelligence_models import (  # noqa: F401
    IntelligenceArtifactBlob,
    IntelligenceArtifactManifest,
    IntelligenceBatch,
    IntelligenceError,
    IntelligenceExecution,
    IntelligencePublication,
    IntelligenceTechnicalEvent,
)
from tivm_core.modules.ops.models import (  # noqa: F401
    IntelligenceJob,
    IntelligenceJobTarget,
    IntelligenceWorkerNode,
)
from tivm_core.modules.source_management.models import IntelligenceSourceConfig  # noqa: F401
from tivm_core.modules.vulnerability_management.models import (  # noqa: F401
    VulnerabilityIdentifier,
)

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "alembic/versions/20260828_0030_intelligence_runtime_foundation.py"
TABLES = {
    "source.intelligence_source_configs",
    "ingestion.intelligence_artifact_blobs",
    "ingestion.intelligence_artifact_manifests",
    "ingestion.intelligence_executions",
    "ingestion.intelligence_batches",
    "ingestion.intelligence_publications",
    "ingestion.intelligence_errors",
    "ingestion.intelligence_technical_events",
    "ops.intelligence_jobs",
    "ops.intelligence_job_targets",
    "ops.intelligence_worker_nodes",
}


def _offline(*arguments: str) -> str:
    environment = os.environ.copy()
    environment.update(
        {
            "TIVM_APP_DATABASE_URL": ("postgresql+psycopg://app:FAKE@127.0.0.1/disposable"),
            "TIVM_MIGRATION_DATABASE_URL": (
                "postgresql+psycopg://migrator:FAKE@127.0.0.1/disposable"
            ),
        }
    )
    return subprocess.run(
        [sys.executable, "-m", "alembic", *arguments, "--sql"],
        cwd=ROOT,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def test_0030_revises_0029_and_0033_is_the_single_head() -> None:
    scripts = ScriptDirectory.from_config(Config(ROOT / "alembic.ini"))
    assert scripts.get_heads() == ["20260920_0033"]
    assert scripts.get_revision("20260828_0031").down_revision == "20260828_0030"
    assert scripts.get_revision("20260828_0030").down_revision == "20260824_0029"


def test_upgrade_scope_acl_and_global_shape_are_exact() -> None:
    sql = _offline("upgrade", "20260824_0029:20260828_0030")
    normalized = " ".join(sql.upper().split())
    assert all(f"CREATE TABLE {table.upper()}" in normalized for table in TABLES)
    assert normalized.count("CREATE TABLE ") == len(TABLES)
    table_definitions = " ".join(
        part.split(";", 1)[0] for part in normalized.split("CREATE TABLE ")[1:]
    )
    assert "TENANT_ID" not in table_definitions
    assert "CREATE ROLE" not in normalized
    assert "TIVM_CORE_WORKER" not in normalized
    assert "GRANT " not in normalized
    assert "ENABLE ROW LEVEL SECURITY" not in normalized
    assert "CASCADE" not in normalized
    assert "CVE_PROFILES" not in normalized
    assert "HTTP_DATASET" in normalized and "HTTP_API" in normalized and "HYBRID" in normalized
    assert "UNIQUE(SHA256)" in normalized
    assert "UNIQUE(SHA256,COMPRESSED_BYTES)" not in normalized
    assert "FOREIGN KEY(CVE_IDENTIFIER_ID,CVE_IDENTIFIER_TYPE)" in normalized
    assert "REFERENCES KNOWLEDGE.VULNERABILITY_IDENTIFIERS(ID,IDENTIFIER_TYPE)" in normalized


def test_append_only_and_queue_indexes_are_declared() -> None:
    sql = _offline("upgrade", "20260824_0029:20260828_0030")
    normalized = " ".join(sql.upper().split())
    for trigger in (
        "TRG_INTEL_MANIFESTS_APPEND_ONLY",
        "TRG_INTEL_PUBLICATIONS_APPEND_ONLY",
        "TRG_INTEL_ERRORS_APPEND_ONLY",
        "TRG_INTEL_TECHNICAL_EVENTS_APPEND_ONLY",
    ):
        assert trigger in normalized
    for index in (
        "UQ_INTEL_JOBS_ACTIVE_SYNC",
        "IX_INTEL_JOBS_EXECUTABLE",
        "IX_INTEL_JOBS_EXPIRED_LEASE",
        "UQ_INTEL_JOB_TARGETS_JOB_CVE",
    ):
        assert index in normalized


def test_metadata_contains_only_the_runtime_phase_tables() -> None:
    intelligence_tables = {name for name in Base.metadata.tables if "intelligence" in name}
    assert intelligence_tables == TABLES
    assert "knowledge.cve_profiles" not in Base.metadata.tables
    target = Base.metadata.tables["ops.intelligence_job_targets"]
    assert "cve_identifier_id" in target.c
    assert "cve_profile_id" not in target.c


def test_downgrade_is_empty_only_restores_file_kind_and_never_cascades() -> None:
    source = MIGRATION.read_text(encoding="utf-8")
    downgrade = source.split("def downgrade()", maxsplit=1)[1]
    assert "contains data" in downgrade
    assert "LOCK TABLE" in downgrade
    assert "CHECK(source_kind IN ('FILE'))" in downgrade
    assert "RESTRICT" in downgrade
    assert "CASCADE" not in downgrade
