import hashlib
import importlib.util
import inspect
import json
import re
import runpy
from pathlib import Path
from types import ModuleType

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

MIGRATION = (
    Path(__file__).parents[1] / "alembic/versions/20260829_0032_universal_ingestion_foundation.py"
)
CONTRACT_TEST = Path(__file__).with_name("test_universal_ingestion_contract.py")

MULTI_IP_PREIMAGE = bytes.fromhex(
    "5449564d2f534f555243455f41535345545f4944454e5449545900000100010000000a"
    "49505f41444452455353010002000000000f49505f43414e4f4e4943414c5f56310001"
    "00000007392e392e392e39000000000f49505f43414e4f4e4943414c5f563100010000"
    "000831302e302e302e31"
)
MULTI_IP_SHA256 = "6bbe5e674eb86815a0d1ee054478b77abd1e79d6af28506cecf3677fa2a48ce7"
DEFECTIVE_MULTI_IP_SHA256 = "bbabd699b2baf20f8ba5e1a0e5abe0aa0123ebbb5d8b490e32a17c739e8258c1"
SINGLE_IP_SHA256 = "8b7a5e866c303b6a2a78b744c0bd63b819658fbc60aa1abd572e278fee07b5fc"

CANONICAL_BASIS_CODES = (
    "DEFINITION_IDENTITY_UNAVAILABLE",
    "OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE",
    "REQUIRED_FIELD_INVALID",
    "SOURCE_ASSET_IDENTITY_UNAVAILABLE",
)
CANONICAL_RECORD_2_SHA256 = "4b87bc27eced99713c6881dbe85b646f73b6181620c0a1e7d39db11c81096f49"
REVERSED_RECORD_2_SHA256 = "856bd2cfae934967c734fd83bd5bba7a5fcee13c92fdc2bb837cd8b5a3bb159e"
DUPLICATE_RECORD_2_SHA256 = "85bfbfb2fbf799e91d326f284bbec94c19361d46ebc4d2a54154c68cb305414a"


@pytest.fixture
def migration_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("migration_0032_under_test", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _emitted_sql(monkeypatch: pytest.MonkeyPatch, module: ModuleType, *builders: str) -> str:
    statements: list[str] = []
    monkeypatch.setattr(module.op, "execute", lambda statement: statements.append(str(statement)))
    for builder in builders:
        getattr(module, builder)()
    return "\n".join(statements)


def _function_arguments(sql: str, qualified_name: str) -> tuple[str, ...]:
    match = re.search(
        rf"(?:CREATE|CREATE OR REPLACE) FUNCTION {re.escape(qualified_name)}\((.*?)\)\s*RETURNS",
        sql,
        flags=re.DOTALL,
    )
    assert match is not None, qualified_name
    return tuple(part.strip() for part in match.group(1).split(",") if part.strip())


def _all_function_arguments(sql: str) -> dict[str, list[tuple[str, ...]]]:
    definitions: dict[str, list[tuple[str, ...]]] = {}
    pattern = re.compile(
        r"CREATE(?: OR REPLACE)? FUNCTION ([a-z][a-z0-9_.]+)\((.*?)\)\s*RETURNS",
        flags=re.DOTALL,
    )
    for match in pattern.finditer(sql):
        arguments = tuple(part.strip() for part in match.group(2).split(",") if part.strip())
        definitions.setdefault(match.group(1), []).append(arguments)
    return definitions


def test_0034_is_the_only_head_and_descends_from_0033() -> None:
    config = Config(str(Path(__file__).parents[1] / "alembic.ini"))
    scripts = ScriptDirectory.from_config(config)
    assert scripts.get_heads() == ["20260922_0034"]
    assert scripts.get_revision("20260920_0033").down_revision == "20260829_0032"
    assert scripts.get_revision("20260829_0032").down_revision == "20260828_0031"


def test_upgrade_builders_seed_only_the_authority(
    monkeypatch: pytest.MonkeyPatch, migration_module: ModuleType
) -> None:
    sql = _emitted_sql(monkeypatch, migration_module, "_global_tables")
    inserts = re.findall(r"INSERT INTO\s+([a-z_.]+)", sql)
    assert inserts == ["ingestion.definition_authority_registry"]
    assert "QUALYS_QID_CATALOG" in sql
    assert "INSERT INTO ingestion.universal_source_manifests" not in sql
    assert "INSERT INTO source.source_contract_universal_bindings" not in sql


def test_effective_boundary_owns_all_derived_values(
    monkeypatch: pytest.MonkeyPatch, migration_module: ModuleType
) -> None:
    sql = _emitted_sql(monkeypatch, migration_module, "_normative_primitives_patch")
    canonical_args = _function_arguments(sql, "ingestion.insert_canonical_observation_v1")
    resolution_args = _function_arguments(sql, "ingestion.materialize_universal_resolution_v1")
    finalize_args = _function_arguments(sql, "ingestion.finalize_technical_snapshot_v2")
    assert canonical_args == ("p_tenant uuid", "p_batch uuid", "p_payload jsonb")
    assert resolution_args == (
        "p_tenant uuid",
        "p_staging uuid",
        "p_expected_version bigint",
        "p_resolution_state varchar",
        "p_asset uuid",
    )
    assert finalize_args == (
        "p_tenant uuid",
        "p_batch uuid",
        "p_session_digest bytea",
        "p_correlation uuid",
    )
    public_signatures = "\n".join((*canonical_args, *resolution_args, *finalize_args))
    assert "hash" not in public_signatures and "root" not in public_signatures
    assert "header" not in public_signatures and "counter" not in public_signatures
    assert "p_materialization_hash" not in sql
    assert "materialize_universal_resolution_v1(uuid,uuid,bigint,varchar,uuid,bytea" not in sql


def test_effective_sql_uses_normative_canonical_members_and_barriers(
    monkeypatch: pytest.MonkeyPatch, migration_module: ModuleType
) -> None:
    sql = _emitted_sql(monkeypatch, migration_module, "_normative_primitives_patch")
    assert "utf16_sort_key_v1" in sql
    assert "ORDER BY ingestion.utf16_sort_key_v1(key)" in sql
    assert "generic JSON null is forbidden" in sql
    assert "normative integers" in sql
    assert "normalize(" not in sql and "NFKC" not in sql
    for domain in (
        "TIVM/SNAPSHOT_V2/CANONICAL_MEMBER",
        "TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBER",
        "TIVM/SNAPSHOT_V2/ISSUE_MEMBER",
        "TIVM/SNAPSHOT_V2/CANONICAL_HEADER",
        "TIVM/SNAPSHOT_V2/CLASSIFICATION_HEADER",
        "TIVM/SNAPSHOT_V2/ISSUE_HEADER",
        "TIVM/SNAPSHOT_V2/SNAPSHOT_HEADER",
    ):
        assert domain in sql
    assert "pg_advisory_xact_lock_shared(ingestion.universal_batch_lock_key_v1" in sql
    assert "pg_advisory_xact_lock(ingestion.universal_batch_lock_key_v1" in sql
    assert "record_sequence NULLS FIRST,i.occurred_at,i.id" in sql
    assert "canonical envelope issue set mismatch" in sql
    assert "private timestamp projection mismatch" in sql
    assert (
        "canonical_set_state<>'OPEN' OR locked.contract_version<>1 OR locked.state<>'VALIDATED'"
    ) in sql
    assert "canonical_set_state INTO contract_state" in sql and "FOR UPDATE" in sql
    assert "Snapshot V2 member/root/header divergence" in sql
    assert "GET DIAGNOSTICS affected=ROW_COUNT" in sql


def test_multi_ip_identity_uses_literal_complete_value_entry_vector() -> None:
    from tivm_core.modules.ingestion.universal_contract import (
        qualys_source_asset_identity_preimage_v1,
        qualys_source_asset_identity_v1,
    )

    first = qualys_source_asset_identity_preimage_v1(("10.0.0.1", "9.9.9.9"))
    second = qualys_source_asset_identity_preimage_v1(("9.9.9.9", "10.0.0.1"))
    assert first == second == MULTI_IP_PREIMAGE
    assert len(first) == 115
    assert hashlib.sha256(first).hexdigest() == MULTI_IP_SHA256
    assert hashlib.sha256(first).hexdigest() != DEFECTIVE_MULTI_IP_SHA256
    assert qualys_source_asset_identity_v1(("192.0.2.10",)).hex() == SINGLE_IP_SHA256


def test_frozen_record_two_basis_code_vectors_use_literal_expected_digests() -> None:
    contract_test = runpy.run_path(str(CONTRACT_TEST))
    scene = contract_test["_load"](contract_test["SCENE_PATH"])
    canonical = contract_test["_derive_product_values"](scene)["envelope.record_2"]
    assert len(canonical) == 4615
    assert hashlib.sha256(canonical).hexdigest() == CANONICAL_RECORD_2_SHA256

    reversed_envelope = json.loads(canonical)
    reversed_envelope["processability"]["basis_codes"] = list(reversed(CANONICAL_BASIS_CODES))
    reversed_bytes = contract_test["canonical_json_bytes"](reversed_envelope)
    assert len(reversed_bytes) == 4615
    assert hashlib.sha256(reversed_bytes).hexdigest() == REVERSED_RECORD_2_SHA256

    duplicate_envelope = json.loads(canonical)
    duplicate_envelope["processability"]["basis_codes"] = [
        *CANONICAL_BASIS_CODES,
        CANONICAL_BASIS_CODES[0],
    ]
    duplicate_bytes = contract_test["canonical_json_bytes"](duplicate_envelope)
    assert len(duplicate_bytes) == 4649
    assert hashlib.sha256(duplicate_bytes).hexdigest() == DUPLICATE_RECORD_2_SHA256


def test_effective_sql_orders_value_entries_and_rejects_noncanonical_basis_sets(
    monkeypatch: pytest.MonkeyPatch, migration_module: ModuleType
) -> None:
    sql = _emitted_sql(monkeypatch, migration_module, "_normative_primitives_patch")
    identity_start = sql.index(
        "CREATE OR REPLACE FUNCTION ingestion.qualys_source_asset_identity_v1"
    )
    identity_end = sql.index(
        "CREATE OR REPLACE FUNCTION ingestion.qualys_occurrence_fingerprint_v1",
        identity_start,
    )
    identity_sql = sql[identity_start:identity_end]
    assert "value_entry bytea" in identity_sql
    assert "ingestion.lp_utf8_v1(value) entry_bytes" in identity_sql
    assert "ORDER BY encoded.entry_bytes" in identity_sql
    assert "result:=result||value_entry" in identity_sql
    assert "ORDER BY pg_catalog.convert_to(value,'UTF8')" not in identity_sql

    assert "WITH ORDINALITY supplied(code,ordinality)" in sql
    assert "SELECT DISTINCT code,pg_catalog.convert_to(code,'UTF8') sort_bytes" in sql
    assert "pg_catalog.array_agg(code ORDER BY sort_bytes)" in sql
    assert "processability basis/issue mismatch" in sql
    assert "ORDER BY ordinality LOOP" in sql  # Canonical JSON arrays remain ordered arrays.


def test_replaced_functions_keep_postgresql_parameter_names_and_valid_set_aggregates(
    monkeypatch: pytest.MonkeyPatch, migration_module: ModuleType
) -> None:
    sql = _emitted_sql(
        monkeypatch,
        migration_module,
        "_final_integrity_patch",
        "_normative_primitives_patch",
    )
    definitions = _all_function_arguments(sql)
    expected = {
        "ingestion.exposure_identity_v1": ("p_canonical jsonb",),
        "ingestion.qualys_source_asset_identity_v1": ("p_identifiers jsonb",),
        "ingestion.qualys_occurrence_fingerprint_v1": (
            "p_source_instance uuid",
            "p_namespace text",
            "p_definition bytea",
            "p_asset bytea",
            "p_exposure bytea",
            "p_timestamps jsonb",
        ),
    }
    for name, arguments in expected.items():
        assert definitions[name] == [arguments, arguments]

    for variants in definitions.values():
        if len(variants) > 1:
            assert all(variant == variants[0] for variant in variants[1:])

    assert "array_agg(DISTINCT c ORDER BY pg_catalog.convert_to" not in sql
    assert "array_agg(DISTINCT value ORDER BY pg_catalog.convert_to" not in sql
    assert "SELECT DISTINCT c,pg_catalog.convert_to(c,'UTF8') sort_bytes" in sql
    assert "SELECT DISTINCT value,pg_catalog.convert_to(value,'UTF8') sort_bytes" in sql
    assert "WITH ORDINALITY identifier_elements(identifier_item,ordinality)" in sql
    assert "+(CASE WHEN envelope->'evidence'->'payload_sanitized'" in sql
    assert (
        "CREATE FUNCTION ingestion.enforce_universal_issue_barrier_v1() RETURNS trigger\n"
        "LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog"
    ) in sql
    barrier_start = sql.index(
        "CREATE FUNCTION ingestion.enforce_universal_issue_barrier_v1() RETURNS trigger"
    )
    barrier_end = sql.index("CREATE TRIGGER trg_staging_issues_universal_barrier", barrier_start)
    barrier_sql = sql[barrier_start:barrier_end]
    operation_guard = barrier_sql.index("IF TG_OP='INSERT' THEN")
    tenant_guard = barrier_sql.index("IF session_user<>'tivm_core_migrator' THEN")
    tenant_context = barrier_sql.index("context_tenant:=iam.current_tenant_id()")
    tenant_rejection = barrier_sql.index("RAISE EXCEPTION 'tenant mismatch'", tenant_guard)
    first_batch_observation = barrier_sql.index(
        "IF NOT EXISTS(SELECT 1 FROM ingestion.import_batch_universal_contracts"
    )
    protected_helper = barrier_sql.index(
        "ingestion.universal_batch_lock_key_v1(row_value.tenant_id,row_value.batch_id)"
    )
    assert operation_guard < tenant_guard < tenant_context < tenant_rejection
    assert tenant_rejection < first_batch_observation < protected_helper
    assert "row_value:=NEW" in barrier_sql and "row_value:=OLD" in barrier_sql
    assert "OLD.tenant_id IS DISTINCT FROM NEW.tenant_id" in barrier_sql
    assert "EXECUTE " not in barrier_sql and "format(" not in barrier_sql
    assert "CASCADE" not in barrier_sql
    assert (
        "ingestion.enforce_universal_issue_barrier_v1(),"
        "ingestion.validate_classification_projection_v1() FROM PUBLIC"
    ) in sql


def test_resolution_table_statement_has_a_real_table_closing_delimiter(
    monkeypatch: pytest.MonkeyPatch, migration_module: ModuleType
) -> None:
    sql = _emitted_sql(monkeypatch, migration_module, "_tenant_tables")
    start = sql.index("CREATE TABLE ingestion.staging_universal_resolutions(")
    following = sql.index("CREATE TABLE ingestion.technical_snapshots_v2(", start)
    statement = sql[start:following].strip()
    assert statement.endswith(");")
    assert statement.count("(") == statement.count(")")


def test_normative_replacements_are_last_and_legacy_bodies_are_unreachable(
    monkeypatch: pytest.MonkeyPatch, migration_module: ModuleType
) -> None:
    builders = (
        "_global_tables",
        "_tenant_tables",
        "_extend_legacy",
        "_validate_legacy_extensions",
        "_security_objects",
        "_trusted_security_patch",
        "_final_integrity_patch",
        "_normative_primitives_patch",
    )
    prepatch_sql = _emitted_sql(monkeypatch, migration_module, *builders[:-1])
    normative_sql = _emitted_sql(monkeypatch, migration_module, builders[-1])
    function_pattern = re.compile(r"CREATE(?: OR REPLACE)? FUNCTION ([a-z][a-z0-9_.]+)\(")
    replaced_names = set(function_pattern.findall(prepatch_sql)) & set(
        function_pattern.findall(normative_sql)
    )
    assert {
        "ingestion.canonical_json_text_v1",
        "ingestion.canonical_json_bytes_v1",
        "ingestion.exposure_identity_v1",
        "ingestion.qualys_source_asset_identity_v1",
        "ingestion.qualys_occurrence_fingerprint_v1",
        "ingestion.insert_canonical_observation_v1",
        "ingestion.canonical_member_bytes_v1",
        "ingestion.membership_chain_v1",
        "ingestion.finalize_technical_snapshot_v2",
    } <= replaced_names

    order: list[str] = []
    monkeypatch.setattr(migration_module, "_require", lambda *_: None)
    for builder in builders:
        monkeypatch.setattr(
            migration_module,
            builder,
            lambda builder=builder: order.append(builder),
        )
    migration_module.upgrade()
    assert tuple(order) == builders

    source = inspect.getsource(migration_module)
    downgrade_source = inspect.getsource(migration_module.downgrade)
    for function_name in replaced_names:
        assert (
            re.search(
                rf"CREATE(?: OR REPLACE)? FUNCTION {re.escape(function_name)}\(",
                downgrade_source,
            )
            is None
        )
    assert source.count("CREATE OR REPLACE FUNCTION ingestion.qualys_source_asset_identity_v1") == 2
    assert source.count("CREATE OR REPLACE FUNCTION ingestion.insert_canonical_observation_v1") == 3
    assert "_normative_primitives_patch()" in inspect.getsource(migration_module.upgrade)
    assert (
        "DROP FUNCTION ingestion.qualys_source_asset_identity_v1(jsonb) RESTRICT"
        in downgrade_source
    )
    assert (
        "DROP FUNCTION ingestion.insert_canonical_observation_v1(uuid,uuid,jsonb) RESTRICT"
        in downgrade_source
    )
    assert "CREATE OR REPLACE FUNCTION ingestion.qualys_source_asset_identity_v1" not in (
        downgrade_source
    )


def test_historical_v2_replay_outcomes_require_both_lineage_ids(
    monkeypatch: pytest.MonkeyPatch, migration_module: ModuleType
) -> None:
    sql = _emitted_sql(monkeypatch, migration_module, "_extend_legacy")
    assert "candidate_staging_record_id" in sql
    assert "matched_observation_id IS NOT NULL" in sql
    assert "result NOT IN ('DUPLICATE','EVIDENCE_VARIANT','CONFLICT')" in sql
    assert "ON DELETE RESTRICT" in sql


class _Scalar:
    def __init__(self, value: bool) -> None:
        self.value = value

    def scalar_one(self) -> bool:
        return self.value


class _DowngradeBind:
    def __init__(self, marker: str) -> None:
        self.marker = marker

    def execute(self, statement: object) -> _Scalar:
        return _Scalar(self.marker in str(statement))


@pytest.mark.parametrize(
    "marker",
    (
        "import_batch_universal_contracts)",
        "staging_canonical_observations)",
        "staging_classification_materializations)",
        "staging_universal_resolutions)",
        "technical_snapshots_v2)",
        "technical_snapshot_v2_record_members)",
        "technical_snapshot_v2_issue_members)",
        "universal_source_manifests)",
        "source_contract_universal_bindings)",
        "observation_references)",
        "provenance_version=2",
        "candidate_staging_record_id IS NOT NULL",
        "issue_sequence IS NOT NULL",
    ),
)
def test_downgrade_fails_closed_for_every_v2_family(
    monkeypatch: pytest.MonkeyPatch, migration_module: ModuleType, marker: str
) -> None:
    monkeypatch.setattr(migration_module, "_require", lambda *_: None)
    monkeypatch.setattr(migration_module.op, "get_bind", lambda: _DowngradeBind(marker))
    monkeypatch.setattr(migration_module.op, "execute", lambda *_: None)
    with pytest.raises(RuntimeError, match="0032 downgrade refused: V2 evidence exists"):
        migration_module.downgrade()


def test_all_emitted_object_removal_is_restrict_only(
    monkeypatch: pytest.MonkeyPatch, migration_module: ModuleType
) -> None:
    sql = _emitted_sql(
        monkeypatch,
        migration_module,
        "_global_tables",
        "_tenant_tables",
        "_extend_legacy",
        "_security_objects",
        "_trusted_security_patch",
        "_final_integrity_patch",
        "_normative_primitives_patch",
    )
    assert "CASCADE" not in sql
    assert "CONTRACT_ZONE" not in sql
    assert "CONTRACT_DECLARED" in sql
