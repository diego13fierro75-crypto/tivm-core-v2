# ruff: noqa: E501
"""Publicación OpenVAS contextual y lineage completo de replay.

Revision ID: 20260922_0034
Revises: 20260920_0033
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260922_0034"
down_revision: str | Sequence[str] | None = "20260920_0033"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _require(expected: str, operation: str) -> None:
    if context.is_offline_mode():
        # Sin conexión no se consulta el catálogo: el SQL emitido conserva el mismo
        # preflight fail-closed y se evalúa cuando alguien ejecute ese SQL.
        op.execute(f"""
DO $$
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('TIVM/ALEMBIC/20260922_0034',0));
 IF current_user<>'tivm_core_migrator'
  OR (SELECT version_num FROM alembic_version) IS DISTINCT FROM '{expected}' THEN
  RAISE EXCEPTION '0034 {operation} preflight failed';
 END IF;
END $$;
""")
        return
    bind = op.get_bind()
    bind.execute(
        sa.text("SELECT pg_advisory_xact_lock(hashtextextended('TIVM/ALEMBIC/20260922_0034',0))")
    )
    actor, current = bind.execute(
        sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)")
    ).one()
    if actor != "tivm_core_migrator" or current != expected:
        raise RuntimeError(f"0034 {operation} preflight failed")


# 4E-P2 (aclaración preproductiva, D3 §33.2.2): OPENVAS_CONTEXTUAL_IP_V1. Una fila OpenVAS
# con hostname presente y sin IP válida presente dependería de la rama hostname de 0033.
_HOSTNAME_BRANCH_ROWS_SQL = """
SELECT EXISTS(
 SELECT 1 FROM ingestion.staging_canonical_observations c
 CROSS JOIN LATERAL (SELECT convert_from(c.canonical_envelope_bytes,'UTF8')::jsonb->'asset_selectors' AS selectors) s
 WHERE c.manifest_key='OPENVAS_CSV_V1'
  AND EXISTS(SELECT 1 FROM jsonb_array_elements(s.selectors) x
   WHERE x->>'identifier_type'='SOURCE_HOSTNAME' AND x->'field'->>'state'='PRESENT')
  AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(s.selectors) x
   WHERE x->>'identifier_type'='IP_ADDRESS' AND x->'field'->>'state'='PRESENT'))
"""
_HOSTNAME_BRANCH_UPGRADE_ERROR = (
    "0034 upgrade refused: OpenVAS rows depend on the hostname asset identity branch"
)
_HOSTNAME_BRANCH_DOWNGRADE_ERROR = (
    "0034 downgrade refused: OpenVAS rows depend on the IP-only asset identity"
)

# Sin la rama hostname; la preimagen de la rama IP es idéntica byte a byte a la de 0033.
_OPENVAS_ASSET_IDENTITY_IP_ONLY = r"""
CREATE OR REPLACE FUNCTION ingestion.openvas_source_asset_identity_v1(p_selectors jsonb,p_namespace text) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
DECLARE item jsonb; kind text; value text; normalizer text; namespace_bytes bytea; entry bytea;
BEGIN
 IF pg_catalog.jsonb_typeof(p_selectors)<>'array' OR pg_catalog.jsonb_array_length(p_selectors)<>2 THEN RAISE EXCEPTION 'OpenVAS selector mismatch'; END IF;
 SELECT x INTO item FROM pg_catalog.jsonb_array_elements(p_selectors) WITH ORDINALITY q(x,n) WHERE x->'field'->>'state'='PRESENT' AND x->>'identifier_type'='IP_ADDRESS' ORDER BY n LIMIT 1;
 IF item IS NULL THEN RETURN NULL; END IF;
 kind:=item->>'identifier_type'; value:=item->'field'->>'normalized';
 IF value IS NULL OR pg_catalog.host(value::inet)<>value THEN RAISE EXCEPTION 'noncanonical OpenVAS IP'; END IF;
 normalizer:='IP_CANONICAL_V1'; namespace_bytes:=pg_catalog.decode('00','hex');
 entry:=namespace_bytes||ingestion.lp_utf8_v1(normalizer)||ingestion.uint16_be_v1(1)||ingestion.lp_utf8_v1(value);
 RETURN pg_catalog.sha256(pg_catalog.convert_to('TIVM/SOURCE_ASSET_IDENTITY','UTF8')||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)
  ||ingestion.uint16_be_v1(1)||ingestion.lp_utf8_v1(kind)||pg_catalog.decode('01','hex')||ingestion.uint16_be_v1(1)||entry);
END $$;
"""

# Definición de 0033 restaurada literalmente por el downgrade (verificado por prueba estática).
_OPENVAS_ASSET_IDENTITY_0033 = r"""
CREATE OR REPLACE FUNCTION ingestion.openvas_source_asset_identity_v1(p_selectors jsonb,p_namespace text) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
DECLARE item jsonb; kind text; value text; normalizer text; namespace_bytes bytea; entry bytea;
BEGIN
 IF pg_catalog.jsonb_typeof(p_selectors)<>'array' OR pg_catalog.jsonb_array_length(p_selectors)<>2 THEN RAISE EXCEPTION 'OpenVAS selector mismatch'; END IF;
 SELECT x INTO item FROM pg_catalog.jsonb_array_elements(p_selectors) WITH ORDINALITY q(x,n) WHERE x->'field'->>'state'='PRESENT' ORDER BY n LIMIT 1;
 IF item IS NULL THEN RETURN NULL; END IF;
 kind:=item->>'identifier_type'; value:=item->'field'->>'normalized';
 IF kind='IP_ADDRESS' THEN
  IF value IS NULL OR pg_catalog.host(value::inet)<>value THEN RAISE EXCEPTION 'noncanonical OpenVAS IP'; END IF;
  normalizer:='IP_CANONICAL_V1'; namespace_bytes:=pg_catalog.decode('00','hex');
 ELSIF kind='SOURCE_HOSTNAME' THEN
  IF value IS NULL OR value<>pg_catalog.lower(value) OR value!~'^[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?$' THEN RAISE EXCEPTION 'noncanonical OpenVAS hostname'; END IF;
  normalizer:='SOURCE_HOSTNAME_CASEFOLD_V1'; namespace_bytes:=pg_catalog.decode('01','hex')||pg_catalog.int4send(pg_catalog.octet_length(pg_catalog.convert_to(p_namespace,'UTF8')))||pg_catalog.convert_to(p_namespace,'UTF8');
 ELSE RAISE EXCEPTION 'unsupported OpenVAS selector'; END IF;
 entry:=namespace_bytes||ingestion.lp_utf8_v1(normalizer)||ingestion.uint16_be_v1(1)||ingestion.lp_utf8_v1(value);
 RETURN pg_catalog.sha256(pg_catalog.convert_to('TIVM/SOURCE_ASSET_IDENTITY','UTF8')||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)
  ||ingestion.uint16_be_v1(1)||ingestion.lp_utf8_v1(kind)||pg_catalog.decode('01','hex')||ingestion.uint16_be_v1(1)||entry);
END $$;
"""


def _refuse_hostname_branch_rows(message: str) -> None:
    """Falla cerrado si una fila OpenVAS persistida depende de la otra definición."""
    if context.is_offline_mode():
        op.execute(f"""
DO $$
BEGIN
 IF ({_HOSTNAME_BRANCH_ROWS_SQL}) THEN RAISE EXCEPTION '{message}'; END IF;
END $$;
""")
    elif op.get_bind().scalar(sa.text(_HOSTNAME_BRANCH_ROWS_SQL)):
        raise RuntimeError(message)


def upgrade() -> None:
    _require("20260920_0033", "upgrade")
    _refuse_hostname_branch_rows(_HOSTNAME_BRANCH_UPGRADE_ERROR)
    op.execute(_OPENVAS_ASSET_IDENTITY_IP_ONLY)
    op.execute("""
DO $$
DECLARE source_id uuid; contract_id uuid;
BEGIN
 IF EXISTS(SELECT 1 FROM source.source_systems WHERE code='GREENBONE_OPENVAS') THEN
  RAISE EXCEPTION 'OpenVAS CSV source catalog conflicts with existing state';
 END IF;
 INSERT INTO source.source_systems(code,display_name,source_kind)
 VALUES('GREENBONE_OPENVAS','Greenbone OpenVAS','FILE') RETURNING id INTO source_id;
 INSERT INTO source.source_contracts(
  source_system_id,contract_code,contract_version,format_kind,normalized_schema_version,
  parser_key,parser_version,supports_strong_source_asset_id,descriptor_hash,status)
 VALUES(source_id,'OPENVAS_CSV',1,'CSV',1,'openvas-csv','1.0.0',false,
  decode('87a452a274841ef5c849cea2636beb6161df90d07f06ca68d58754e7ea7555e5','hex'),'ACTIVE')
 RETURNING id INTO contract_id;
 INSERT INTO source.source_contract_universal_bindings(
  source_contract_id,binding_version,manifest_key,manifest_version,
  source_contract_family,source_contract_version,source_contract_descriptor_sha256,
  binding_descriptor_sha256,status,created_by_revision)
 VALUES(contract_id,1,'OPENVAS_CSV_V1',1,'OPENVAS_CSV_V1',1,
  decode('87a452a274841ef5c849cea2636beb6161df90d07f06ca68d58754e7ea7555e5','hex'),
  sha256(convert_to('TIVM/OPENVAS_CSV_BINDING_V1','UTF8')),'ENABLED','20260922_0034');
END $$;
""")
    op.execute("""
CREATE FUNCTION source.is_openvas_csv_contract_enabled_v1(p_contract uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT EXISTS(
  SELECT 1 FROM source.source_contract_universal_bindings b
  JOIN source.source_contracts c ON c.id=b.source_contract_id
  WHERE c.id=p_contract AND c.status='ACTIVE' AND c.format_kind='CSV'
   AND c.parser_key='openvas-csv'
   AND c.descriptor_hash=decode('87a452a274841ef5c849cea2636beb6161df90d07f06ca68d58754e7ea7555e5','hex')
   AND b.status='ENABLED' AND b.manifest_key='OPENVAS_CSV_V1' AND b.manifest_version=1
 )
$$;
ALTER FUNCTION source.is_openvas_csv_contract_enabled_v1(uuid) OWNER TO tivm_core_migrator;
REVOKE ALL ON FUNCTION source.is_openvas_csv_contract_enabled_v1(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION source.is_openvas_csv_contract_enabled_v1(uuid) TO tivm_core_app;
""")
    op.execute("""
CREATE TABLE asset.openvas_contextual_bindings (
 tenant_id uuid NOT NULL,
 source_instance_id uuid NOT NULL,
 source_namespace varchar(128) NOT NULL,
 canonical_ip varchar(45) NOT NULL,
 identity_version smallint NOT NULL,
 identity_sha256 bytea NOT NULL,
 asset_id uuid NOT NULL,
 resolution_basis varchar(48) NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CONSTRAINT pk_openvas_contextual_bindings PRIMARY KEY (tenant_id,identity_sha256),
 CONSTRAINT uq_openvas_contextual_scope UNIQUE (tenant_id,source_instance_id,source_namespace,canonical_ip),
 CONSTRAINT fk_openvas_binding_source FOREIGN KEY (tenant_id,source_instance_id) REFERENCES source.source_instances(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_openvas_binding_asset FOREIGN KEY (tenant_id,asset_id) REFERENCES asset.assets(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT ck_openvas_binding_basis CHECK (identity_version=1 AND resolution_basis='OPENVAS_CONTEXTUAL_IP_V1' AND octet_length(identity_sha256)=32),
 CONSTRAINT ck_openvas_binding_ip CHECK (canonical_ip=host(canonical_ip::inet) AND char_length(btrim(source_namespace)) BETWEEN 1 AND 128)
);
CREATE INDEX ix_openvas_binding_asset ON asset.openvas_contextual_bindings(tenant_id,asset_id);

CREATE TABLE knowledge.openvas_definitions (
 tenant_id uuid NOT NULL,
 definition_identity_sha256 bytea NOT NULL,
 nvt_oid varchar(128) NOT NULL,
 title varchar(500),
 description text,
 impact text,
 recommendation text,
 family varchar(256),
 reported_severity varchar(64),
 first_staging_record_id uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CONSTRAINT pk_openvas_definitions PRIMARY KEY (tenant_id,definition_identity_sha256),
 CONSTRAINT uq_openvas_definitions_oid UNIQUE (tenant_id,nvt_oid),
 CONSTRAINT fk_openvas_definition_tenant FOREIGN KEY (tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_openvas_definition_canonical FOREIGN KEY (tenant_id,first_staging_record_id) REFERENCES ingestion.staging_canonical_observations(tenant_id,staging_record_id) ON DELETE RESTRICT,
 CONSTRAINT ck_openvas_definition_identity CHECK (octet_length(definition_identity_sha256)=32 AND nvt_oid ~ '^1[.]3[.]6[.]1[.]4[.]1[.]25623[.]1[.]0[.][0-9]+$')
);

CREATE TABLE ingestion.openvas_publications (
 tenant_id uuid NOT NULL,
 snapshot_id uuid NOT NULL,
 batch_id uuid NOT NULL,
 state varchar(16) NOT NULL,
 created_by_principal_id uuid NOT NULL,
 actionable_count integer NOT NULL,
 informational_count integer NOT NULL,
 assets_created integer NOT NULL,
 assets_reused integer NOT NULL,
 definitions_created integer NOT NULL,
 definitions_reused integer NOT NULL,
 findings_created integer NOT NULL,
 findings_reused integer NOT NULL,
 observations_created integer NOT NULL,
 observations_reused integer NOT NULL,
 duplicate_count integer NOT NULL,
 not_published_count integer NOT NULL,
 committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CONSTRAINT pk_openvas_publications PRIMARY KEY (tenant_id,snapshot_id),
 CONSTRAINT uq_openvas_publications_batch UNIQUE (tenant_id,batch_id),
 CONSTRAINT fk_openvas_publication_snapshot FOREIGN KEY (tenant_id,snapshot_id) REFERENCES ingestion.technical_snapshots_v2(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_openvas_publication_batch FOREIGN KEY (tenant_id,batch_id) REFERENCES ingestion.import_batches(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_openvas_publication_actor FOREIGN KEY (created_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT ck_openvas_publication_state CHECK (state='PUBLISHED'),
 CONSTRAINT ck_openvas_publication_counts CHECK (actionable_count>=0 AND informational_count>=0 AND assets_created>=0 AND assets_reused>=0 AND definitions_created>=0 AND definitions_reused>=0 AND findings_created>=0 AND findings_reused>=0 AND observations_created>=0 AND observations_reused>=0 AND duplicate_count>=0 AND not_published_count>=0)
);

CREATE TABLE ingestion.openvas_observation_lineage (
 tenant_id uuid NOT NULL,
 snapshot_id uuid NOT NULL,
 staging_record_id uuid NOT NULL,
 observation_id uuid NOT NULL,
 published_classification varchar(16) NOT NULL,
 replay_state varchar(24) NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CONSTRAINT pk_openvas_observation_lineage PRIMARY KEY (tenant_id,staging_record_id),
 CONSTRAINT fk_openvas_lineage_member FOREIGN KEY (tenant_id,snapshot_id,staging_record_id) REFERENCES ingestion.technical_snapshot_v2_record_members(tenant_id,snapshot_id,staging_record_id) ON DELETE RESTRICT,
 CONSTRAINT fk_openvas_lineage_observation FOREIGN KEY (tenant_id,observation_id) REFERENCES detection.observations(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT ck_openvas_lineage_classification CHECK (published_classification IN ('ACTIONABLE','INFORMATIONAL')),
 CONSTRAINT ck_openvas_lineage_replay CHECK (replay_state IN ('NEW','DUPLICATE','EVIDENCE_VARIANT'))
);
CREATE INDEX ix_openvas_lineage_observation ON ingestion.openvas_observation_lineage(tenant_id,observation_id);
CREATE INDEX ix_openvas_lineage_snapshot ON ingestion.openvas_observation_lineage(tenant_id,snapshot_id);

CREATE FUNCTION ingestion.check_openvas_observation_lineage() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE source_row record;
BEGIN
 SELECT c.processability_state,c.manifest_key,c.manifest_version,c.source_instance_id,c.source_namespace,
        c.source_occurrence_identity_sha256,s.state AS snapshot_state,
        CASE WHEN jsonb_array_length(convert_from(c.canonical_envelope_bytes,'UTF8')::jsonb->'cve_ids')>0
             THEN 'ACTIONABLE' ELSE 'INFORMATIONAL' END AS expected_classification,
        o.provenance_version,o.publication_status,o.source_instance_id AS observation_source_instance_id,
        o.source_namespace AS observation_namespace,o.source_occurrence_identity_sha256 AS observation_occurrence,
        o.normalized_finding_type AS observation_classification,
        f.finding_type AS finding_type
 INTO source_row
 FROM ingestion.staging_canonical_observations c
 JOIN ingestion.technical_snapshots_v2 s ON (s.tenant_id,s.id)=(NEW.tenant_id,NEW.snapshot_id)
 JOIN detection.observations o ON (o.tenant_id,o.id)=(NEW.tenant_id,NEW.observation_id)
 JOIN finding.findings f ON (f.tenant_id,f.id)=(o.tenant_id,o.finding_id)
 WHERE (c.tenant_id,c.staging_record_id)=(NEW.tenant_id,NEW.staging_record_id);
 IF NOT FOUND OR source_row.processability_state<>'PROCESSABLE'
 OR source_row.manifest_key<>'OPENVAS_CSV_V1' OR source_row.manifest_version<>1
 OR source_row.snapshot_state<>'FINALIZED' OR source_row.provenance_version<>2
 OR source_row.publication_status<>'PUBLISHED'
 OR source_row.source_instance_id IS DISTINCT FROM source_row.observation_source_instance_id
 OR source_row.source_namespace IS DISTINCT FROM source_row.observation_namespace
 OR source_row.source_occurrence_identity_sha256 IS DISTINCT FROM source_row.observation_occurrence
 OR NEW.published_classification IS DISTINCT FROM source_row.expected_classification
 OR NOT (
    NEW.published_classification IS NOT DISTINCT FROM source_row.observation_classification
    -- Variante de evidencia que incorpora CVE: la Observation conserva su clasificación
    -- histórica y el lineage nuevo registra ACTIONABLE sobre un Finding ya promovido.
    OR (NEW.replay_state IN ('EVIDENCE_VARIANT','DUPLICATE')
        AND source_row.observation_classification='INFORMATIONAL'
        AND NEW.published_classification='ACTIONABLE'
        AND source_row.finding_type IS NOT DISTINCT FROM 'ACTIONABLE'))
 THEN RAISE EXCEPTION 'OpenVAS lineage mismatch'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION ingestion.check_openvas_observation_lineage() FROM PUBLIC;
CREATE TRIGGER trg_openvas_lineage_valid BEFORE INSERT ON ingestion.openvas_observation_lineage FOR EACH ROW EXECUTE FUNCTION ingestion.check_openvas_observation_lineage();

CREATE OR REPLACE FUNCTION finding.guard_finding_identity() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF ROW(NEW.id,NEW.tenant_id,NEW.asset_id,NEW.identity_status,NEW.identity_basis,
        NEW.deduplication_key,NEW.deduplication_version,NEW.definition_identity_version,
        NEW.definition_identity_sha256,NEW.exposure_identity_version,NEW.exposure_identity_sha256,
        NEW.finding_identity_scheme,NEW.finding_identity_version,NEW.finding_identity_sha256)
 IS DISTINCT FROM
    ROW(OLD.id,OLD.tenant_id,OLD.asset_id,OLD.identity_status,OLD.identity_basis,
        OLD.deduplication_key,OLD.deduplication_version,OLD.definition_identity_version,
        OLD.definition_identity_sha256,OLD.exposure_identity_version,OLD.exposure_identity_sha256,
        OLD.finding_identity_scheme,OLD.finding_identity_version,OLD.finding_identity_sha256)
 THEN RAISE EXCEPTION 'finding identity is immutable' USING ERRCODE='23000'; END IF;
 IF NEW.finding_type IS DISTINCT FROM OLD.finding_type
    AND NOT (OLD.finding_type='INFORMATIONAL' AND NEW.finding_type='ACTIONABLE'
             -- IS NOT DISTINCT FROM: los Findings legacy tienen scheme NULL y deben rechazarse.
             AND OLD.finding_identity_scheme IS NOT DISTINCT FROM 'UNIVERSAL_FINDING'
             AND OLD.finding_identity_version IS NOT DISTINCT FROM 2)
 THEN RAISE EXCEPTION 'finding classification transition is forbidden' USING ERRCODE='23000'; END IF;
 RETURN NEW;
END $$;

-- Una publicación OpenVAS confirmada es la frontera irreversible del ciclo legacy:
-- ni el batch ni sus staging records pueden volver a mutar después de publicar.
CREATE FUNCTION ingestion.reject_openvas_published_batch_mutation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE target_batch uuid;
BEGIN
 IF TG_TABLE_NAME='import_batches' THEN target_batch := OLD.id;
 ELSE target_batch := OLD.batch_id;
 END IF;
 IF EXISTS(SELECT 1 FROM ingestion.openvas_publications p
  WHERE p.tenant_id=OLD.tenant_id AND p.batch_id=target_batch AND p.state='PUBLISHED') THEN
  RAISE EXCEPTION 'OpenVAS published import is immutable' USING ERRCODE='55000';
 END IF;
 RETURN NEW;
END $$;
ALTER FUNCTION ingestion.reject_openvas_published_batch_mutation() OWNER TO tivm_core_migrator;
REVOKE ALL ON FUNCTION ingestion.reject_openvas_published_batch_mutation() FROM PUBLIC;
CREATE TRIGGER trg_import_batches_openvas_published BEFORE UPDATE ON ingestion.import_batches FOR EACH ROW EXECUTE FUNCTION ingestion.reject_openvas_published_batch_mutation();
CREATE TRIGGER trg_staging_records_openvas_published BEFORE UPDATE ON ingestion.staging_records FOR EACH ROW EXECUTE FUNCTION ingestion.reject_openvas_published_batch_mutation();
""")
    for schema, table in (
        ("asset", "openvas_contextual_bindings"),
        ("knowledge", "openvas_definitions"),
        ("ingestion", "openvas_publications"),
        ("ingestion", "openvas_observation_lineage"),
    ):
        op.execute(f"ALTER TABLE {schema}.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {schema}.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY p_{table}_app ON {schema}.{table} TO tivm_core_app USING (tenant_id=iam.current_tenant_id()) WITH CHECK (tenant_id=iam.current_tenant_id())"
        )
        op.execute(
            f"CREATE POLICY p_{table}_migrator ON {schema}.{table} TO tivm_core_migrator USING (true) WITH CHECK (true)"
        )
        op.execute(f"REVOKE ALL ON TABLE {schema}.{table} FROM PUBLIC,tivm_core_app")
        op.execute(f"GRANT SELECT,INSERT ON TABLE {schema}.{table} TO tivm_core_app")
        if table != "openvas_publications":
            op.execute(
                f"CREATE TRIGGER trg_{table}_append_only BEFORE UPDATE OR DELETE ON {schema}.{table} FOR EACH ROW EXECUTE FUNCTION ingestion.reject_append_only_v2()"
            )
    op.execute("ALTER TABLE ingestion.openvas_publications OWNER TO tivm_core_migrator")
    op.execute("ALTER TABLE ingestion.openvas_observation_lineage OWNER TO tivm_core_migrator")
    op.execute("ALTER TABLE asset.openvas_contextual_bindings OWNER TO tivm_core_migrator")
    op.execute("ALTER TABLE knowledge.openvas_definitions OWNER TO tivm_core_migrator")
    op.execute(
        "ALTER FUNCTION ingestion.check_openvas_observation_lineage() OWNER TO tivm_core_migrator"
    )
    op.execute(
        "GRANT EXECUTE ON FUNCTION detection.insert_observation_references_v1(uuid,uuid,jsonb) TO tivm_core_app"
    )


_DEPENDENT_DATA_SQL = """
SELECT EXISTS(SELECT 1 FROM asset.openvas_contextual_bindings)
 OR EXISTS(SELECT 1 FROM knowledge.openvas_definitions)
 OR EXISTS(SELECT 1 FROM ingestion.openvas_publications)
 OR EXISTS(SELECT 1 FROM ingestion.openvas_observation_lineage)
"""
_SOURCE_INSTANCES_SQL = """
SELECT EXISTS(SELECT 1 FROM source.source_instances i JOIN source.source_systems s
 ON s.id=i.source_system_id WHERE s.code='GREENBONE_OPENVAS')
"""


def downgrade() -> None:
    _require("20260922_0034", "downgrade")
    if context.is_offline_mode():
        op.execute(f"""
DO $$
BEGIN
 IF ({_DEPENDENT_DATA_SQL}) THEN
  RAISE EXCEPTION '0034 downgrade refused: OpenVAS publication data exists';
 END IF;
 IF ({_SOURCE_INSTANCES_SQL}) THEN
  RAISE EXCEPTION '0034 downgrade refused: OpenVAS source instances exist';
 END IF;
END $$;
""")
    else:
        if op.get_bind().scalar(sa.text(_DEPENDENT_DATA_SQL)):
            raise RuntimeError("0034 downgrade refused: OpenVAS publication data exists")
        if op.get_bind().scalar(sa.text(_SOURCE_INSTANCES_SQL)):
            raise RuntimeError("0034 downgrade refused: OpenVAS source instances exist")
    _refuse_hostname_branch_rows(_HOSTNAME_BRANCH_DOWNGRADE_ERROR)
    op.execute(_OPENVAS_ASSET_IDENTITY_0033)
    op.execute(
        "DROP TRIGGER trg_staging_records_openvas_published ON ingestion.staging_records RESTRICT"
    )
    op.execute(
        "DROP TRIGGER trg_import_batches_openvas_published ON ingestion.import_batches RESTRICT"
    )
    op.execute("DROP FUNCTION ingestion.reject_openvas_published_batch_mutation() RESTRICT")
    op.execute("""
CREATE OR REPLACE FUNCTION finding.guard_finding_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN IF ROW(NEW.id,NEW.tenant_id,NEW.asset_id,NEW.finding_type,NEW.identity_status,NEW.identity_basis,NEW.deduplication_key,NEW.deduplication_version,NEW.definition_identity_version,NEW.definition_identity_sha256,NEW.exposure_identity_version,NEW.exposure_identity_sha256,NEW.finding_identity_scheme,NEW.finding_identity_version,NEW.finding_identity_sha256) IS DISTINCT FROM ROW(OLD.id,OLD.tenant_id,OLD.asset_id,OLD.finding_type,OLD.identity_status,OLD.identity_basis,OLD.deduplication_key,OLD.deduplication_version,OLD.definition_identity_version,OLD.definition_identity_sha256,OLD.exposure_identity_version,OLD.exposure_identity_sha256,OLD.finding_identity_scheme,OLD.finding_identity_version,OLD.finding_identity_sha256) THEN RAISE EXCEPTION 'finding identity is immutable' USING ERRCODE='23000'; END IF; RETURN NEW; END $$;
""")
    op.execute(
        "REVOKE EXECUTE ON FUNCTION detection.insert_observation_references_v1(uuid,uuid,jsonb) FROM tivm_core_app"
    )
    op.execute(
        "REVOKE EXECUTE ON FUNCTION source.is_openvas_csv_contract_enabled_v1(uuid) "
        "FROM tivm_core_app"
    )
    op.execute("DROP FUNCTION source.is_openvas_csv_contract_enabled_v1(uuid) RESTRICT")
    for schema, table in (
        ("ingestion", "openvas_observation_lineage"),
        ("ingestion", "openvas_publications"),
        ("knowledge", "openvas_definitions"),
        ("asset", "openvas_contextual_bindings"),
    ):
        op.execute(f"DROP TABLE {schema}.{table} RESTRICT")
    op.execute("DROP FUNCTION ingestion.check_openvas_observation_lineage() RESTRICT")
    # El catálogo 0032 es append-only para DML; el downgrade transaccional retira
    # exclusivamente el binding sembrado por esta revisión y restaura el trigger.
    op.execute(
        "ALTER TABLE source.source_contract_universal_bindings "
        "DISABLE TRIGGER trg_source_contract_univ_lifecycle"
    )
    op.execute("""
DO $$
DECLARE source_id uuid; contract_id uuid;
BEGIN
 SELECT id INTO source_id FROM source.source_systems WHERE code='GREENBONE_OPENVAS'
  AND display_name='Greenbone OpenVAS' AND source_kind='FILE';
 SELECT id INTO contract_id FROM source.source_contracts WHERE source_system_id=source_id
  AND contract_code='OPENVAS_CSV' AND contract_version=1 AND format_kind='CSV'
  AND descriptor_hash=decode('87a452a274841ef5c849cea2636beb6161df90d07f06ca68d58754e7ea7555e5','hex');
 IF source_id IS NULL OR contract_id IS NULL OR NOT EXISTS(
  SELECT 1 FROM source.source_contract_universal_bindings WHERE source_contract_id=contract_id
   AND created_by_revision='20260922_0034' AND manifest_key='OPENVAS_CSV_V1'
 ) THEN RAISE EXCEPTION 'OpenVAS catalog downgrade mismatch'; END IF;
 DELETE FROM source.source_contract_universal_bindings WHERE source_contract_id=contract_id
  AND created_by_revision='20260922_0034';
 DELETE FROM source.source_contracts WHERE id=contract_id;
 DELETE FROM source.source_systems WHERE id=source_id;
END $$;
""")
    op.execute(
        "ALTER TABLE source.source_contract_universal_bindings "
        "ENABLE TRIGGER trg_source_contract_univ_lifecycle"
    )
