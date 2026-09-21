# ruff: noqa: E501
"""Materializa canonical rows CSV multiescáner sobre el fundamento 0032.

Revision ID: 20260920_0033
Revises: 20260829_0032
Create Date: 2026-09-20 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260920_0033"
down_revision: str | Sequence[str] | None = "20260829_0032"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "tivm_core_app"
MIGRATOR_ROLE = "tivm_core_migrator"
AUTHORITY_HASH = "f964c0f15e540074ee4182a299b7b5163e8ac30091522274ded83354a3434072"
CONTRACT_HASH = "87a452a274841ef5c849cea2636beb6161df90d07f06ca68d58754e7ea7555e5"
MAPPING_HASH = "87128023c5741773ecfa9832aa916be58a36ff8e488c63c59d23100e9a246018"
SELECTOR_HASH = "d1532a7caac964fe5ce66ded07bbd9804d7c2dcb02d5d731bc18769f7bb123c8"
MANIFEST_HASH = "2457601d870750e32387fb760a6252530eebaad780d516d7662d38207e4e9d89"
COMPATIBILITY_HASH = "7abdb4342a7550d750f4451cb53afa052c4163c7489e083fb999c6f6c81db3a9"

ISSUE_CODES = (
    "UNSUPPORTED_SOURCE_CONTRACT",
    "SOURCE_CONTRACT_VERSION_INCOMPATIBLE",
    "AUTHORITY_NOT_AUTHORIZED",
    "REQUIRED_FIELD_INVALID",
    "IDENTITY_VERSION_UNSUPPORTED",
    "DEFINITION_IDENTITY_UNAVAILABLE",
    "SOURCE_ASSET_IDENTITY_UNAVAILABLE",
    "OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE",
    "CLASSIFICATION_PROJECTION_NOT_EVALUABLE",
    "SOURCE_TIMEZONE_UNSPECIFIED",
    "SOURCE_TIMESTAMP_INCONSISTENT",
    "EVIDENCE_EXTERNALIZED",
    "MULTIPLE_CVE_ASSOCIATIONS",
    "MISSING_OCCURRENCE_BASIS",
    "INVALID_SOURCE_OCCURRENCE_ID",
    "INVALID_SOURCE_RUN_ID",
    "INVALID_SOURCE_OBSERVED_AT",
    "AMBIGUOUS_OCCURRENCE_BASIS",
    "EVIDENCE_VARIANT",
    "CANONICAL_VARIANT",
)
OLD_ISSUE_CODES = ISSUE_CODES[:13]


def _require(expected: str, operation: str) -> None:
    if context.is_offline_mode():
        return
    bind = op.get_bind()
    bind.execute(
        sa.text("SELECT pg_advisory_xact_lock(hashtextextended('TIVM/ALEMBIC/20260920_0033',0))")
    )
    user, current, has_base = bind.execute(
        sa.text(
            "SELECT current_user,(SELECT version_num FROM alembic_version),"
            "to_regprocedure('ingestion.finalize_technical_snapshot_v2(uuid,uuid,bytea,uuid)') IS NOT NULL"
        )
    ).one()
    if user != MIGRATOR_ROLE or current != expected or not has_base:
        raise RuntimeError(f"0033 {operation} preflight failed")


def _quoted(values: tuple[str, ...]) -> str:
    return ",".join(f"'{value}'" for value in values)


def upgrade() -> None:
    _require("20260829_0032", "upgrade")
    op.execute(f"""
INSERT INTO ingestion.definition_authority_registry(
 authority_key,registry_version,definition_kind,id_normalizer_key,id_normalizer_version,
 uniqueness_guarantee,compatibility_key,descriptor_sha256,status,version_no,created_by_revision)
VALUES('GREENBONE_NVT_CATALOG',1,'SCANNER_VULNERABILITY_DEFINITION','GREENBONE_NVT_OID_V1',1,
 'GLOBAL_STABLE_CATALOG','GREENBONE_NVT_CATALOG_V1',decode('{AUTHORITY_HASH}','hex'),'ACTIVE',1,'20260920_0033');

INSERT INTO ingestion.universal_source_manifests(
 manifest_key,manifest_version,source_tool_key,source_contract_family,source_contract_version,
 authority_key,authority_registry_version,definition_kind,parser_key,parser_version,mapping_key,
 mapping_version,mapping_descriptor_sha256,canonical_schema_version,raw_record_hash_version,
 validation_fingerprint_version,source_record_fingerprint_version,source_asset_identity_version,
 source_asset_selector_sha256,occurrence_strategy,occurrence_identity_version,
 occurrence_fingerprint_version,definition_identity_version,exposure_identity_version,
 finding_identity_version,descriptor_sha256,compatibility_sha256,status,version_no,created_by_revision)
VALUES('OPENVAS_CSV_V1',1,'GREENBONE_OPENVAS','OPENVAS_CSV_V1',1,
 'GREENBONE_NVT_CATALOG',1,'SCANNER_VULNERABILITY_DEFINITION','openvas-csv','1.0.0',
 'OPENVAS_CSV_MAPPING',1,decode('{MAPPING_HASH}','hex'),1,1,1,NULL,1,
 decode('{SELECTOR_HASH}','hex'),'STRONG_ID',1,NULL,1,1,2,
 decode('{MANIFEST_HASH}','hex'),decode('{COMPATIBILITY_HASH}','hex'),'APPROVED',1,'20260920_0033');

ALTER TABLE ingestion.staging_canonical_observations
 ADD COLUMN normalized_source_occurrence_id varchar(512),
 ADD COLUMN source_finding_identity_version smallint,
 ADD COLUMN source_finding_identity_sha256 bytea,
 ADD COLUMN evidence_fingerprint_version smallint,
 ADD COLUMN evidence_fingerprint_sha256 bytea,
 ADD COLUMN material_fingerprint_version smallint,
 ADD COLUMN material_fingerprint_sha256 bytea;
ALTER TABLE ingestion.staging_canonical_observations DROP CONSTRAINT ck_stg_canon_schema;
ALTER TABLE ingestion.staging_canonical_observations ADD CONSTRAINT ck_stg_canon_schema CHECK(
 schema_version=1 AND canonicalization_version=1
 AND canonicalization_key IN ('CANONICAL_SECURITY_OBSERVATION','TIVM_MULTISCANNER_CSV_CANONICAL_ROW')
 AND assessment_type IN ('VULNERABILITY_SCAN','WEB_APPLICATION_SCAN','PENETRATION_TEST','CONFIGURATION_ASSESSMENT'));
ALTER TABLE ingestion.staging_canonical_observations DROP CONSTRAINT ck_stg_canon_occurrence_strategy;
ALTER TABLE ingestion.staging_canonical_observations ADD CONSTRAINT ck_stg_canon_occurrence_strategy CHECK(
 occurrence_strategy IN ('STRONG_ID','FINGERPRINT','NONE') AND (
  (occurrence_strategy='STRONG_ID' AND source_occurrence_identity_version>=1 AND octet_length(source_occurrence_identity_sha256)=32 AND source_occurrence_fingerprint_version IS NULL AND source_occurrence_fingerprint_sha256 IS NULL)
  OR (occurrence_strategy='FINGERPRINT' AND source_occurrence_identity_version IS NULL AND source_occurrence_identity_sha256 IS NULL AND source_occurrence_fingerprint_version>=1 AND octet_length(source_occurrence_fingerprint_sha256)=32)
  OR (canonicalization_key='TIVM_MULTISCANNER_CSV_CANONICAL_ROW' AND processability_state='NOT_PROCESSABLE' AND occurrence_strategy='NONE' AND source_occurrence_identity_version IS NULL AND source_occurrence_identity_sha256 IS NULL AND source_occurrence_fingerprint_version IS NULL AND source_occurrence_fingerprint_sha256 IS NULL)
  OR (processability_state='NOT_PROCESSABLE' AND occurrence_strategy IN ('STRONG_ID','FINGERPRINT'))));
ALTER TABLE ingestion.staging_canonical_observations ADD CONSTRAINT ck_stg_canon_multiscanner_shape CHECK(
 (canonicalization_key='CANONICAL_SECURITY_OBSERVATION' AND normalized_source_occurrence_id IS NULL AND source_finding_identity_version IS NULL AND source_finding_identity_sha256 IS NULL AND evidence_fingerprint_version IS NULL AND evidence_fingerprint_sha256 IS NULL AND material_fingerprint_version IS NULL AND material_fingerprint_sha256 IS NULL)
 OR (canonicalization_key='TIVM_MULTISCANNER_CSV_CANONICAL_ROW'
  AND material_fingerprint_version=1 AND octet_length(material_fingerprint_sha256)=32
  AND ((source_finding_identity_version IS NULL AND source_finding_identity_sha256 IS NULL) OR (source_finding_identity_version=1 AND octet_length(source_finding_identity_sha256)=32))
  AND ((evidence_fingerprint_version IS NULL AND evidence_fingerprint_sha256 IS NULL) OR (evidence_fingerprint_version=1 AND octet_length(evidence_fingerprint_sha256)=32))
  AND ((source_occurrence_identity_version IS NULL AND normalized_source_occurrence_id IS NULL) OR (source_occurrence_identity_version=1 AND normalized_source_occurrence_id IS NOT NULL))));
CREATE INDEX ix_stg_canon_source_finding_identity ON ingestion.staging_canonical_observations(tenant_id,source_instance_id,source_namespace,source_finding_identity_version,source_finding_identity_sha256) WHERE source_finding_identity_sha256 IS NOT NULL;
CREATE INDEX ix_stg_canon_material_identity ON ingestion.staging_canonical_observations(tenant_id,material_fingerprint_version,material_fingerprint_sha256) WHERE material_fingerprint_sha256 IS NOT NULL;

ALTER TABLE ingestion.staging_issues DROP CONSTRAINT ck_staging_issues_universal_code;
ALTER TABLE ingestion.staging_issues ADD CONSTRAINT ck_staging_issues_universal_code CHECK(issue_sequence IS NULL OR issue_code IN ({_quoted(ISSUE_CODES)}));
""")
    op.execute(r"""
CREATE TABLE ingestion.multiscanner_csv_source_timestamps(
 tenant_id uuid NOT NULL,staging_record_id uuid NOT NULL,timestamp_key varchar(128) NOT NULL,
 presence_state varchar(16) NOT NULL,local_datetime timestamp(6) without time zone,zone_basis varchar(24),
 offset_text varchar(16),zone_name varchar(64),instant_utc timestamptz(6),precision varchar(16),
 source_text_sha256 bytea,created_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,
 CONSTRAINT pk_multiscanner_csv_timestamps PRIMARY KEY(tenant_id,staging_record_id,timestamp_key),
 CONSTRAINT fk_multiscanner_csv_timestamp_row FOREIGN KEY(tenant_id,staging_record_id) REFERENCES ingestion.staging_canonical_observations(tenant_id,staging_record_id) ON DELETE RESTRICT,
 CONSTRAINT ck_multiscanner_csv_timestamp_key CHECK(char_length(btrim(timestamp_key)) BETWEEN 1 AND 128),
 CONSTRAINT ck_multiscanner_csv_timestamp_presence CHECK(presence_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE')),
 CONSTRAINT ck_multiscanner_csv_timestamp_zone CHECK(zone_basis IS NULL OR zone_basis IN ('UNSPECIFIED','EXPLICIT_ZONE','EXPLICIT_OFFSET','CONTRACT_DECLARED')),
 CONSTRAINT ck_multiscanner_csv_timestamp_offset CHECK(offset_text IS NULL OR offset_text ~ '^[+-][0-9]{2}:[0-9]{2}$'),
 CONSTRAINT ck_multiscanner_csv_timestamp_hash CHECK(source_text_sha256 IS NULL OR octet_length(source_text_sha256)=32),
 CONSTRAINT ck_multiscanner_csv_timestamp_shape CHECK(
  (presence_state='PRESENT' AND local_datetime IS NOT NULL AND zone_basis IS NOT NULL AND precision IN ('DATE','MINUTE','SECOND','MICROSECOND') AND octet_length(source_text_sha256)=32)
  OR (presence_state<>'PRESENT' AND local_datetime IS NULL AND zone_basis IS NULL AND offset_text IS NULL AND zone_name IS NULL AND instant_utc IS NULL AND precision IS NULL AND source_text_sha256 IS NULL)),
 CONSTRAINT ck_multiscanner_csv_timestamp_unspecified CHECK(zone_basis IS DISTINCT FROM 'UNSPECIFIED' OR (offset_text IS NULL AND zone_name IS NULL AND instant_utc IS NULL)));
CREATE INDEX ix_multiscanner_csv_timestamp_row ON ingestion.multiscanner_csv_source_timestamps(tenant_id,staging_record_id);
CREATE TRIGGER trg_multiscanner_csv_timestamp_append_only BEFORE UPDATE OR DELETE ON ingestion.multiscanner_csv_source_timestamps FOR EACH ROW EXECUTE FUNCTION ingestion.reject_append_only_v2();
ALTER TABLE ingestion.multiscanner_csv_source_timestamps ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingestion.multiscanner_csv_source_timestamps FORCE ROW LEVEL SECURITY;
CREATE POLICY multiscanner_csv_timestamps_migrator ON ingestion.multiscanner_csv_source_timestamps FOR ALL TO tivm_core_migrator USING(true) WITH CHECK(true);
CREATE POLICY multiscanner_csv_timestamps_app_select ON ingestion.multiscanner_csv_source_timestamps FOR SELECT TO tivm_core_app USING(tenant_id=iam.current_tenant_id());
REVOKE ALL ON TABLE ingestion.multiscanner_csv_source_timestamps FROM PUBLIC, tivm_core_app;
GRANT SELECT ON TABLE ingestion.multiscanner_csv_source_timestamps TO tivm_core_app;

CREATE FUNCTION ingestion.csv_strong_occurrence_identity_v1(p_contract text,p_contract_version integer,p_source_instance uuid,p_namespace text,p_occurrence text)
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.sha256(pg_catalog.convert_to('TIVM/CSV/STRONG_OCCURRENCE','UTF8')||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)
  ||ingestion.lp_utf8_v1(p_contract)||ingestion.uint16_be_v1(p_contract_version)||pg_catalog.uuid_send(p_source_instance)
  ||ingestion.lp_utf8_v1(p_namespace)||ingestion.lp_utf8_v1(p_occurrence))
$$;

CREATE FUNCTION ingestion.csv_source_finding_identity_v1(p_contract text,p_contract_version integer,p_source_instance uuid,p_namespace text,p_definition bytea,p_asset bytea,p_exposure bytea)
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.sha256(pg_catalog.convert_to('TIVM/CSV/SOURCE_FINDING_IDENTITY','UTF8')||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)
  ||ingestion.lp_utf8_v1(p_contract)||ingestion.uint16_be_v1(p_contract_version)||pg_catalog.uuid_send(p_source_instance)
  ||ingestion.lp_utf8_v1(p_namespace)||p_definition||p_asset||p_exposure)
$$;

CREATE FUNCTION ingestion.openvas_exposure_identity_v1(p_exposure jsonb) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.sha256(pg_catalog.convert_to('TIVM/EXPOSURE_IDENTITY','UTF8')||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)
  ||ingestion.identity_field_bytes_v1('port',p_exposure->'port'->>'state',p_exposure->'port'->'normalized','UINT16',true)
  ||ingestion.identity_field_bytes_v1('transport_protocol',p_exposure->'protocol'->>'state',p_exposure->'protocol'->'normalized','UTF8_STRING',true)
  ||ingestion.identity_field_bytes_v1('application_service','ABSENT',NULL,'UTF8_STRING',false)
  ||ingestion.identity_field_bytes_v1('url','ABSENT',NULL,'UTF8_STRING',false)
  ||ingestion.identity_field_bytes_v1('tls_enabled','ABSENT',NULL,'BOOLEAN',false)
  ||ingestion.identity_field_bytes_v1('protocol_name','ABSENT',NULL,'UTF8_STRING',false)
  ||ingestion.identity_field_bytes_v1('protocol_version','ABSENT',NULL,'UTF8_STRING',false))
$$;

CREATE FUNCTION ingestion.openvas_source_asset_identity_v1(p_selectors jsonb,p_namespace text) RETURNS bytea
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

CREATE FUNCTION ingestion.csv_evidence_fingerprint_v1(p_evidence jsonb,p_raw bytea) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
DECLARE ref jsonb;
BEGIN
 IF p_evidence->>'state'<>'PRESENT' AND NOT (p_evidence ? 'raw_reference') THEN RETURN NULL; END IF;
 IF p_evidence ? 'raw_reference' THEN
  ref:=p_evidence->'raw_reference';
  IF pg_catalog.sha256(p_raw)<>pg_catalog.decode(ref->>'sha256','hex') OR pg_catalog.octet_length(p_raw)<>(ref->>'size_bytes')::bigint THEN RAISE EXCEPTION 'private evidence mismatch'; END IF;
  RETURN pg_catalog.sha256(pg_catalog.convert_to('TIVM/CSV/EVIDENCE/PRIVATE','UTF8')||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)||pg_catalog.sha256(p_raw)||pg_catalog.int8send(pg_catalog.octet_length(p_raw)::bigint));
 END IF;
 IF pg_catalog.sha256(p_raw)<>pg_catalog.decode(p_evidence->>'raw_sha256','hex') THEN RAISE EXCEPTION 'inline evidence mismatch'; END IF;
 RETURN pg_catalog.sha256(pg_catalog.convert_to('TIVM/CSV/EVIDENCE/INLINE','UTF8')||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)||pg_catalog.int4send(pg_catalog.octet_length(p_raw))||p_raw);
END $$;

CREATE FUNCTION ingestion.multiscanner_material_projection_v1(p_row jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.jsonb_build_object(
  'asset_selectors',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('identifier_type',x->>'identifier_type','value',(x->'field')-ARRAY['raw_sha256','raw_reference']) ORDER BY n) FROM pg_catalog.jsonb_array_elements(p_row->'asset_selectors') WITH ORDINALITY q(x,n)),
  'contract_key',p_row->'contract'->>'key','contract_version',(p_row->'contract'->>'version')::integer,
  'cve_ids',p_row->'cve_ids','definition_id',(p_row->'definition'->'id')-ARRAY['raw_sha256','raw_reference'],
  'port',(p_row->'exposure'->'port')-ARRAY['raw_sha256','raw_reference'],'protocol',(p_row->'exposure'->'protocol')-ARRAY['raw_sha256','raw_reference'],
  'reported_severity',(p_row->'definition'->'reported_severity')-ARRAY['raw_sha256','raw_reference'],
  'semantic_fields',(SELECT pg_catalog.jsonb_object_agg(k,v-ARRAY['raw_sha256','raw_reference']) FROM pg_catalog.jsonb_each(p_row->'definition'->'semantic_fields') q(k,v)),
  'timestamps',(SELECT pg_catalog.jsonb_object_agg(k,pg_catalog.jsonb_build_object('local_datetime',COALESCE(v->>'local_datetime','ABSENT'),'state',v->'field'->>'state','zone_basis',COALESCE(v->>'zone_basis','ABSENT'))) FROM pg_catalog.jsonb_each(p_row->'occurrence'->'timestamps') q(k,v)),
  'title',(p_row->'definition'->'title')-ARRAY['raw_sha256','raw_reference'])
$$;

CREATE FUNCTION ingestion.multiscanner_material_fingerprint_v1(p_row jsonb) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.sha256(pg_catalog.convert_to('TIVM/CSV/CANONICAL_MATERIAL','UTF8')||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)
  ||pg_catalog.int4send(pg_catalog.octet_length(ingestion.canonical_json_bytes_v1(ingestion.multiscanner_material_projection_v1(p_row))))
  ||ingestion.canonical_json_bytes_v1(ingestion.multiscanner_material_projection_v1(p_row)))
$$;

REVOKE ALL ON FUNCTION ingestion.csv_strong_occurrence_identity_v1(text,integer,uuid,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION ingestion.csv_source_finding_identity_v1(text,integer,uuid,text,bytea,bytea,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION ingestion.openvas_exposure_identity_v1(jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION ingestion.openvas_source_asset_identity_v1(jsonb,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION ingestion.csv_evidence_fingerprint_v1(jsonb,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION ingestion.multiscanner_material_projection_v1(jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION ingestion.multiscanner_material_fingerprint_v1(jsonb) FROM PUBLIC;
""")
    _create_insert_function()
    op.execute(r"""
CREATE FUNCTION ingestion.compare_multiscanner_csv_replay_v1(p_tenant uuid,p_baseline uuid,p_candidate uuid)
RETURNS TABLE(record_sequence integer,replay_state text,replay_issue_codes text[]) LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF p_tenant IS DISTINCT FROM iam.current_tenant_id() THEN RAISE EXCEPTION 'tenant mismatch'; END IF;
 IF NOT EXISTS(SELECT 1 FROM ingestion.technical_snapshots_v2 WHERE tenant_id=p_tenant AND batch_id=p_baseline AND state='FINALIZED')
 OR NOT EXISTS(SELECT 1 FROM ingestion.technical_snapshots_v2 WHERE tenant_id=p_tenant AND batch_id=p_candidate AND state='FINALIZED') THEN RAISE EXCEPTION 'replay comparison requires finalized snapshots'; END IF;
 RETURN QUERY SELECT s.record_sequence,
  CASE WHEN c.processability_state='NOT_PROCESSABLE' THEN 'NOT_PROCESSABLE'
   WHEN NOT EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations b WHERE b.tenant_id=p_tenant AND b.batch_id=p_baseline AND b.processability_state='PROCESSABLE' AND b.source_finding_identity_sha256=c.source_finding_identity_sha256) THEN 'NEW'
   WHEN NOT EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations b WHERE b.tenant_id=p_tenant AND b.batch_id=p_baseline AND b.processability_state='PROCESSABLE' AND b.source_finding_identity_sha256=c.source_finding_identity_sha256 AND b.source_occurrence_identity_sha256=c.source_occurrence_identity_sha256) THEN 'REOBSERVED'
   WHEN EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations b WHERE b.tenant_id=p_tenant AND b.batch_id=p_baseline AND b.processability_state='PROCESSABLE' AND b.source_finding_identity_sha256=c.source_finding_identity_sha256 AND b.source_occurrence_identity_sha256=c.source_occurrence_identity_sha256 AND b.evidence_fingerprint_sha256 IS NOT DISTINCT FROM c.evidence_fingerprint_sha256 AND b.material_fingerprint_sha256 IS NOT DISTINCT FROM c.material_fingerprint_sha256) THEN 'DUPLICATE'
   ELSE 'EVIDENCE_VARIANT' END,
  CASE WHEN c.processability_state='NOT_PROCESSABLE' THEN ARRAY[]::text[]
   WHEN EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations b WHERE b.tenant_id=p_tenant AND b.batch_id=p_baseline AND b.processability_state='PROCESSABLE' AND b.source_finding_identity_sha256=c.source_finding_identity_sha256 AND b.source_occurrence_identity_sha256=c.source_occurrence_identity_sha256)
    AND NOT EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations b WHERE b.tenant_id=p_tenant AND b.batch_id=p_baseline AND b.processability_state='PROCESSABLE' AND b.source_finding_identity_sha256=c.source_finding_identity_sha256 AND b.source_occurrence_identity_sha256=c.source_occurrence_identity_sha256 AND b.evidence_fingerprint_sha256 IS NOT DISTINCT FROM c.evidence_fingerprint_sha256 AND b.material_fingerprint_sha256 IS NOT DISTINCT FROM c.material_fingerprint_sha256)
   THEN pg_catalog.array_remove(ARRAY[
    CASE WHEN EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations b WHERE b.tenant_id=p_tenant AND b.batch_id=p_baseline AND b.processability_state='PROCESSABLE' AND b.source_finding_identity_sha256=c.source_finding_identity_sha256 AND b.source_occurrence_identity_sha256=c.source_occurrence_identity_sha256 AND b.evidence_fingerprint_sha256 IS DISTINCT FROM c.evidence_fingerprint_sha256) THEN 'EVIDENCE_VARIANT' END,
    CASE WHEN EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations b WHERE b.tenant_id=p_tenant AND b.batch_id=p_baseline AND b.processability_state='PROCESSABLE' AND b.source_finding_identity_sha256=c.source_finding_identity_sha256 AND b.source_occurrence_identity_sha256=c.source_occurrence_identity_sha256 AND b.material_fingerprint_sha256 IS DISTINCT FROM c.material_fingerprint_sha256) THEN 'CANONICAL_VARIANT' END],NULL)
   ELSE ARRAY[]::text[] END
 FROM ingestion.staging_canonical_observations c JOIN ingestion.staging_records s ON (s.tenant_id,s.id)=(c.tenant_id,c.staging_record_id)
 WHERE c.tenant_id=p_tenant AND c.batch_id=p_candidate ORDER BY s.record_sequence;
END $$;
REVOKE ALL ON FUNCTION ingestion.insert_multiscanner_csv_row_v1(uuid,uuid,uuid,bytea,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION ingestion.compare_multiscanner_csv_replay_v1(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ingestion.insert_multiscanner_csv_row_v1(uuid,uuid,uuid,bytea,bytea) TO tivm_core_app;
GRANT EXECUTE ON FUNCTION ingestion.compare_multiscanner_csv_replay_v1(uuid,uuid,uuid) TO tivm_core_app;
""")


def _create_insert_function() -> None:
    op.execute(f"""
CREATE FUNCTION ingestion.insert_multiscanner_csv_row_v1(p_tenant uuid,p_batch uuid,p_staging uuid,p_canonical_bytes bytea,p_evidence_raw bytea)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE row_json jsonb; ctx record; st record; definition_hash bytea; asset_hash bytea; exposure_hash bytea;
 finding_hash bytea; occurrence_hash bytea; evidence_hash bytea; material_hash bytea; issue jsonb; ts record;
 occurrence_id text; processability text; projection text; port jsonb; protocol jsonb; issue_count integer:=0; actual_issue_sequence bigint;
BEGIN
 IF p_tenant IS DISTINCT FROM iam.current_tenant_id() OR p_canonical_bytes IS NULL OR p_evidence_raw IS NULL THEN RAISE EXCEPTION 'invalid multiscanner command'; END IF;
 BEGIN row_json:=pg_catalog.convert_from(p_canonical_bytes,'UTF8')::jsonb; EXCEPTION WHEN others THEN RAISE EXCEPTION 'canonical row is not UTF-8 JSON'; END;
 IF p_canonical_bytes<>ingestion.canonical_json_bytes_v1(row_json)
 OR row_json->'schema'<>pg_catalog.jsonb_build_object('name','TIVM_MULTISCANNER_CSV_CANONICAL_ROW','version',1)
 OR row_json->'contract'<>pg_catalog.jsonb_build_object('descriptor_sha256','{CONTRACT_HASH}','key','OPENVAS_CSV_V1','version',1)
 OR row_json->>'classification'<>'NOT_EVALUATED' THEN RAISE EXCEPTION 'canonical contract mismatch'; END IF;
 PERFORM pg_advisory_xact_lock_shared(ingestion.universal_batch_lock_key_v1(p_tenant,p_batch));
 SELECT u.*,m.mapping_descriptor_sha256,m.compatibility_sha256,m.authority_key,m.authority_registry_version INTO ctx
 FROM ingestion.import_batch_universal_contracts u JOIN ingestion.universal_source_manifests m USING(manifest_key,manifest_version)
 WHERE u.tenant_id=p_tenant AND u.batch_id=p_batch AND u.canonical_set_state='OPEN' AND u.manifest_key='OPENVAS_CSV_V1' AND u.manifest_version=1;
 IF NOT FOUND THEN RAISE EXCEPTION 'OpenVAS batch context unavailable'; END IF;
 SELECT s.*,b.source_instance_id,a.sha256 artifact_sha INTO st FROM ingestion.staging_records s
 JOIN ingestion.import_batches b ON (b.tenant_id,b.id)=(s.tenant_id,s.batch_id)
 JOIN ingestion.ingestion_artifacts a ON (a.tenant_id,a.id)=(b.tenant_id,b.artifact_id)
 WHERE s.tenant_id=p_tenant AND s.id=p_staging AND s.batch_id=p_batch FOR KEY SHARE OF s;
 IF NOT FOUND OR row_json->'integrity'->>'record_sequence'<>st.record_sequence::text
 OR pg_catalog.decode(row_json->'integrity'->>'raw_record_sha256','hex')<>st.raw_record_sha256
 OR pg_catalog.decode(row_json->'integrity'->>'artifact_sha256','hex')<>st.artifact_sha
 OR row_json->'integrity'->'locator'<>st.raw_locator
 OR row_json->'provenance'->>'source_instance_id'<>st.source_instance_id::text
 OR row_json->'provenance'->>'source_namespace' IS NULL
 OR row_json->'provenance'->>'parser_key'<>'openvas-csv' OR row_json->'provenance'->>'parser_version'<>'1.0.0'
 OR row_json->'provenance'->>'mapping_version'<>'1' THEN RAISE EXCEPTION 'canonical lineage mismatch'; END IF;
 processability:=row_json->'processability'->>'state'; projection:=row_json->>'classification_projection_state';
 IF processability NOT IN ('PROCESSABLE','NOT_PROCESSABLE') OR projection NOT IN ('EVALUABLE','NOT_EVALUABLE') THEN RAISE EXCEPTION 'canonical state mismatch'; END IF;
 IF row_json->'definition'->'id'->>'state'='PRESENT' THEN
  IF row_json->'definition'->'id'->>'normalized'!~'^1[.]3[.]6[.]1[.]4[.]1[.]25623[.]1[.]0[.][0-9]+$' THEN RAISE EXCEPTION 'invalid NVT OID'; END IF;
  definition_hash:=ingestion.definition_identity_v1('GREENBONE_NVT_CATALOG',row_json->'definition'->'id'->>'normalized');
 END IF;
 asset_hash:=ingestion.openvas_source_asset_identity_v1(row_json->'asset_selectors',row_json->'provenance'->>'source_namespace');
 port:=row_json->'exposure'->'port'; protocol:=row_json->'exposure'->'protocol';
 IF port->>'state'<>'INVALID' AND protocol->>'state'<>'INVALID' THEN exposure_hash:=ingestion.openvas_exposure_identity_v1(row_json->'exposure'); END IF;
 IF definition_hash IS NOT NULL AND asset_hash IS NOT NULL AND exposure_hash IS NOT NULL THEN
  finding_hash:=ingestion.csv_source_finding_identity_v1('OPENVAS_CSV_V1',1,st.source_instance_id,row_json->'provenance'->>'source_namespace',definition_hash,asset_hash,exposure_hash);
 END IF;
 occurrence_id:=row_json->'occurrence'->'source_occurrence_id'->>'normalized';
 IF occurrence_id IS NOT NULL THEN
  IF occurrence_id<>(occurrence_id::uuid)::text THEN RAISE EXCEPTION 'noncanonical Result ID'; END IF;
  occurrence_hash:=ingestion.csv_strong_occurrence_identity_v1('OPENVAS_CSV_V1',1,st.source_instance_id,row_json->'provenance'->>'source_namespace',occurrence_id);
 END IF;
 evidence_hash:=ingestion.csv_evidence_fingerprint_v1(row_json->'evidence',p_evidence_raw);
 material_hash:=ingestion.multiscanner_material_fingerprint_v1(row_json);
 IF row_json->'identities'->'definition'<>ingestion.optional_identity_json_v1((CASE WHEN definition_hash IS NULL THEN NULL ELSE 1 END)::smallint,definition_hash)-'version'
 OR row_json->'identities'->'source_asset'<>ingestion.optional_identity_json_v1((CASE WHEN asset_hash IS NULL THEN NULL ELSE 1 END)::smallint,asset_hash)-'version'
 OR row_json->'identities'->'exposure'<>ingestion.optional_identity_json_v1((CASE WHEN exposure_hash IS NULL THEN NULL ELSE 1 END)::smallint,exposure_hash)-'version'
 OR row_json->'identities'->'source_finding'<>ingestion.optional_identity_json_v1((CASE WHEN finding_hash IS NULL THEN NULL ELSE 1 END)::smallint,finding_hash)-'version'
 OR row_json->'identities'->'source_occurrence'<>ingestion.optional_identity_json_v1((CASE WHEN occurrence_hash IS NULL THEN NULL ELSE 1 END)::smallint,occurrence_hash)-'version'
 OR row_json->'identities'->'occurrence_fingerprint'<>pg_catalog.jsonb_build_object('state','ABSENT')
 OR row_json->'identities'->'evidence_fingerprint'<>ingestion.optional_identity_json_v1((CASE WHEN evidence_hash IS NULL THEN NULL ELSE 1 END)::smallint,evidence_hash)-'version'
 OR row_json->'identities'->'material_fingerprint'<>ingestion.optional_identity_json_v1(1::smallint,material_hash)-'version' THEN RAISE EXCEPTION 'server-derived identity mismatch'; END IF;
 IF (processability='PROCESSABLE') IS DISTINCT FROM (definition_hash IS NOT NULL AND asset_hash IS NOT NULL AND exposure_hash IS NOT NULL AND occurrence_hash IS NOT NULL) THEN RAISE EXCEPTION 'processability mismatch'; END IF;
 FOR issue IN SELECT value FROM pg_catalog.jsonb_array_elements(row_json->'issues') LOOP
  IF issue->>'code' NOT IN ({_quoted(ISSUE_CODES)}) OR (issue->>'issue_sequence')::bigint IS NULL THEN RAISE EXCEPTION 'invalid canonical issue'; END IF;
  INSERT INTO ingestion.staging_issues(tenant_id,batch_id,staging_record_id,phase,issue_code,severity,field_path,safe_message,disposition_effect,details)
  VALUES(p_tenant,p_batch,p_staging,issue->>'phase',issue->>'code',issue->>'severity',issue->>'field_path','Canonical OpenVAS issue.',issue->>'disposition_effect','{{}}'::jsonb)
  RETURNING issue_sequence INTO actual_issue_sequence;
  IF actual_issue_sequence<>(issue->>'issue_sequence')::bigint THEN RAISE EXCEPTION 'issue sequence mismatch'; END IF;
  issue_count:=issue_count+1;
 END LOOP;
 IF issue_count<>pg_catalog.jsonb_array_length(row_json->'issues') THEN RAISE EXCEPTION 'issue cardinality mismatch'; END IF;
 INSERT INTO ingestion.staging_canonical_observations(
  tenant_id,staging_record_id,batch_id,schema_version,manifest_key,manifest_version,canonicalization_key,canonicalization_version,canonical_envelope_bytes,
  assessment_type,source_instance_id,source_namespace,definition_authority_key,authority_registry_version,definition_kind,normalized_source_definition_id,
  definition_identity_basis,definition_identity_version,definition_identity_sha256,exposure_identity_version,exposure_identity_sha256,source_asset_identity_version,source_asset_identity_sha256,
  occurrence_strategy,normalized_source_occurrence_id,source_occurrence_identity_version,source_occurrence_identity_sha256,source_occurrence_fingerprint_version,source_occurrence_fingerprint_sha256,
  validation_fingerprint_version,validation_fingerprint_sha256,processability_state,classification_projection_state,
  source_finding_identity_version,source_finding_identity_sha256,evidence_fingerprint_version,evidence_fingerprint_sha256,material_fingerprint_version,material_fingerprint_sha256,
  port_state,port_value,transport_protocol_state,transport_protocol_value,application_service_state,url_state,transport_security_state,transport_indicator_state,tls_enabled_state,tls_protocol_state,tls_version_state)
 VALUES(p_tenant,p_staging,p_batch,1,'OPENVAS_CSV_V1',1,'TIVM_MULTISCANNER_CSV_CANONICAL_ROW',1,p_canonical_bytes,
  'VULNERABILITY_SCAN',st.source_instance_id,row_json->'provenance'->>'source_namespace','GREENBONE_NVT_CATALOG',1,'SCANNER_VULNERABILITY_DEFINITION',row_json->'definition'->'id'->>'normalized',
  CASE WHEN definition_hash IS NULL THEN 'UNAVAILABLE' ELSE 'STABLE_ID' END,CASE WHEN definition_hash IS NULL THEN NULL ELSE 1 END,definition_hash,CASE WHEN exposure_hash IS NULL THEN NULL ELSE 1 END,exposure_hash,CASE WHEN asset_hash IS NULL THEN NULL ELSE 1 END,asset_hash,
  row_json->'occurrence'->>'strategy',occurrence_id,CASE WHEN occurrence_hash IS NULL THEN NULL ELSE 1 END,occurrence_hash,NULL,NULL,
  1,pg_catalog.sha256(p_canonical_bytes),processability,projection,
  CASE WHEN finding_hash IS NULL THEN NULL ELSE 1 END,finding_hash,CASE WHEN evidence_hash IS NULL THEN NULL ELSE 1 END,evidence_hash,1,material_hash,
  port->>'state',CASE WHEN port->>'state'='PRESENT' THEN (port->>'normalized')::integer END,protocol->>'state',CASE WHEN protocol->>'state'='PRESENT' THEN protocol->>'normalized' END,
  'ABSENT','ABSENT','ABSENT','ABSENT','ABSENT','ABSENT','ABSENT');
 FOR ts IN SELECT key,value FROM pg_catalog.jsonb_each(row_json->'occurrence'->'timestamps') LOOP
  INSERT INTO ingestion.multiscanner_csv_source_timestamps(tenant_id,staging_record_id,timestamp_key,presence_state,local_datetime,zone_basis,offset_text,zone_name,instant_utc,precision,source_text_sha256)
  VALUES(p_tenant,p_staging,ts.key,ts.value->'field'->>'state',CASE WHEN ts.value ? 'local_datetime' THEN (ts.value->>'local_datetime')::timestamp END,ts.value->>'zone_basis',
   CASE WHEN ts.value->'offset'->>'state'='PRESENT' THEN ts.value->'offset'->>'value' END,CASE WHEN ts.value->'zone_name'->>'state'='PRESENT' THEN ts.value->'zone_name'->>'value' END,
   CASE WHEN ts.value->'instant_utc'->>'state'='PRESENT' THEN (ts.value->'instant_utc'->>'value')::timestamptz END,ts.value->>'precision',
   CASE WHEN ts.value->'source_text_sha256'->>'state'='PRESENT' THEN pg_catalog.decode(ts.value->'source_text_sha256'->>'value','hex') END);
 END LOOP;
 INSERT INTO ingestion.staging_classification_materializations(tenant_id,staging_record_id,batch_id,projection_state,evaluation_result,result_contract_version,result_manifest_bytes,materialization_fingerprint_version,materialization_fingerprint_sha256)
 VALUES(p_tenant,p_staging,p_batch,projection,'NOT_EVALUATED',1,ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_object('evaluation_result','NOT_EVALUATED')),1,
  ingestion.classification_materialization_fingerprint_v1(p_tenant,p_batch,p_staging,pg_catalog.sha256(p_canonical_bytes),'OPENVAS_CSV_V1',1));
 RETURN p_staging;
END $$;
""")


def downgrade() -> None:
    _require("20260920_0033", "downgrade")
    bind = op.get_bind()
    dependent = bind.execute(
        sa.text("""
SELECT EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations WHERE canonicalization_key='TIVM_MULTISCANNER_CSV_CANONICAL_ROW')
 OR EXISTS(SELECT 1 FROM ingestion.multiscanner_csv_source_timestamps)
 OR EXISTS(SELECT 1 FROM source.source_contract_universal_bindings WHERE manifest_key='OPENVAS_CSV_V1' AND manifest_version=1)
 OR EXISTS(SELECT 1 FROM ingestion.technical_snapshots_v2 WHERE manifest_key='OPENVAS_CSV_V1' AND manifest_version=1)
 OR EXISTS(SELECT 1 FROM ingestion.staging_issues WHERE issue_sequence IS NOT NULL AND issue_code IN ('MISSING_OCCURRENCE_BASIS','INVALID_SOURCE_OCCURRENCE_ID','INVALID_SOURCE_RUN_ID','INVALID_SOURCE_OBSERVED_AT','AMBIGUOUS_OCCURRENCE_BASIS','EVIDENCE_VARIANT','CANONICAL_VARIANT'))
""")
    ).scalar_one()
    if dependent:
        raise RuntimeError("0033 downgrade refused: multiscanner dependent data exists")
    catalog_ok = bind.execute(
        sa.text(f"""
SELECT EXISTS(SELECT 1 FROM ingestion.universal_source_manifests WHERE manifest_key='OPENVAS_CSV_V1' AND manifest_version=1 AND descriptor_sha256=decode('{MANIFEST_HASH}','hex') AND created_by_revision='20260920_0033' AND status='APPROVED')
 AND EXISTS(SELECT 1 FROM ingestion.definition_authority_registry WHERE authority_key='GREENBONE_NVT_CATALOG' AND registry_version=1 AND descriptor_sha256=decode('{AUTHORITY_HASH}','hex') AND created_by_revision='20260920_0033' AND status='ACTIVE')
""")
    ).scalar_one()
    if not catalog_ok:
        raise RuntimeError("0033 downgrade refused: seeded catalog drift")
    op.execute(r"""
REVOKE ALL ON FUNCTION ingestion.insert_multiscanner_csv_row_v1(uuid,uuid,uuid,bytea,bytea) FROM tivm_core_app;
REVOKE ALL ON FUNCTION ingestion.compare_multiscanner_csv_replay_v1(uuid,uuid,uuid) FROM tivm_core_app;
DROP FUNCTION ingestion.compare_multiscanner_csv_replay_v1(uuid,uuid,uuid) RESTRICT;
DROP FUNCTION ingestion.insert_multiscanner_csv_row_v1(uuid,uuid,uuid,bytea,bytea) RESTRICT;
DROP FUNCTION ingestion.multiscanner_material_fingerprint_v1(jsonb) RESTRICT;
DROP FUNCTION ingestion.multiscanner_material_projection_v1(jsonb) RESTRICT;
DROP FUNCTION ingestion.csv_evidence_fingerprint_v1(jsonb,bytea) RESTRICT;
DROP FUNCTION ingestion.openvas_source_asset_identity_v1(jsonb,text) RESTRICT;
DROP FUNCTION ingestion.openvas_exposure_identity_v1(jsonb) RESTRICT;
DROP FUNCTION ingestion.csv_source_finding_identity_v1(text,integer,uuid,text,bytea,bytea,bytea) RESTRICT;
DROP FUNCTION ingestion.csv_strong_occurrence_identity_v1(text,integer,uuid,text,text) RESTRICT;
DROP TABLE ingestion.multiscanner_csv_source_timestamps RESTRICT;
DROP INDEX ingestion.ix_stg_canon_material_identity;
DROP INDEX ingestion.ix_stg_canon_source_finding_identity;
ALTER TABLE ingestion.staging_canonical_observations DROP CONSTRAINT ck_stg_canon_multiscanner_shape;
ALTER TABLE ingestion.staging_canonical_observations DROP CONSTRAINT ck_stg_canon_occurrence_strategy;
ALTER TABLE ingestion.staging_canonical_observations ADD CONSTRAINT ck_stg_canon_occurrence_strategy CHECK(occurrence_strategy IN ('STRONG_ID','FINGERPRINT') AND ((occurrence_strategy='STRONG_ID' AND source_occurrence_identity_version>=1 AND octet_length(source_occurrence_identity_sha256)=32 AND source_occurrence_fingerprint_version IS NULL AND source_occurrence_fingerprint_sha256 IS NULL) OR (occurrence_strategy='FINGERPRINT' AND source_occurrence_identity_version IS NULL AND source_occurrence_identity_sha256 IS NULL AND source_occurrence_fingerprint_version>=1 AND octet_length(source_occurrence_fingerprint_sha256)=32) OR processability_state='NOT_PROCESSABLE'));
ALTER TABLE ingestion.staging_canonical_observations DROP CONSTRAINT ck_stg_canon_schema;
ALTER TABLE ingestion.staging_canonical_observations ADD CONSTRAINT ck_stg_canon_schema CHECK(schema_version=1 AND canonicalization_key='CANONICAL_SECURITY_OBSERVATION' AND canonicalization_version=1 AND assessment_type IN ('VULNERABILITY_SCAN','WEB_APPLICATION_SCAN','PENETRATION_TEST','CONFIGURATION_ASSESSMENT'));
ALTER TABLE ingestion.staging_canonical_observations
 DROP COLUMN material_fingerprint_sha256 RESTRICT,DROP COLUMN material_fingerprint_version RESTRICT,
 DROP COLUMN evidence_fingerprint_sha256 RESTRICT,DROP COLUMN evidence_fingerprint_version RESTRICT,
 DROP COLUMN source_finding_identity_sha256 RESTRICT,DROP COLUMN source_finding_identity_version RESTRICT,
 DROP COLUMN normalized_source_occurrence_id RESTRICT;
""")
    op.execute(
        f"ALTER TABLE ingestion.staging_issues DROP CONSTRAINT ck_staging_issues_universal_code; ALTER TABLE ingestion.staging_issues ADD CONSTRAINT ck_staging_issues_universal_code CHECK(issue_sequence IS NULL OR issue_code IN ({_quoted(OLD_ISSUE_CODES)}))"
    )
    op.execute(r"""
ALTER TABLE ingestion.universal_source_manifests DISABLE TRIGGER trg_univ_source_manifest_lifecycle;
ALTER TABLE ingestion.definition_authority_registry DISABLE TRIGGER trg_def_authority_lifecycle;
DELETE FROM ingestion.universal_source_manifests WHERE manifest_key='OPENVAS_CSV_V1' AND manifest_version=1;
DELETE FROM ingestion.definition_authority_registry WHERE authority_key='GREENBONE_NVT_CATALOG' AND registry_version=1;
ALTER TABLE ingestion.universal_source_manifests ENABLE TRIGGER trg_univ_source_manifest_lifecycle;
ALTER TABLE ingestion.definition_authority_registry ENABLE TRIGGER trg_def_authority_lifecycle;
""")
