# ruff: noqa: E501
"""Registra el catálogo GREENBONE_GVM_XML v1 y mapping V2.

Revision ID: 20260816_0019
Revises: 20260811_0018
Create Date: 2026-08-16 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260816_0019"
down_revision: str | Sequence[str] | None = "20260811_0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
SOURCE_SYSTEM_ID = "af6f4873-cdd7-5fa5-a7db-f304636a625c"
SOURCE_CONTRACT_ID = "9c52aa72-ccf6-587f-954f-5623962231f7"
MAPPING_VERSION_ID = "11fc2261-5313-5ed0-b842-4e97bb9f22c6"
CONTRACT_HASH = "f06f3df27191cddffb5616c0cd4721e3e39b94fe01373f9ede522505687d9e71"
MAPPING_HASH = "00f415dcd1fdabaa8b63ef98780044ebc7cc2b1806cfc43beafb2ec881e8aa10"


def _require(expected: str, operation: str) -> None:
    if context.is_offline_mode():
        return
    user, current = (
        op.get_bind()
        .execute(sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)"))
        .one()
    )
    if user != MIGRATOR_ROLE or current != expected:
        raise RuntimeError(f"Greenbone GVM XML catalog {operation} precondition failed")


def upgrade() -> None:
    _require(str(down_revision), "upgrade")
    op.execute(
        f"""
DO $greenbone$
BEGIN
 IF EXISTS (
   SELECT 1 FROM source.source_systems
   WHERE id='{SOURCE_SYSTEM_ID}'::uuid OR code='GREENBONE_GVM_XML'
 ) THEN
   RAISE EXCEPTION 'Greenbone source system identity already exists';
 END IF;
 IF EXISTS (
   SELECT 1 FROM source.source_contracts
   WHERE id='{SOURCE_CONTRACT_ID}'::uuid
      OR (source_system_id='{SOURCE_SYSTEM_ID}'::uuid
          AND contract_code='GREENBONE_GVM_XML' AND contract_version=1)
 ) THEN
   RAISE EXCEPTION 'Greenbone source contract identity already exists';
 END IF;
 IF EXISTS (
   SELECT 1 FROM source.mapping_versions
   WHERE id='{MAPPING_VERSION_ID}'::uuid
      OR (source_contract_id='{SOURCE_CONTRACT_ID}'::uuid AND version=1)
 ) THEN
   RAISE EXCEPTION 'Greenbone mapping identity already exists';
 END IF;
END $greenbone$;

INSERT INTO source.source_systems
 (id,code,display_name,source_kind,status,version_no)
VALUES
 ('{SOURCE_SYSTEM_ID}'::uuid,'GREENBONE_GVM_XML','Greenbone GVM XML','FILE','ACTIVE',1);

INSERT INTO source.source_contracts
 (id,source_system_id,contract_code,contract_version,format_kind,
  normalized_schema_version,parser_key,parser_version,
  supports_strong_source_asset_id,descriptor_hash,status,version_no)
VALUES
 ('{SOURCE_CONTRACT_ID}'::uuid,'{SOURCE_SYSTEM_ID}'::uuid,'GREENBONE_GVM_XML',1,'XML',
  2,'greenbone-gvm-xml','1.0.0',true,decode('{CONTRACT_HASH}','hex'),'ACTIVE',1);

INSERT INTO source.mapping_versions
 (id,source_contract_id,version,normalized_schema_version,descriptor,
  descriptor_sha256,status,version_no)
VALUES
 ('{MAPPING_VERSION_ID}'::uuid,'{SOURCE_CONTRACT_ID}'::uuid,1,2,
  jsonb_build_object('format','GREENBONE_GVM_XML','parser_key','greenbone-gvm-xml',
    'contract_version',1,'mapping_version',1,'normalized_schema_version',2,
    'plugin_namespace','GREENBONE_NVT'),
  decode('{MAPPING_HASH}','hex'),'ACTIVE',1);
"""
    )


def downgrade() -> None:
    _require(revision, "downgrade")
    op.execute(
        "LOCK TABLE ingestion.parser_runs,source.source_instances,"
        "source.mapping_versions,source.source_contracts,source.source_systems "
        "IN ACCESS EXCLUSIVE MODE"
    )
    op.execute(
        f"""
DO $greenbone$
BEGIN
 IF EXISTS (
   SELECT 1 FROM source.source_instances
   WHERE source_system_id='{SOURCE_SYSTEM_ID}'::uuid
      OR source_contract_id='{SOURCE_CONTRACT_ID}'::uuid
 ) OR EXISTS (
   SELECT 1 FROM ingestion.parser_runs
   WHERE source_contract_id='{SOURCE_CONTRACT_ID}'::uuid
      OR mapping_version_id='{MAPPING_VERSION_ID}'::uuid
 ) THEN
   RAISE EXCEPTION 'Greenbone catalog downgrade refused: tenant or parser data exists';
 END IF;
 IF NOT EXISTS (
   SELECT 1 FROM source.source_systems
   WHERE id='{SOURCE_SYSTEM_ID}'::uuid AND code='GREENBONE_GVM_XML'
 ) OR NOT EXISTS (
   SELECT 1 FROM source.source_contracts
   WHERE id='{SOURCE_CONTRACT_ID}'::uuid AND source_system_id='{SOURCE_SYSTEM_ID}'::uuid
     AND contract_code='GREENBONE_GVM_XML' AND contract_version=1
 ) OR NOT EXISTS (
   SELECT 1 FROM source.mapping_versions
   WHERE id='{MAPPING_VERSION_ID}'::uuid AND source_contract_id='{SOURCE_CONTRACT_ID}'::uuid
     AND version=1
 ) THEN
   RAISE EXCEPTION 'Greenbone catalog downgrade refused: catalog identity mismatch';
 END IF;
END $greenbone$;

DELETE FROM source.mapping_versions WHERE id='{MAPPING_VERSION_ID}'::uuid;
DELETE FROM source.source_contracts WHERE id='{SOURCE_CONTRACT_ID}'::uuid;
DELETE FROM source.source_systems WHERE id='{SOURCE_SYSTEM_ID}'::uuid;
"""
    )
