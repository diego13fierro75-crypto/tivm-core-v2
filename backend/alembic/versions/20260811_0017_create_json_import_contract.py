# ruff: noqa: E501
"""Registra el contrato builtin JSON TIVM v1 para upload/preview I2.

Revision ID: 20260811_0017
Revises: 20260811_0016
Create Date: 2026-08-11 00:00:03
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260811_0017"
down_revision: str | Sequence[str] | None = "20260811_0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
SOURCE_SYSTEM_ID = "54d1a9b7-5cbe-58a7-9021-1578d842a4b9"
SOURCE_CONTRACT_ID = "f805e72e-3b0d-5200-9dfa-e62070ccc5d6"
MAPPING_VERSION_ID = "4777c305-b4bb-5096-833e-5d621d3e2895"
CONTRACT_HASH = "1cd0aea18b51616c30a73721fc7441d5a851b73308a1979bbb7fb83ba3bd7b26"
MAPPING_HASH = "2c67286bd2d1fc327058b131ec99ec804a6fe94952f1455f9e3dc3a036f1f3ef"


def _require(expected: str, operation: str) -> None:
    if context.is_offline_mode():
        return
    user, current = (
        op.get_bind()
        .execute(sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)"))
        .one()
    )
    if user != MIGRATOR_ROLE or current != expected:
        raise RuntimeError(f"I2 JSON import contract {operation} precondition failed")


def upgrade() -> None:
    _require(str(down_revision), "upgrade")
    op.execute(
        f"""
DO $i2$
BEGIN
 IF EXISTS (
   SELECT 1 FROM source.source_systems
   WHERE id='{SOURCE_SYSTEM_ID}'::uuid OR code='TIVM_JSON'
 ) THEN
   RAISE EXCEPTION 'I2 JSON source system identity already exists';
 END IF;
 IF EXISTS (
   SELECT 1 FROM source.source_contracts
   WHERE id='{SOURCE_CONTRACT_ID}'::uuid
      OR (source_system_id='{SOURCE_SYSTEM_ID}'::uuid AND contract_code='TIVM_JSON' AND contract_version=1)
 ) THEN
   RAISE EXCEPTION 'I2 JSON source contract identity already exists';
 END IF;
 IF EXISTS (
   SELECT 1 FROM source.mapping_versions
   WHERE id='{MAPPING_VERSION_ID}'::uuid
      OR (source_contract_id='{SOURCE_CONTRACT_ID}'::uuid AND version=1)
 ) THEN
   RAISE EXCEPTION 'I2 JSON mapping identity already exists';
 END IF;
END $i2$;

INSERT INTO source.source_systems
 (id,code,display_name,source_kind,status,version_no)
VALUES
 ('{SOURCE_SYSTEM_ID}'::uuid,'TIVM_JSON','JSON TIVM','FILE','ACTIVE',1);

INSERT INTO source.source_contracts
 (id,source_system_id,contract_code,contract_version,format_kind,
  normalized_schema_version,parser_key,parser_version,
  supports_strong_source_asset_id,descriptor_hash,status,version_no)
VALUES
 ('{SOURCE_CONTRACT_ID}'::uuid,'{SOURCE_SYSTEM_ID}'::uuid,'TIVM_JSON',1,'JSON',
  1,'tivm-json','1.0.0',true,decode('{CONTRACT_HASH}','hex'),'ACTIVE',1);

INSERT INTO source.mapping_versions
 (id,source_contract_id,version,normalized_schema_version,descriptor,
  descriptor_sha256,status,version_no)
VALUES
 ('{MAPPING_VERSION_ID}'::uuid,'{SOURCE_CONTRACT_ID}'::uuid,1,1,
  jsonb_build_object('format','TIVM_JSON','parser_key','tivm-json',
    'contract_version',1,'normalized_schema_version',1),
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
DO $i2$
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
   RAISE EXCEPTION 'I2 JSON import contract downgrade refused: I2 tenant data exists';
 END IF;
 IF NOT EXISTS (
   SELECT 1 FROM source.source_systems
   WHERE id='{SOURCE_SYSTEM_ID}'::uuid AND code='TIVM_JSON'
 ) OR NOT EXISTS (
   SELECT 1 FROM source.source_contracts
   WHERE id='{SOURCE_CONTRACT_ID}'::uuid AND source_system_id='{SOURCE_SYSTEM_ID}'::uuid
     AND contract_code='TIVM_JSON' AND contract_version=1
 ) OR NOT EXISTS (
   SELECT 1 FROM source.mapping_versions
   WHERE id='{MAPPING_VERSION_ID}'::uuid AND source_contract_id='{SOURCE_CONTRACT_ID}'::uuid
     AND version=1
 ) THEN
   RAISE EXCEPTION 'I2 JSON import contract downgrade refused: catalog identity mismatch';
 END IF;
END $i2$;

DELETE FROM source.mapping_versions WHERE id='{MAPPING_VERSION_ID}'::uuid;
DELETE FROM source.source_contracts WHERE id='{SOURCE_CONTRACT_ID}'::uuid;
DELETE FROM source.source_systems WHERE id='{SOURCE_SYSTEM_ID}'::uuid;
"""
    )
