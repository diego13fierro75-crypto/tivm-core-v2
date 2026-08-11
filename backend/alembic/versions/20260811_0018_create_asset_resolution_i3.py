# ruff: noqa: E501
"""Amplía estados/eventos para la resolución conservadora I3.

Revision ID: 20260811_0018
Revises: 20260811_0017
Create Date: 2026-08-11 00:00:04
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260811_0018"
down_revision: str | Sequence[str] | None = "20260811_0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"


def _require(expected: str, operation: str) -> None:
    if context.is_offline_mode():
        return
    user, current = (
        op.get_bind()
        .execute(sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)"))
        .one()
    )
    if user != MIGRATOR_ROLE or current != expected:
        raise RuntimeError(f"I3 asset resolution {operation} precondition failed")


def upgrade() -> None:
    _require(str(down_revision), "upgrade")
    op.execute("""
ALTER TABLE ingestion.import_batches DROP CONSTRAINT ck_import_batches_state;
ALTER TABLE ingestion.import_batches ADD CONSTRAINT ck_import_batches_state CHECK(state IN (
 'RECEIVED','STORED','PARSING','PARSED','VALIDATING','VALIDATED',
 'RESOLVING_ASSETS','ASSET_RESOLUTION_COMPLETED','READY_TO_PUBLISH','PUBLISHING',
 'COMPLETED','COMPLETED_WITH_QUARANTINE','PUBLICATION_INTERRUPTED',
 'FAILED_BEFORE_PUBLISH','CANCELLED_BEFORE_PUBLISH'));

ALTER TABLE ingestion.events DROP CONSTRAINT ck_ingestion_events_event_type;
ALTER TABLE ingestion.events ADD CONSTRAINT ck_ingestion_events_event_type CHECK(event_type IN (
 'BATCH_CREATED','BATCH_STATE_CHANGED','STAGING_RECORD_ADDED','STAGING_ISSUE_ADDED',
 'STAGING_RECORD_RESOLVED'));

ALTER TABLE ingestion.events DROP CONSTRAINT ck_ingestion_events_state_transition_shape;
ALTER TABLE ingestion.events ADD CONSTRAINT ck_ingestion_events_state_transition_shape CHECK(
 (event_type='BATCH_CREATED' AND previous_state IS NULL AND new_state='RECEIVED') OR
 (event_type='BATCH_STATE_CHANGED' AND previous_state IS NOT NULL
  AND new_state IS NOT NULL AND previous_state<>new_state) OR
 (event_type='STAGING_RECORD_RESOLVED' AND staging_record_id IS NOT NULL
  AND previous_state='NOT_ATTEMPTED'
  AND new_state IN ('MATCHED','UNRESOLVED','AMBIGUOUS','CONFLICT','QUARANTINED')) OR
 event_type IN ('STAGING_RECORD_ADDED','STAGING_ISSUE_ADDED'));
""")


def downgrade() -> None:
    _require(revision, "downgrade")
    op.execute(
        "LOCK TABLE ingestion.import_batches,ingestion.staging_records,"
        "ingestion.staging_issues,ingestion.command_receipts,ingestion.events "
        "IN ACCESS EXCLUSIVE MODE"
    )
    op.execute("""
DO $i3$
BEGIN
 IF EXISTS (
   SELECT 1 FROM ingestion.import_batches
   WHERE state IN ('RESOLVING_ASSETS','ASSET_RESOLUTION_COMPLETED')
 ) OR EXISTS (
   SELECT 1 FROM ingestion.staging_records
   WHERE resolution_state<>'NOT_ATTEMPTED' OR resolution_fingerprint IS NOT NULL
 ) OR EXISTS (
   SELECT 1 FROM ingestion.staging_issues WHERE phase='RESOLVE_ASSET'
 ) OR EXISTS (
   SELECT 1 FROM ingestion.command_receipts WHERE command_type='RESOLVE_IMPORT_ASSETS'
 ) OR EXISTS (
   SELECT 1 FROM ingestion.events WHERE event_type='STAGING_RECORD_RESOLVED'
 ) THEN
   RAISE EXCEPTION 'I3 asset resolution downgrade refused: I3 data exists';
 END IF;
END $i3$;

ALTER TABLE ingestion.events DROP CONSTRAINT ck_ingestion_events_state_transition_shape;
ALTER TABLE ingestion.events ADD CONSTRAINT ck_ingestion_events_state_transition_shape CHECK(
 (event_type='BATCH_CREATED' AND previous_state IS NULL AND new_state='RECEIVED') OR
 (event_type='BATCH_STATE_CHANGED' AND previous_state IS NOT NULL
  AND new_state IS NOT NULL AND previous_state<>new_state) OR
 event_type IN ('STAGING_RECORD_ADDED','STAGING_ISSUE_ADDED'));

ALTER TABLE ingestion.events DROP CONSTRAINT ck_ingestion_events_event_type;
ALTER TABLE ingestion.events ADD CONSTRAINT ck_ingestion_events_event_type CHECK(event_type IN (
 'BATCH_CREATED','BATCH_STATE_CHANGED','STAGING_RECORD_ADDED','STAGING_ISSUE_ADDED'));

ALTER TABLE ingestion.import_batches DROP CONSTRAINT ck_import_batches_state;
ALTER TABLE ingestion.import_batches ADD CONSTRAINT ck_import_batches_state CHECK(state IN (
 'RECEIVED','STORED','PARSING','PARSED','VALIDATING','VALIDATED','READY_TO_PUBLISH',
 'PUBLISHING','COMPLETED','COMPLETED_WITH_QUARANTINE','PUBLICATION_INTERRUPTED',
 'FAILED_BEFORE_PUBLISH','CANCELLED_BEFORE_PUBLISH'));
""")
