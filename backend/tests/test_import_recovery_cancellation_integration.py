"""Validación focal de recuperación y cancelación de imports custodiados."""

from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session
from test_json_import_integration import Owner, _client, _headers, _owner

from tivm_core.core.config import get_settings
from tivm_core.main import app
from tivm_core.modules.ingestion.models import ImportBatch, IngestionArtifact
from tivm_core.modules.ingestion.storage import LocalArtifactStorage
from tivm_core.modules.source_management.builtin import TIVM_JSON_SOURCE_CONTRACT_ID

GREENBONE = Path(__file__).parent / "fixtures" / "greenbone_gvm_minimal.xml"

pytestmark = pytest.mark.integration


def _seed_batch(
    engine: Engine,
    storage: LocalArtifactStorage,
    owner: Owner,
    *,
    state: str,
    filename: str,
    payload: bytes,
    total_records: int = 0,
    published_records: int = 0,
) -> tuple[UUID, Path]:
    staged = storage.stage(
        BytesIO(payload),
        declared_media_type="application/json",
        original_filename=filename,
    )
    stored = storage.finalize(staged, tenant_id=owner.tenant_id)
    now = datetime.now(UTC)
    with Session(engine) as session, session.begin():
        artifact = IngestionArtifact(
            tenant_id=owner.tenant_id,
            original_filename=filename,
            byte_size=stored.byte_size,
            declared_media_type="application/json",
            detected_media_type="application/json",
            sha256=stored.sha256,
            storage_provider="LOCAL_PRIVATE",
            storage_reference=stored.storage_reference,
            detected_format_kind="JSON",
            detection_outcome="KNOWN_CONTRACT",
            detector_key="focused-recovery-test",
            detector_version="1",
            status="STORED",
            received_at=now,
            received_by_principal_id=owner.principal_id,
            stored_at=now,
        )
        session.add(artifact)
        session.flush()
        batch = ImportBatch(
            tenant_id=owner.tenant_id,
            artifact_id=artifact.id,
            source_contract_id=TIVM_JSON_SOURCE_CONTRACT_ID,
            processing_generation=1,
            state=state,
            requested_by_principal_id=owner.principal_id,
            created_at=now,
            updated_at=now,
            total_records=total_records,
            published_records=published_records,
            completed_at=(now if state == "COMPLETED" else None),
        )
        session.add(batch)
        session.flush()
        batch_id = batch.id
    return batch_id, storage.path_for_reference(stored.storage_reference)


def _seed_source_instance(engine: Engine, owner: Owner) -> UUID:
    with engine.begin() as connection:
        return connection.scalar(
            text(
                "INSERT INTO source.source_instances("
                "tenant_id,source_system_id,source_contract_id,namespace,display_name,"
                "created_by_principal_id) "
                "SELECT :tenant_id,source_system_id,id,:namespace,'Recovery source',:actor "
                "FROM source.source_contracts WHERE id=:contract_id RETURNING id"
            ),
            {
                "tenant_id": owner.tenant_id,
                "namespace": f"recovery-{uuid4().hex[:12]}",
                "actor": owner.principal_id,
                "contract_id": TIVM_JSON_SOURCE_CONTRACT_ID,
            },
        )


def test_pending_import_recovery_and_safe_cancellation(
    database_engines: tuple[Engine, Engine],
    tmp_path: Path,
) -> None:
    _, migration_engine = database_engines
    owner = _owner(migration_engine, "recovery-owner")
    foreign = _owner(migration_engine, "recovery-foreign")
    source_instance_id = _seed_source_instance(migration_engine, owner)
    _seed_source_instance(migration_engine, owner)
    artifact_root = tmp_path / "private-artifacts"
    storage = LocalArtifactStorage(artifact_root, maximum_bytes=4096)
    settings = get_settings().model_copy(
        update={"artifact_storage_dir": artifact_root, "artifact_upload_max_bytes": 4096}
    )
    app.dependency_overrides[get_settings] = lambda: settings

    recovery_id, _ = _seed_batch(
        migration_engine,
        storage,
        owner,
        state="AWAITING_SOURCE_SELECTION",
        filename="pending-recovery.json",
        payload=b'{"synthetic":"recovery"}',
    )
    cancelled_payload = b'{"format":"TIVM_JSON","version":1,"records":[]}'
    cancel_id, cancel_path = _seed_batch(
        migration_engine,
        storage,
        owner,
        state="AWAITING_SOURCE_SELECTION",
        filename="pending-cancel.json",
        payload=cancelled_payload,
    )
    completed_id, _ = _seed_batch(
        migration_engine,
        storage,
        owner,
        state="COMPLETED",
        filename="completed.json",
        payload=b'{"synthetic":"completed"}',
        total_records=1,
        published_records=1,
    )
    processing_id, _ = _seed_batch(
        migration_engine,
        storage,
        owner,
        state="PARSING",
        filename="processing.json",
        payload=b'{"synthetic":"processing"}',
    )

    try:
        with _client(owner) as client, _client(foreign) as foreign_client:
            listing = client.get(
                f"/api/v1/tenants/{owner.tenant_id}/scanner-reports",
                params={"status_group": "IN_PROGRESS"},
            )
            assert listing.status_code == 200, listing.text
            pending = {item["import_id"]: item for item in listing.json()["items"]}
            assert str(recovery_id) in pending
            assert pending[str(recovery_id)]["original_filename"] == "pending-recovery.json"

            resumed = client.get(f"/api/v1/tenants/{owner.tenant_id}/imports/{recovery_id}/intake")
            assert resumed.status_code == 200, resumed.text
            assert resumed.json()["id"] == str(recovery_id)
            assert resumed.json()["next_action"] == "SELECT_SOURCE"
            selected = client.post(
                f"/api/v1/tenants/{owner.tenant_id}/imports/{recovery_id}/source-selection",
                json={
                    "source_instance_id": str(source_instance_id),
                    "expected_version": resumed.json()["version_no"],
                },
                headers=_headers(client),
            )
            assert selected.status_code == 200, selected.text
            assert selected.json()["id"] == str(recovery_id)
            assert selected.json()["state"] == "STORED"

            correlation_id = uuid4()
            reason = "User abandoned this synthetic import"
            cancelled = client.post(
                f"/api/v1/tenants/{owner.tenant_id}/imports/{cancel_id}/cancel",
                json={"reason": reason},
                headers=_headers(client, correlation_id),
            )
            assert cancelled.status_code == 200, cancelled.text
            assert cancelled.json()["state"] == "CANCELLED_BEFORE_PUBLISH"
            assert cancelled.json()["replay"] is False
            assert cancelled.json()["published_records"] == 0
            assert cancel_path.is_file()

            replay = client.post(
                f"/api/v1/tenants/{owner.tenant_id}/imports/{cancel_id}/cancel",
                json={"reason": reason},
                headers=_headers(client, correlation_id),
            )
            assert replay.status_code == 200
            assert replay.json()["replay"] is True
            no_change = client.post(
                f"/api/v1/tenants/{owner.tenant_id}/imports/{cancel_id}/cancel",
                json={"reason": "A different valid follow-up reason"},
                headers=_headers(client),
            )
            assert no_change.status_code == 200
            assert no_change.json()["replay"] is True

            blocked_reupload = client.post(
                f"/api/v1/tenants/{owner.tenant_id}/imports",
                files={
                    "artifact": (
                        "pending-cancel.json",
                        cancelled_payload,
                        "application/json",
                    )
                },
                headers=_headers(client),
            )
            assert blocked_reupload.status_code == 409
            assert blocked_reupload.json()["detail"]["code"] == (
                "CANCELLED_IMPORT_REUPLOAD_BLOCKED"
            )

            completed = client.post(
                f"/api/v1/tenants/{owner.tenant_id}/imports/{completed_id}/cancel",
                json={"reason": "Must reject completed import"},
                headers=_headers(client),
            )
            assert completed.status_code == 409
            processing = client.post(
                f"/api/v1/tenants/{owner.tenant_id}/imports/{processing_id}/cancel",
                json={"reason": "Must reject processing import"},
                headers=_headers(client),
            )
            assert processing.status_code == 409
            cross_tenant = foreign_client.post(
                f"/api/v1/tenants/{foreign.tenant_id}/imports/{cancel_id}/cancel",
                json={"reason": "Cross tenant must not resolve"},
                headers=_headers(foreign_client),
            )
            assert cross_tenant.status_code == 404

        with migration_engine.connect() as connection:
            event = connection.execute(
                text(
                    "SELECT actor_principal_id,occurred_at,reason FROM ingestion.events "
                    "WHERE tenant_id=:tenant_id AND batch_id=:batch_id "
                    "AND new_state='CANCELLED_BEFORE_PUBLISH'"
                ),
                {"tenant_id": owner.tenant_id, "batch_id": cancel_id},
            ).one()
            assert event.actor_principal_id == owner.principal_id
            assert event.occurred_at is not None
            assert event.reason == reason
            assert (
                connection.scalar(
                    text(
                        "SELECT count(*) FROM ingestion.events WHERE tenant_id=:tenant_id "
                        "AND batch_id=:batch_id AND new_state='CANCELLED_BEFORE_PUBLISH'"
                    ),
                    {"tenant_id": owner.tenant_id, "batch_id": cancel_id},
                )
                == 1
            )
            assert (
                connection.scalar(
                    text(
                        "SELECT count(*) FROM ingestion.command_receipts "
                        "WHERE tenant_id=:tenant_id "
                        "AND batch_id=:batch_id AND command_type='CANCEL_IMPORT'"
                    ),
                    {"tenant_id": owner.tenant_id, "batch_id": cancel_id},
                )
                == 1
            )
            assert (
                connection.scalar(
                    text(
                        "SELECT count(*) FROM detection.observations WHERE tenant_id=:tenant_id "
                        "AND import_batch_id=:batch_id"
                    ),
                    {"tenant_id": owner.tenant_id, "batch_id": cancel_id},
                )
                == 0
            )
            assert (
                connection.scalar(
                    text(
                        "SELECT count(*) FROM ingestion.import_batches "
                        "WHERE tenant_id=:tenant_id AND id=:batch_id AND state NOT IN ("
                        "'COMPLETED','COMPLETED_WITH_QUARANTINE','FAILED_BEFORE_PUBLISH',"
                        "'CANCELLED_BEFORE_PUBLISH')"
                    ),
                    {"tenant_id": owner.tenant_id, "batch_id": cancel_id},
                )
                == 0
            )
    finally:
        app.dependency_overrides.pop(get_settings, None)


def _create_greenbone_source(client, owner: Owner, namespace: str) -> dict[str, object]:
    catalog = client.get(f"/api/v1/tenants/{owner.tenant_id}/sources/catalog")
    assert catalog.status_code == 200, catalog.text
    greenbone = next(
        item for item in catalog.json()["items"] if item["source_code"] == "GREENBONE_GVM_XML"
    )
    created = client.post(
        f"/api/v1/tenants/{owner.tenant_id}/source-instances",
        json={
            "source_system_id": greenbone["source_system_id"],
            "source_contract_id": greenbone["source_contract_id"],
            "namespace": namespace,
            "display_name": namespace.replace("-", " ").title(),
        },
        headers=_headers(client),
    )
    assert created.status_code == 201, created.text
    return created.json()


def test_greenbone_pending_recovery_and_inline_source_cardinality(
    database_engines: tuple[Engine, Engine],
    tmp_path: Path,
) -> None:
    _, migration_engine = database_engines
    zero = _owner(migration_engine, "greenbone-zero-source")
    one = _owner(migration_engine, "greenbone-one-source")
    many = _owner(migration_engine, "greenbone-many-sources")
    late = _owner(migration_engine, "greenbone-late-source")
    artifact_root = tmp_path / "greenbone-pending-artifacts"
    settings = get_settings().model_copy(
        update={"artifact_storage_dir": artifact_root, "artifact_upload_max_bytes": 1024 * 1024}
    )
    app.dependency_overrides[get_settings] = lambda: settings
    payload = GREENBONE.read_bytes()

    try:
        with (
            _client(zero) as zero_client,
            _client(one) as one_client,
            _client(many) as many_client,
            _client(late) as late_client,
        ):
            uploaded = zero_client.post(
                f"/api/v1/tenants/{zero.tenant_id}/imports",
                files={"artifact": ("pending-greenbone.xml", payload, "application/xml")},
                headers=_headers(zero_client),
            )
            assert uploaded.status_code == 201, uploaded.text
            pending = uploaded.json()
            assert pending["state"] == "AWAITING_SOURCE_SELECTION"

            listing = zero_client.get(
                f"/api/v1/tenants/{zero.tenant_id}/scanner-reports",
                params={"status_group": "IN_PROGRESS"},
            )
            assert listing.status_code == 200, listing.text
            assert [item["import_id"] for item in listing.json()["items"]] == [pending["id"]]
            candidates = zero_client.get(
                f"/api/v1/tenants/{zero.tenant_id}/imports/{pending['id']}/source-candidates"
            )
            assert candidates.status_code == 200, candidates.text
            assert candidates.json() == {
                "detected_source_code": "GREENBONE_GVM_XML",
                "detected_source_display_name": "Greenbone GVM XML",
                "can_create_default": True,
                "items": [],
            }

            replay = zero_client.post(
                f"/api/v1/tenants/{zero.tenant_id}/imports",
                files={"artifact": ("same-pending.xml", payload, "application/xml")},
                headers=_headers(zero_client),
            )
            assert replay.status_code == 201, replay.text
            assert replay.json()["id"] == pending["id"]
            assert replay.json()["replay"] is True
            inline = zero_client.post(
                f"/api/v1/tenants/{zero.tenant_id}/imports/{pending['id']}/source-instance",
                json={"expected_version": pending["version_no"]},
                headers=_headers(zero_client),
            )
            assert inline.status_code == 200, inline.text
            assert inline.json()["id"] == pending["id"]
            assert inline.json()["state"] == "STORED"
            assert inline.json()["source_instance_id"] is not None

            one_source = _create_greenbone_source(one_client, one, "greenbone-production")
            automatic = one_client.post(
                f"/api/v1/tenants/{one.tenant_id}/imports",
                files={"artifact": ("one-source.xml", payload, "application/xml")},
                headers=_headers(one_client),
            )
            assert automatic.status_code == 201, automatic.text
            assert automatic.json()["state"] == "STORED"
            assert automatic.json()["source_instance_id"] == one_source["id"]
            assert automatic.json()["source_selection_method"] == "AUTO_UNIQUE"

            first = _create_greenbone_source(many_client, many, "greenbone-primary")
            _create_greenbone_source(many_client, many, "greenbone-secondary")
            ambiguous = many_client.post(
                f"/api/v1/tenants/{many.tenant_id}/imports",
                files={"artifact": ("many-sources.xml", payload, "application/xml")},
                headers=_headers(many_client),
            )
            assert ambiguous.status_code == 201, ambiguous.text
            assert ambiguous.json()["state"] == "AWAITING_SOURCE_SELECTION"
            many_candidates = many_client.get(
                f"/api/v1/tenants/{many.tenant_id}/imports/{ambiguous.json()['id']}"
                "/source-candidates"
            )
            assert many_candidates.status_code == 200
            assert len(many_candidates.json()["items"]) == 2
            selected = many_client.post(
                f"/api/v1/tenants/{many.tenant_id}/imports/{ambiguous.json()['id']}"
                "/source-selection",
                json={
                    "source_instance_id": first["id"],
                    "expected_version": ambiguous.json()["version_no"],
                },
                headers=_headers(many_client),
            )
            assert selected.status_code == 200, selected.text
            assert selected.json()["id"] == ambiguous.json()["id"]

            late_upload = late_client.post(
                f"/api/v1/tenants/{late.tenant_id}/imports",
                files={"artifact": ("late-source.xml", payload, "application/xml")},
                headers=_headers(late_client),
            )
            assert late_upload.status_code == 201
            assert late_upload.json()["state"] == "AWAITING_SOURCE_SELECTION"
            _create_greenbone_source(late_client, late, "greenbone-created-later")
            late_replay = late_client.post(
                f"/api/v1/tenants/{late.tenant_id}/imports",
                files={"artifact": ("late-source-retry.xml", payload, "application/xml")},
                headers=_headers(late_client),
            )
            assert late_replay.status_code == 201, late_replay.text
            assert late_replay.json()["id"] == late_upload.json()["id"]
            assert late_replay.json()["state"] == "AWAITING_SOURCE_SELECTION"
            assert late_replay.json()["replay"] is True

        with migration_engine.connect() as connection:
            assert (
                connection.scalar(
                    text(
                        "SELECT count(*) FROM ingestion.import_batches WHERE tenant_id=:tenant_id"
                    ),
                    {"tenant_id": zero.tenant_id},
                )
                == 1
            )
            assert (
                connection.scalar(
                    text(
                        "SELECT count(*) FROM ingestion.ingestion_artifacts "
                        "WHERE tenant_id=:tenant_id"
                    ),
                    {"tenant_id": zero.tenant_id},
                )
                == 1
            )
    finally:
        app.dependency_overrides.pop(get_settings, None)
