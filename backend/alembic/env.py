"""Entorno Alembic con conexión DDL separada."""

from logging.config import fileConfig

from alembic import context
from tivm_core.core.config import get_settings
from tivm_core.db.base import Base
from tivm_core.db.session import create_migration_engine
from tivm_core.modules.asset_identity.models import (
    Asset,
    AssetCommandReceipt,
    AssetEvent,
    AssetIdentifier,
)
from tivm_core.modules.iam.authentication_models import AuthenticationAttempt
from tivm_core.modules.iam.membership_models import AuthorizationEvent, Membership
from tivm_core.modules.iam.models import (
    PasswordCredential,
    PlatformAuditEvent,
    Principal,
    Tenant,
    TenantDeletionOperation,
)
from tivm_core.modules.iam.role_models import (
    AuthorizationRoleEvent,
    Capability,
    MembershipRole,
    TenantRole,
    TenantRoleCapability,
)
from tivm_core.modules.iam.security_event_models import SecurityEvent
from tivm_core.modules.iam.session_models import AuthSession
from tivm_core.modules.ingestion.intelligence_models import (
    IntelligenceArtifactBlob,
    IntelligenceArtifactManifest,
    IntelligenceBatch,
    IntelligenceError,
    IntelligenceExecution,
    IntelligencePublication,
    IntelligenceTechnicalEvent,
)
from tivm_core.modules.ingestion.models import (
    CommandReceipt as IngestionCommandReceipt,
)
from tivm_core.modules.ingestion.models import (
    HistoricalComparison,
    HistoricalComparisonRecord,
    ImportAct,
    ImportApproval,
    ImportBatch,
    ImportReconciliation,
    IngestionArtifact,
    IngestionEvent,
    ParserRun,
    ProfileField,
    ProfileRun,
    StagingIssue,
    StagingRecord,
    TechnicalSnapshot,
)
from tivm_core.modules.ingestion.openvas_models import (
    OpenvasContextualBinding,
    OpenvasDefinition,
    OpenvasObservationLineage,
    OpenvasPublication,
)
from tivm_core.modules.ingestion.universal_models import (
    CanonicalObservationAssetIdentifier,
    CanonicalObservationSourceTimestamp,
    DefinitionAuthorityRegistry,
    ImportBatchUniversalContract,
    MultiscannerCsvSourceTimestamp,
    ObservationReference,
    SourceContractUniversalBinding,
    StagingCanonicalObservation,
    StagingClassificationMaterialization,
    StagingUniversalResolution,
    TechnicalSnapshotV2,
    TechnicalSnapshotV2IssueMember,
    TechnicalSnapshotV2RecordMember,
    UniversalCatalogCommandReceipt,
    UniversalCatalogEvent,
    UniversalSourceManifest,
)
from tivm_core.modules.ops.models import (
    IntelligenceJob,
    IntelligenceJobTarget,
    IntelligenceWorkerNode,
)
from tivm_core.modules.source_management.models import (
    IntelligenceSourceConfig,
    MappingVersion,
    SourceContract,
    SourceInstance,
    SourceSystem,
)
from tivm_core.modules.vulnerability_management.models import (
    CommandReceipt,
    Finding,
    FindingEvent,
    FindingReference,
    Observation,
    Vulnerability,
    VulnerabilityIdentifier,
)

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

MODELS = (
    Tenant,
    Principal,
    PlatformAuditEvent,
    TenantDeletionOperation,
    PasswordCredential,
    AuthSession,
    AuthenticationAttempt,
    Membership,
    AuthorizationEvent,
    Capability,
    TenantRole,
    TenantRoleCapability,
    MembershipRole,
    AuthorizationRoleEvent,
    SecurityEvent,
    Asset,
    AssetIdentifier,
    AssetCommandReceipt,
    AssetEvent,
    Vulnerability,
    VulnerabilityIdentifier,
    Finding,
    FindingReference,
    CommandReceipt,
    Observation,
    FindingEvent,
    SourceSystem,
    SourceContract,
    SourceInstance,
    MappingVersion,
    IntelligenceSourceConfig,
    IngestionArtifact,
    ImportBatch,
    StagingRecord,
    StagingIssue,
    IngestionCommandReceipt,
    IngestionEvent,
    ParserRun,
    ProfileRun,
    ProfileField,
    TechnicalSnapshot,
    OpenvasContextualBinding,
    OpenvasDefinition,
    OpenvasPublication,
    OpenvasObservationLineage,
    DefinitionAuthorityRegistry,
    UniversalSourceManifest,
    SourceContractUniversalBinding,
    UniversalCatalogCommandReceipt,
    UniversalCatalogEvent,
    ImportBatchUniversalContract,
    StagingCanonicalObservation,
    CanonicalObservationAssetIdentifier,
    CanonicalObservationSourceTimestamp,
    MultiscannerCsvSourceTimestamp,
    StagingClassificationMaterialization,
    StagingUniversalResolution,
    TechnicalSnapshotV2,
    TechnicalSnapshotV2RecordMember,
    TechnicalSnapshotV2IssueMember,
    ObservationReference,
    HistoricalComparison,
    HistoricalComparisonRecord,
    ImportApproval,
    ImportReconciliation,
    ImportAct,
    IntelligenceJob,
    IntelligenceJobTarget,
    IntelligenceWorkerNode,
    IntelligenceExecution,
    IntelligenceBatch,
    IntelligenceArtifactBlob,
    IntelligenceArtifactManifest,
    IntelligenceError,
    IntelligencePublication,
    IntelligenceTechnicalEvent,
)
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Genera SQL sin abrir una conexión."""
    settings = get_settings()
    context.configure(
        url=settings.migration_database_url.get_secret_value(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        include_schemas=True,
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Ejecuta migraciones con el rol dedicado de DDL."""
    engine = create_migration_engine(get_settings())
    try:
        with engine.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                include_schemas=True,
                compare_type=True,
            )

            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
