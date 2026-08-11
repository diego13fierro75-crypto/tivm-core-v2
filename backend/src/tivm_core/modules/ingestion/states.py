"""Estados explícitos de Ingesta I0, sin ejecutar parsing ni publicación."""

from enum import StrEnum


class ArtifactStatus(StrEnum):
    RECEIVED = "RECEIVED"
    STORED = "STORED"
    QUARANTINED = "QUARANTINED"


class BatchState(StrEnum):
    RECEIVED = "RECEIVED"
    STORED = "STORED"
    PARSING = "PARSING"
    PARSED = "PARSED"
    VALIDATING = "VALIDATING"
    VALIDATED = "VALIDATED"
    RESOLVING_ASSETS = "RESOLVING_ASSETS"
    ASSET_RESOLUTION_COMPLETED = "ASSET_RESOLUTION_COMPLETED"
    READY_TO_PUBLISH = "READY_TO_PUBLISH"
    PUBLISHING = "PUBLISHING"
    COMPLETED = "COMPLETED"
    COMPLETED_WITH_QUARANTINE = "COMPLETED_WITH_QUARANTINE"
    PUBLICATION_INTERRUPTED = "PUBLICATION_INTERRUPTED"
    FAILED_BEFORE_PUBLISH = "FAILED_BEFORE_PUBLISH"
    CANCELLED_BEFORE_PUBLISH = "CANCELLED_BEFORE_PUBLISH"


class ValidationState(StrEnum):
    PENDING = "PENDING"
    VALID = "VALID"
    INVALID = "INVALID"


class ResolutionState(StrEnum):
    NOT_ATTEMPTED = "NOT_ATTEMPTED"
    MATCHED = "MATCHED"
    UNRESOLVED = "UNRESOLVED"
    AMBIGUOUS = "AMBIGUOUS"
    CONFLICT = "CONFLICT"
    QUARANTINED = "QUARANTINED"


class PublicationState(StrEnum):
    NOT_READY = "NOT_READY"
    READY = "READY"
    PUBLISHING = "PUBLISHING"
    PUBLISHED = "PUBLISHED"
    NOT_PUBLISHABLE = "NOT_PUBLISHABLE"


class FinalDisposition(StrEnum):
    PUBLISHED = "PUBLISHED"
    REJECTED = "REJECTED"
    UNRESOLVED_ASSET = "UNRESOLVED_ASSET"
    AMBIGUOUS_ASSET = "AMBIGUOUS_ASSET"
    CONFLICT = "CONFLICT"
    QUARANTINED = "QUARANTINED"
    CANCELLED = "CANCELLED"


class IssuePhase(StrEnum):
    STORE = "STORE"
    PARSE = "PARSE"
    MAP = "MAP"
    VALIDATE = "VALIDATE"
    RESOLVE_ASSET = "RESOLVE_ASSET"
    CLASSIFY = "CLASSIFY"
    PUBLISH = "PUBLISH"
    RECONCILE = "RECONCILE"


class IssueSeverity(StrEnum):
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


class ActorKind(StrEnum):
    HUMAN = "HUMAN"
    SYSTEM = "SYSTEM"


class EventType(StrEnum):
    BATCH_CREATED = "BATCH_CREATED"
    BATCH_STATE_CHANGED = "BATCH_STATE_CHANGED"
    STAGING_RECORD_ADDED = "STAGING_RECORD_ADDED"
    STAGING_ISSUE_ADDED = "STAGING_ISSUE_ADDED"
    STAGING_RECORD_RESOLVED = "STAGING_RECORD_RESOLVED"


class ParserRunState(StrEnum):
    STARTED = "STARTED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    SUPERSEDED = "SUPERSEDED"


class ExecutorKind(StrEnum):
    HUMAN = "HUMAN"
    SYSTEM = "SYSTEM"


TERMINAL_BATCH_STATES = frozenset(
    {
        BatchState.COMPLETED,
        BatchState.COMPLETED_WITH_QUARANTINE,
        BatchState.FAILED_BEFORE_PUBLISH,
        BatchState.CANCELLED_BEFORE_PUBLISH,
    }
)


ALLOWED_BATCH_TRANSITIONS: dict[BatchState, frozenset[BatchState]] = {
    BatchState.RECEIVED: frozenset(
        {BatchState.STORED, BatchState.FAILED_BEFORE_PUBLISH, BatchState.CANCELLED_BEFORE_PUBLISH}
    ),
    BatchState.STORED: frozenset(
        {BatchState.PARSING, BatchState.FAILED_BEFORE_PUBLISH, BatchState.CANCELLED_BEFORE_PUBLISH}
    ),
    BatchState.PARSING: frozenset({BatchState.PARSED, BatchState.FAILED_BEFORE_PUBLISH}),
    BatchState.PARSED: frozenset({BatchState.VALIDATING, BatchState.FAILED_BEFORE_PUBLISH}),
    BatchState.VALIDATING: frozenset({BatchState.VALIDATED, BatchState.FAILED_BEFORE_PUBLISH}),
    BatchState.VALIDATED: frozenset(
        {
            BatchState.RESOLVING_ASSETS,
            BatchState.READY_TO_PUBLISH,
            BatchState.COMPLETED_WITH_QUARANTINE,
            BatchState.CANCELLED_BEFORE_PUBLISH,
        }
    ),
    BatchState.RESOLVING_ASSETS: frozenset(
        {BatchState.ASSET_RESOLUTION_COMPLETED, BatchState.READY_TO_PUBLISH}
    ),
    BatchState.ASSET_RESOLUTION_COMPLETED: frozenset({BatchState.CANCELLED_BEFORE_PUBLISH}),
    BatchState.READY_TO_PUBLISH: frozenset(
        {BatchState.PUBLISHING, BatchState.CANCELLED_BEFORE_PUBLISH}
    ),
    BatchState.PUBLISHING: frozenset(
        {
            BatchState.COMPLETED,
            BatchState.COMPLETED_WITH_QUARANTINE,
            BatchState.PUBLICATION_INTERRUPTED,
        }
    ),
    BatchState.PUBLICATION_INTERRUPTED: frozenset({BatchState.PUBLISHING}),
    BatchState.COMPLETED: frozenset(),
    BatchState.COMPLETED_WITH_QUARANTINE: frozenset(),
    BatchState.FAILED_BEFORE_PUBLISH: frozenset(),
    BatchState.CANCELLED_BEFORE_PUBLISH: frozenset(),
}
