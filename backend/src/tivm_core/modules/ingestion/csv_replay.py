"""Comparador puro de replay para canonical rows CSV; no deduplica ni persiste."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from tivm_core.modules.ingestion.multiscanner_csv import CanonicalCsvRow
from tivm_core.modules.ingestion.states import UniversalIssueCode


class ReplayState(StrEnum):
    NEW = "NEW"
    REOBSERVED = "REOBSERVED"
    DUPLICATE = "DUPLICATE"
    EVIDENCE_VARIANT = "EVIDENCE_VARIANT"
    NOT_PROCESSABLE = "NOT_PROCESSABLE"


@dataclass(frozen=True, slots=True)
class ReplayIssue:
    code: UniversalIssueCode
    field_path: str


@dataclass(frozen=True, slots=True)
class ReplayDecision:
    record: CanonicalCsvRow
    state: ReplayState
    issues: tuple[ReplayIssue, ...] = ()


def _occurrence(row: CanonicalCsvRow) -> bytes | None:
    strong = row.identities.source_occurrence_sha256
    fallback = row.identities.occurrence_fingerprint_sha256
    if (strong is None) == (fallback is None):
        return None
    return strong if strong is not None else fallback


def compare_csv_replay(
    baseline: Sequence[CanonicalCsvRow],
    current: Sequence[CanonicalCsvRow],
) -> tuple[ReplayDecision, ...]:
    """Devuelve una decisión por fila actual, sin cambiar orden ni cardinalidad."""

    historical: dict[bytes, dict[bytes, set[tuple[bytes | None, bytes]]]] = defaultdict(
        lambda: defaultdict(set)
    )
    for row in baseline:
        finding = row.identities.source_finding_sha256
        occurrence = _occurrence(row)
        if row.processability.state != "PROCESSABLE" or finding is None or occurrence is None:
            continue
        historical[finding][occurrence].add(
            (
                row.identities.evidence_fingerprint_sha256,
                row.identities.material_fingerprint_sha256,
            )
        )

    decisions: list[ReplayDecision] = []
    for row in current:
        finding = row.identities.source_finding_sha256
        occurrence = _occurrence(row)
        if row.processability.state != "PROCESSABLE" or finding is None or occurrence is None:
            decisions.append(ReplayDecision(row, ReplayState.NOT_PROCESSABLE))
            continue
        finding_history = historical.get(finding)
        if not finding_history:
            decisions.append(ReplayDecision(row, ReplayState.NEW))
            continue
        occurrence_history = finding_history.get(occurrence)
        if not occurrence_history:
            decisions.append(ReplayDecision(row, ReplayState.REOBSERVED))
            continue

        evidence = row.identities.evidence_fingerprint_sha256
        material = row.identities.material_fingerprint_sha256
        if (evidence, material) in occurrence_history:
            decisions.append(ReplayDecision(row, ReplayState.DUPLICATE))
            continue

        issues: list[ReplayIssue] = []
        if any(historical_evidence != evidence for historical_evidence, _ in occurrence_history):
            issues.append(ReplayIssue(UniversalIssueCode.EVIDENCE_VARIANT, "evidence"))
        if any(historical_material != material for _, historical_material in occurrence_history):
            issues.append(ReplayIssue(UniversalIssueCode.CANONICAL_VARIANT, "canonical_material"))
        decisions.append(ReplayDecision(row, ReplayState.EVIDENCE_VARIANT, tuple(issues)))

    if len(decisions) != len(current):
        raise RuntimeError("replay comparison changed current cardinality")
    return tuple(decisions)
