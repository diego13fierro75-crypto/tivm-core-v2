"""Tipos universales puros compartidos por contratos y servicios de ingesta."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator

from tivm_core.modules.ingestion.states import (
    UNIVERSAL_PROCESSABILITY_BASIS_CODES,
    UniversalIssueCode,
)
from tivm_core.modules.ingestion.universal_contract import PresenceState, require_canonical_set


def utf8_length(value: str) -> int:
    return len(value.encode("utf-8", errors="strict"))


class StrictFrozenModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


class TextFieldValueV1(StrictFrozenModel):
    state: PresenceState
    value: StrictStr | None = None

    @model_validator(mode="after")
    def shape(self) -> TextFieldValueV1:
        if (self.state is PresenceState.PRESENT) != (self.value is not None):
            raise ValueError("presence state/value mismatch")
        if self.value is not None and utf8_length(self.value) > 16_384:
            raise ValueError("semantic text exceeds 16,384 UTF-8 bytes")
        return self


class CanonicalIssueV1(StrictFrozenModel):
    issue_sequence: Annotated[StrictInt, Field(ge=1, le=50_000_000)]
    phase: Literal["CANONICALIZE", "CLASSIFY", "VALIDATE"]
    severity: Literal["INFO", "WARNING", "ERROR"]
    code: UniversalIssueCode
    field_path: TextFieldValueV1
    disposition_effect: Literal["OBSERVATION_NOT_PROCESSABLE", "PROJECTION_NOT_EVALUABLE", "NONE"]


class CanonicalProcessabilityV1(StrictFrozenModel):
    state: Literal["PROCESSABLE", "NOT_PROCESSABLE"]
    basis_codes: tuple[UniversalIssueCode, ...]

    @model_validator(mode="after")
    def basis(self) -> CanonicalProcessabilityV1:
        require_canonical_set(
            self.basis_codes,
            allowed=frozenset(code.value for code in UNIVERSAL_PROCESSABILITY_BASIS_CODES),
        )
        if self.state == "PROCESSABLE" and self.basis_codes:
            raise ValueError("PROCESSABLE requires an empty basis_codes set")
        if self.state == "NOT_PROCESSABLE" and not self.basis_codes:
            raise ValueError("NOT_PROCESSABLE requires at least one basis code")
        return self
