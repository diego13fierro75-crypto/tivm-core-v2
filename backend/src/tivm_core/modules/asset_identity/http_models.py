"""Contratos HTTP tenant-scoped del módulo de activos."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


ManualIdentifierType = Literal["HOSTNAME", "FQDN", "IP_ADDRESS"]


class ManualIdentifierRequest(StrictModel):
    identifier_type: ManualIdentifierType
    value: Annotated[str, Field(min_length=1, max_length=1024)]


class AssetCreateRequest(StrictModel):
    display_name: Annotated[str, Field(min_length=1, max_length=200)]
    environment: Annotated[str | None, Field(min_length=1, max_length=100)] = None
    location: Annotated[str | None, Field(min_length=1, max_length=200)] = None
    identifiers: Annotated[tuple[ManualIdentifierRequest, ...], Field(max_length=50)] = ()


class AssetContextUpdateRequest(StrictModel):
    expected_version: Annotated[int, Field(ge=1)]
    display_name: Annotated[str | None, Field(min_length=1, max_length=200)] = None
    environment: Annotated[str | None, Field(min_length=1, max_length=100)] = None
    location: Annotated[str | None, Field(min_length=1, max_length=200)] = None

    @model_validator(mode="after")
    def require_update(self) -> "AssetContextUpdateRequest":
        changed = self.model_fields_set - {"expected_version"}
        if not changed or ("display_name" in changed and self.display_name is None):
            raise ValueError("at least one valid context field is required")
        return self


class AssetCriticalityRequest(StrictModel):
    expected_version: Annotated[int, Field(ge=1)]
    confidentiality: Annotated[int | None, Field(ge=1, le=4)] = None
    integrity: Annotated[int | None, Field(ge=1, le=4)] = None
    availability: Annotated[int | None, Field(ge=1, le=4)] = None

    @model_validator(mode="after")
    def require_complete_trio(self) -> "AssetCriticalityRequest":
        values = (self.confidentiality, self.integrity, self.availability)
        if not (
            all(value is None for value in values) or all(value is not None for value in values)
        ):
            raise ValueError("criticality must be UNKNOWN or a complete CIA trio")
        required = {"confidentiality", "integrity", "availability"}
        if not required.issubset(self.model_fields_set):
            raise ValueError("all CIA fields are required")
        return self


class AssetLifecycleRequest(StrictModel):
    expected_version: Annotated[int, Field(ge=1)]
    reason: Annotated[str, Field(min_length=1, max_length=500)]


class AssetIdentifierResponse(StrictModel):
    id: UUID
    identifier_type: str
    source_system: str
    raw_value: str
    normalized_value: str
    first_observed_at: datetime
    last_observed_at: datetime
    status: str


class AssetResponse(StrictModel):
    id: UUID
    asset_type: str
    display_name: str
    environment: str | None
    location: str | None
    status: str
    confidentiality: int | None
    integrity: int | None
    availability: int | None
    criticality_level: int | None
    created_at: datetime
    updated_at: datetime
    archived_at: datetime | None
    archive_reason: str | None
    version_no: int
    identifiers: tuple[AssetIdentifierResponse, ...] = ()


class AssetListResponse(StrictModel):
    items: tuple[AssetResponse, ...]
    next_cursor: str | None
