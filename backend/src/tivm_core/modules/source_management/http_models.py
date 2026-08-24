"""Contratos HTTP mínimos para administración tenant de fuentes."""

from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SourceCatalogResponse(StrictModel):
    source_system_id: UUID
    source_code: str
    source_display_name: str
    source_contract_id: UUID
    contract_code: str
    contract_version: int
    format_kind: str


class SourceCatalogListResponse(StrictModel):
    items: tuple[SourceCatalogResponse, ...]


class SourceInstanceResponse(StrictModel):
    id: UUID
    source_system_id: UUID
    source_contract_id: UUID
    source_code: str
    contract_code: str
    namespace: str
    display_name: str
    status: str
    version_no: int


class SourceInstanceListResponse(StrictModel):
    items: tuple[SourceInstanceResponse, ...]


class CreateSourceInstanceRequest(StrictModel):
    source_system_id: UUID
    source_contract_id: UUID
    namespace: str = Field(min_length=1, max_length=64)
    display_name: str = Field(min_length=1, max_length=200)


class SetSourceInstanceStatusRequest(StrictModel):
    status: str
    expected_version: int = Field(ge=1)
