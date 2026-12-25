from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


IdentifierType = Literal["email", "phone", "username", "domain", "ip", "url", "crypto"]
Confidence = Literal["high", "medium", "low"]
Severity = Literal["info", "signal", "warning"]
ToolStatus = Literal["ok", "timeout", "error", "skipped"]


class EnrichRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=2048)
    type: IdentifierType | None = None


class Entity(BaseModel):
    id: str
    type: str
    label: str
    source: str
    confidence: Confidence
    meta: dict[str, Any] = Field(default_factory=dict)


class Edge(BaseModel):
    from_: str = Field(..., alias="from")
    to: str
    label: str
    source: str

    model_config = {"populate_by_name": True}


class Finding(BaseModel):
    tool: str
    category: str
    title: str
    detail: str
    url: str = ""
    severity: Severity = "info"


class ToolRun(BaseModel):
    tool: str
    status: ToolStatus
    durationMs: int
    hitCount: int
    summary: str


class EnrichResponse(BaseModel):
    query: str
    type: IdentifierType
    executedAt: str
    entities: list[Entity]
    edges: list[Edge]
    findings: list[Finding]
    toolRuns: list[ToolRun]
