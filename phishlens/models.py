"""Shared result types.

Observations are things a check found. The assessment is how PhishLens
reads those observations. They stay in separate fields on purpose.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class Observation(BaseModel):
    id: str
    title: str
    detail: str
    evidence: str = ""
    severity: str
    kind: str = "clue"
    source_id: str
    source_label: str


class SourceReport(BaseModel):
    id: str
    label: str
    kind: str
    status: str
    detail: str


class AnalysisResult(BaseModel):
    input_kind: str
    input_kind_label: str
    verdict: str
    verdict_label: str
    score: int = Field(ge=0, le=100)
    score_max: int = 100
    bands: dict[str, str]
    assessment: str
    observations: list[Observation]
    facts: list[str] = Field(default_factory=list)
    next_steps: list[str]
    sources: list[SourceReport]
    disclaimer: str
    stored: bool
    storage_note: str
