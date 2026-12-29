"""Base type for a check that can be added without changing the API."""

from __future__ import annotations

import logging

from phishlens.extract import ParsedUrl, clip
from phishlens.models import Observation, SourceReport

logger = logging.getLogger("phishlens")


class Submission:
    def __init__(
        self,
        content: str,
        kind: str,
        urls: list[ParsedUrl],
        headers: dict[str, str],
        url_total: int | None = None,
    ) -> None:
        self.content = content
        self.kind = kind
        self.urls = urls
        self.headers = headers
        self.url_total = len(urls) if url_total is None else url_total


class BaseAnalyzer:
    id = "base"
    label = "Base"
    source_kind = "heuristic"

    def report(self, status: str, detail: str) -> SourceReport:
        return SourceReport(
            id=self.id,
            label=self.label,
            kind=self.source_kind,
            status=status,
            detail=detail,
        )

    def clue(
        self,
        *,
        observation_id: str,
        title: str,
        detail: str,
        evidence: str = "",
        severity: str = "low",
        kind: str = "clue",
    ) -> Observation:
        return Observation(
            id=observation_id,
            title=title,
            detail=detail,
            evidence=clip(evidence) if evidence else "",
            severity=severity,
            kind=kind,
            source_id=self.id,
            source_label=self.label,
        )

    def run(self, submission: Submission) -> tuple[SourceReport, list[Observation]]:
        try:
            return self.execute(submission)
        except Exception:
            logger.error("Analyzer %s failed", self.id)
            return self.report("unavailable", "This check did not finish."), []

    def execute(self, submission: Submission) -> tuple[SourceReport, list[Observation]]:
        raise NotImplementedError
