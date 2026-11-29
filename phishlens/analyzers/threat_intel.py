"""Optional reputation lookup. Sends extracted links only, and only when configured.

PhishLens does not open the submitted link. A configured service receives the URL.
"""

from __future__ import annotations

import httpx

from phishlens.analyzers.base import BaseAnalyzer, Submission
from phishlens.config import Settings
from phishlens.models import Observation, SourceReport


class ThreatIntelAnalyzer(BaseAnalyzer):
    id = "threat_intel"
    label = "Reputation service"
    source_kind = "threat_intel"

    def __init__(self, settings: Settings, client: httpx.Client | None = None) -> None:
        self.settings = settings
        self.client = client

    @property
    def configured(self) -> bool:
        return bool(self.settings.threat_intel_url and self.settings.threat_intel_api_key)

    def execute(self, submission: Submission) -> tuple[SourceReport, list[Observation]]:
        if not self.configured:
            return (
                self.report(
                    "not_configured",
                    "No reputation service is configured. Links are not sent anywhere for this check.",
                ),
                [],
            )
        urls = [url for url in submission.urls[:5] if url.scheme in {"http", "https"}]
        if not urls:
            return self.report("skipped", "No ordinary web links to send to the reputation service."), []
        findings: list[Observation] = []
        try:
            for url in urls:
                payload = self._lookup(url.raw)
                if payload.get("threat") is True:
                    detail = str(payload.get("detail") or "The configured service listed this address.").strip()
                    findings.append(
                        self.clue(
                            observation_id=f"intel-{url.host.replace('.', '-')[:40]}",
                            title="A configured reputation service listed this link",
                            detail=detail[:400] + " PhishLens did not open the link.",
                            evidence=url.raw,
                            severity="high",
                        )
                    )
        except Exception:
            return (
                self.report("unavailable", "The reputation service did not answer. Local checks still ran."),
                [],
            )
        if findings:
            return self.report("used", f"Asked the configured service about {len(urls)} link(s)."), findings
        return (
            self.report("used", f"The configured service did not list {len(urls)} link(s). That is not proof they are safe."),
            [],
        )

    def _lookup(self, url: str) -> dict:
        headers = {"Authorization": f"Bearer {self.settings.threat_intel_api_key}"}
        if self.client is not None:
            response = self.client.post(self.settings.threat_intel_url, json={"url": url}, headers=headers)
        else:
            with httpx.Client(timeout=8.0) as client:
                response = client.post(self.settings.threat_intel_url, json={"url": url}, headers=headers)
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError("Reputation response was not an object.")
        return data
