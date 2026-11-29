"""Optional local domain list. The file is operator data and is not required."""

from __future__ import annotations

from phishlens.analyzers.base import BaseAnalyzer, Submission
from phishlens.brands import registrable_domain
from phishlens.config import Settings
from phishlens.models import Observation, SourceReport


class BlocklistAnalyzer(BaseAnalyzer):
    id = "blocklist"
    label = "Local blocklist"
    source_kind = "blocklist"

    def __init__(self, settings: Settings) -> None:
        self.path = settings.blocklist_path

    def _domains(self) -> list[str] | None:
        if not self.path.is_file():
            return None
        domains: list[str] = []
        for raw in self.path.read_text(encoding="utf-8").splitlines():
            line = raw.strip().lower()
            if not line or line.startswith("#"):
                continue
            domains.append(line.split()[0])
        return domains

    def execute(self, submission: Submission) -> tuple[SourceReport, list[Observation]]:
        domains = self._domains()
        if domains is None:
            return (
                self.report("not_configured", "No local blocklist file was found. Add one only if you want this check."),
                [],
            )
        if not domains:
            return self.report("not_configured", "The blocklist file has no domains."), []
        if not submission.urls:
            return self.report("skipped", "No links to compare with the blocklist."), []
        listed = set(domains)
        findings: list[Observation] = []
        for url in submission.urls[:10]:
            host = url.host.lower()
            if not host:
                continue
            registered = registrable_domain(host)
            if host in listed or registered in listed or any(host.endswith("." + item) for item in listed):
                findings.append(
                    self.clue(
                        observation_id=f"blocklist-{host.replace('.', '-')[:40]}",
                        title="The domain is on the local blocklist",
                        detail="Someone operating this PhishLens instance listed this domain. Treat that as a local warning, not a global feed.",
                        evidence=url.raw,
                        severity="high",
                    )
                )
        return (
            self.report("used", f"Checked links against {len(listed)} local domain(s)."),
            findings,
        )
