"""Compare visible link text with the address it would open."""

from __future__ import annotations

from phishlens.analyzers.base import BaseAnalyzer, Submission
from phishlens.brands import brands_in_text, official_domain, registrable_domain
from phishlens.extract import clip, link_pairs, parse_url
from phishlens.models import Observation, SourceReport


class LinkMismatchAnalyzer(BaseAnalyzer):
    id = "link_mismatch"
    label = "Link text comparison"
    source_kind = "heuristic"

    def execute(self, submission: Submission) -> tuple[SourceReport, list[Observation]]:
        pairs = link_pairs(submission.content)
        if not pairs:
            return (
                self.report("skipped", "No paired link text and destination were found."),
                [],
            )
        findings: list[Observation] = []
        for index, (visible, href) in enumerate(pairs):
            destination = parse_url(href)
            if destination is None or not destination.host:
                continue
            if _conflicts(visible, destination.host):
                findings.append(
                    self.clue(
                        observation_id=f"mismatch-{index}",
                        title="The link text and the destination do not match",
                        detail=(
                            f"The text shows “{clip(visible, 80)}”, but the address goes to {destination.host}. "
                            "Trust the host in the address, and only when you recognize it on your own."
                        ),
                        evidence=href,
                        severity="high",
                    )
                )
        detail = f"Compared text and destination for {len(pairs)} link(s)."
        return self.report("used", detail), findings


def _conflicts(visible: str, href_host: str) -> bool:
    visible_url = parse_url(visible.strip())
    href_registered = registrable_domain(href_host)
    if visible_url and visible_url.host:
        return registrable_domain(visible_url.host) != href_registered
    for brand in brands_in_text(visible):
        if not official_domain(brand, href_registered):
            return True
    return False
