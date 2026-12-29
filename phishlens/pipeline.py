"""Run every registered check and keep clues separate from the assessment."""

from __future__ import annotations

from phishlens.analyzers import build_analyzers
from phishlens.analyzers.base import BaseAnalyzer, Submission
from phishlens.config import Settings
from phishlens import __version__
from phishlens.extract import bounded_urls, extract_urls, parse_headers, resolve_kind
from phishlens.normalize import prepare_text
from phishlens.models import AnalysisResult
from phishlens.scoring import (
    DISCLAIMER,
    KIND_LABELS,
    VERDICT_LABELS,
    bands,
    build_assessment,
    next_steps,
    order_observations,
    score_observations,
    verdict_for,
)
from phishlens.reading import reading_facts
from phishlens.storage import AnalysisStore, storage_note
from phishlens.training import example_count

# Live checks stay on the pasted text. Extra network checks wait for Analyze.
LIVE_HOLD = {"public_lookup", "public_intel", "threat_intel", "optional_ai"}


class Pipeline:
    def __init__(self, settings: Settings, analyzers: list[BaseAnalyzer] | None = None) -> None:
        self.settings = settings
        self.analyzers = build_analyzers(settings) if analyzers is None else analyzers
        self.store = AnalysisStore(settings)

    def meta(self) -> dict:
        blocklist = next((item for item in self.analyzers if item.id == "blocklist"), None)
        blocklist_on = False
        if blocklist is not None and hasattr(blocklist, "_domains"):
            domains = blocklist._domains()
            blocklist_on = bool(domains)
        return {
            "name": "PhishLens",
            "version": __version__,
            "storage_enabled": self.settings.allow_storage,
            "ai_configured": bool(self.settings.ai_api_key),
            "ai_model": self.settings.ai_model if self.settings.ai_api_key else None,
            "threat_intel_configured": bool(
                self.settings.threat_intel_url and self.settings.threat_intel_api_key
            ),
            "blocklist_configured": blocklist_on,
            "training_enabled": self.settings.allow_training,
            "training_examples": example_count(self.settings.training_path) if self.settings.allow_training else 0,
            "lookups_enabled": self.settings.allow_lookups,
            "urlhaus_configured": bool(self.settings.urlhaus_auth_key),
            "safe_browsing_configured": bool(self.settings.safe_browsing_key),
            "fetches_submitted_urls": False,
            "decrypts_traffic": False,
            "capture_max_bytes": 8 * 1024 * 1024,
            "bands": bands(),
            "disclaimer": DISCLAIMER,
            "analyzers": [
                {"id": item.id, "label": item.label, "kind": item.source_kind} for item in self.analyzers
            ],
        }

    def analyze(
        self,
        content: str,
        input_kind: str = "auto",
        remember: bool = False,
        live: bool = False,
    ) -> AnalysisResult:
        text = content.strip()
        if not text:
            raise ValueError("Paste a link, email, or message first.")
        if len(text) > 20000:
            raise ValueError("That is too long. Submit 20,000 characters or fewer.")
        if live:
            remember = False
        prepared = prepare_text(text)
        kind = resolve_kind(prepared, input_kind)
        found_urls = extract_urls(prepared)
        submission = Submission(
            content=prepared,
            kind=kind,
            urls=bounded_urls(found_urls),
            headers=parse_headers(prepared),
            url_total=len(found_urls),
        )
        observations = []
        sources = []
        for analyzer in self.analyzers:
            if live and analyzer.id in LIVE_HOLD:
                sources.append(
                    analyzer.report(
                        "skipped",
                        "Held for Analyze. The live check uses the pasted text only. Links were not opened.",
                    )
                )
                continue
            source, found = analyzer.run(submission)
            sources.append(source)
            observations.extend(found)
        ordered = order_observations(observations)
        score = score_observations(ordered)
        verdict = verdict_for(score)
        stored = False
        result = AnalysisResult(
            input_kind=kind,
            input_kind_label=KIND_LABELS.get(kind, kind),
            verdict=verdict,
            verdict_label=VERDICT_LABELS[verdict],
            score=score,
            bands=bands(),
            assessment=build_assessment(verdict, ordered),
            observations=ordered,
            facts=reading_facts(submission, ordered),
            next_steps=next_steps(verdict),
            sources=sources,
            disclaimer=DISCLAIMER,
            stored=False,
            storage_note="",
        )
        if remember:
            stored = self.store.save(text, result)
        result.stored = stored
        result.storage_note = storage_note(remember, self.settings.allow_storage, stored)
        return result
