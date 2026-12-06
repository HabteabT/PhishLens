"""Optional model review. It can raise the score and cannot lower it.

The submission is sent to the configured provider only when an API key is set.
"""

from __future__ import annotations

import json
import re

import httpx

from phishlens.analyzers.base import BaseAnalyzer, Submission
from phishlens.config import Settings
from phishlens.models import Observation, SourceReport
from phishlens.training import load_examples

SYSTEM_PROMPT = (
    "You help people decide whether a pasted message might be phishing. "
    "Do not write attacks, bypasses, phishing content, or exploit steps. "
    "Reply with JSON only, using this shape: "
    '{"concern":"low"|"medium"|"high","explanation":"one or two sentences naming defensive clues"}. '
    "high means the message fits common phishing patterns. "
    "low means you do not see strong clues. Do not claim certainty."
)
FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.I)


class OptionalAIAnalyzer(BaseAnalyzer):
    id = "optional_ai"
    label = "Optional AI review"
    source_kind = "ai"

    def __init__(self, settings: Settings, client: httpx.Client | None = None) -> None:
        self.settings = settings
        self.client = client

    def execute(self, submission: Submission) -> tuple[SourceReport, list[Observation]]:
        if not self.settings.ai_api_key:
            return (
                self.report(
                    "not_configured",
                    "No AI API key is set. This check stays off, and the message is not sent to a model.",
                ),
                [],
            )
        try:
            concern, explanation = self._review(submission.content)
        except Exception:
            return (
                self.report("unavailable", "The configured model did not return a usable review. Local checks still ran."),
                [],
            )
        severity = {"high": "medium", "medium": "low", "low": "info"}.get(concern, "info")
        finding = self.clue(
            observation_id="ai-review",
            title="Optional model review",
            detail=explanation,
            severity=severity,
            kind="model",
        )
        return (
            self.report(
                "used",
                "A configured model reviewed the text. Its comment can raise the score and cannot lower local checks.",
            ),
            [finding],
        )

    def _review(self, content: str) -> tuple[str, str]:
        endpoint = self.settings.ai_base_url.rstrip("/") + "/chat/completions"
        payload = {
            "model": self.settings.ai_model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": _user_message(self.settings, content)},
            ],
        }
        headers = {"Authorization": f"Bearer {self.settings.ai_api_key}"}
        if self.client is not None:
            response = self.client.post(endpoint, json=payload, headers=headers)
        else:
            with httpx.Client(timeout=20.0) as client:
                response = client.post(endpoint, json=payload, headers=headers)
        response.raise_for_status()
        body = response.json()
        text = body["choices"][0]["message"]["content"]
        parsed = _parse_json(text)
        concern = str(parsed.get("concern", "")).strip().lower()
        if concern not in {"low", "medium", "high"}:
            raise ValueError("Model concern was not low, medium, or high.")
        explanation = str(parsed.get("explanation", "")).strip()
        if not explanation:
            raise ValueError("Model explanation was empty.")
        return concern, explanation[:500]


def _user_message(settings: Settings, content: str) -> str:
    message = content[:20000]
    if not settings.allow_training:
        return message
    examples = load_examples(settings.training_path, limit=6)
    if not examples:
        return message
    lines = ["Operator labels from this machine. Use them only as context."]
    for item in examples:
        lines.append(f"{item['label']}: {item['text'][:400]}")
    lines.append("Message to review:")
    lines.append(message)
    return "\n".join(lines)


def _parse_json(text: str) -> dict:
    cleaned = FENCE_RE.sub("", text.strip())
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start < 0 or end < start:
        raise ValueError("Model did not return JSON.")
    parsed = json.loads(cleaned[start : end + 1])
    if not isinstance(parsed, dict):
        raise ValueError("Model JSON was not an object.")
    return parsed
