"""English phrase checks. These are clues about wording, not proof of intent."""

from __future__ import annotations

import re

from phishlens.analyzers.base import BaseAnalyzer, Submission
from phishlens.extract import visible_text
from phishlens.models import Observation, SourceReport

NEGATION_RE = re.compile(r"\b(never|do not|don't|dont|avoid|not)\s*$", re.I)

CATEGORIES = [
    {
        "id": "credential-request",
        "title": "Asks for a password or security code",
        "detail": (
            "The wording asks for something that can take over an account. "
            "A real organization rarely asks you to send a password or a one-time code by email or text."
        ),
        "severity": "high",
        "phrases": [
            "verify your password",
            "confirm your password",
            "enter your password",
            "reset your password",
            "update your password",
            "provide your password",
            "one-time password",
            "one time password",
            "one-time code",
            "one time code",
            "verification code",
            "security code",
            "login credentials",
            "sign-in credentials",
            "seed phrase",
            "recovery phrase",
            "social security number",
            "two-factor code",
        ],
    },
    {
        "id": "payment-request",
        "title": "Asks for payment or a gift card",
        "detail": (
            "Requests for gift cards, wire transfers, or wallet phrases are a common fraud pattern. "
            "Confirm any payment through a channel you already use."
        ),
        "severity": "high",
        "phrases": [
            "gift card",
            "gift cards",
            "wire transfer",
            "bank transfer",
            "routing number",
            "send bitcoin",
            "pay in bitcoin",
            "crypto wallet",
            "western union",
            "prepaid card",
        ],
    },
    {
        "id": "account-threat",
        "title": "Threatens the account or demands verification",
        "detail": "Pressure about a locked or unusual account is common in phishing. Check the account from a bookmark instead of the message.",
        "severity": "medium",
        "phrases": [
            "account suspended",
            "account has been suspended",
            "account will be closed",
            "account will be locked",
            "will be deactivated",
            "unusual activity",
            "unusual sign-in",
            "unusual login",
            "verify your account",
            "confirm your identity",
            "restricted your account",
            "temporary hold",
        ],
    },
    {
        "id": "secrecy",
        "title": "Tells you to keep it secret",
        "detail": "Asking you not to tell anyone, or not to contact the real organization, is a way to keep you from checking.",
        "severity": "medium",
        "phrases": [
            "do not tell anyone",
            "don't tell anyone",
            "do not tell",
            "keep this confidential",
            "keep this secret",
            "do not contact support",
            "don't call the bank",
            "this request is confidential",
        ],
    },
    {
        "id": "urgency",
        "title": "Uses urgent language",
        "detail": "A deadline or a demand to act immediately is a mild clue on its own. It matters more when it sits beside other clues.",
        "severity": "low",
        "phrases": [
            "act now",
            "immediately",
            "right away",
            "within 24 hours",
            "within 48 hours",
            "expires today",
            "expire today",
            "urgent",
            "final notice",
            "last warning",
            "asap",
        ],
    },
]


def _matches(text: str, phrases: list[str]) -> list[str]:
    lowered = text.lower()
    found: list[str] = []
    # Longer phrases win, so "do not tell anyone" is not also reported as "do not tell".
    for phrase in sorted(phrases, key=len, reverse=True):
        if any(phrase in earlier for earlier in found):
            continue
        start = 0
        while True:
            index = lowered.find(phrase, start)
            if index < 0:
                break
            prefix = lowered[max(0, index - 18) : index]
            if NEGATION_RE.search(prefix):
                start = index + len(phrase)
                continue
            found.append(phrase)
            break
    return found


def _excerpt(text: str, phrase: str) -> str:
    lowered = text.lower()
    index = lowered.find(phrase.lower())
    if index < 0:
        return phrase
    start = max(0, index - 40)
    end = min(len(text), index + len(phrase) + 40)
    snippet = text[start:end].strip()
    if start > 0:
        snippet = "…" + snippet
    if end < len(text):
        snippet = snippet + "…"
    return snippet


class TextSignalAnalyzer(BaseAnalyzer):
    id = "text_signals"
    label = "Message language"
    source_kind = "heuristic"

    def execute(self, submission: Submission) -> tuple[SourceReport, list[Observation]]:
        text = visible_text(submission.content)
        if len(text) < 3:
            return self.report("skipped", "There was not enough message text to read."), []
        findings: list[Observation] = []
        for category in CATEGORIES:
            matched = _matches(text, category["phrases"])
            if not matched:
                continue
            severity = category["severity"]
            detail = category["detail"]
            if category["id"] == "urgency" and len(matched) >= 3:
                severity = "medium"
                detail = (
                    "The message stacks several deadlines and pressure phrases. "
                    "That is stronger than a single use of the word urgent."
                )
            excerpts = [_excerpt(text, phrase) for phrase in matched[:3]]
            findings.append(
                self.clue(
                    observation_id=category["id"],
                    title=category["title"],
                    detail=detail,
                    evidence=" ".join(excerpts),
                    severity=severity,
                )
            )
        if not findings:
            return self.report("used", "Read the message text and did not find listed phrases."), []
        return self.report("used", "Read the message text for common phishing language."), findings
