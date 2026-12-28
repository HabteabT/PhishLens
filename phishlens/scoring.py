"""Turn observations into a score, a verdict, and a separate assessment."""

from __future__ import annotations

from phishlens.models import Observation

# One high-confidence clue is enough to reach Likely phishing.
# Medium clues land in Suspicious on their own. A single mild clue stays Low risk.
SEVERITY_WEIGHTS = {"info": 0, "low": 10, "medium": 24, "high": 56}
LOW_MAX = 20
SUSPICIOUS_MAX = 55
SCORE_MAX = 100

DISCLAIMER = (
    "PhishLens is a decision-support tool. A low-risk result does not mean a message is safe, "
    "and a higher score is not proof of an attack. Confirm anything important through a channel you already trust."
)

VERDICT_LABELS = {
    "low": "Low risk",
    "suspicious": "Suspicious",
    "likely_phishing": "Likely phishing",
}

KIND_LABELS = {
    "url": "Link",
    "email": "Email",
    "message": "Message",
}

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def verdict_for(score: int) -> str:
    if score <= LOW_MAX:
        return "low"
    if score <= SUSPICIOUS_MAX:
        return "suspicious"
    return "likely_phishing"


_FAMILY_PREFIXES = (
    "shortener-",
    "lookalike-",
    "ip-",
    "mixed-script-",
    "punycode-",
    "sensitive-",
    "scheme-",
    "userinfo-",
    "long-",
    "infra-",
    "known-org-",
    "mismatch-",
    "blocklist-",
    "unregistered-",
    "new-domain-",
    "registered-",
    "listed-",
    "new-cert-",
    "cert-",
    "safebrowsing-",
    "risky-tld-",
    "hyphen-",
    "digits-",
    "display-name-",
    "invalid-link-",
)


def clue_family(item: Observation) -> str:
    for prefix in _FAMILY_PREFIXES:
        if item.id.startswith(prefix):
            return prefix[:-1]
    return item.id


def scored_observations(observations: list[Observation]) -> list[Observation]:
    """Keep the strongest clue of each type. Repeats of the same type add nothing."""
    chosen: dict[str, Observation] = {}
    extras: list[Observation] = []
    for item in observations:
        if item.kind == "model":
            extras.append(item)
            continue
        family = clue_family(item)
        current = chosen.get(family)
        if current is None or SEVERITY_WEIGHTS.get(item.severity, 0) > SEVERITY_WEIGHTS.get(current.severity, 0):
            chosen[family] = item
    return list(chosen.values()) + extras


def score_observations(observations: list[Observation]) -> int:
    total = sum(SEVERITY_WEIGHTS.get(item.severity, 0) for item in scored_observations(observations))
    return max(0, min(SCORE_MAX, total))


def bands() -> dict[str, str]:
    return {
        "low": f"0-{LOW_MAX}",
        "suspicious": f"{LOW_MAX + 1}-{SUSPICIOUS_MAX}",
        "likely_phishing": f"{SUSPICIOUS_MAX + 1}-{SCORE_MAX}",
    }


def order_observations(observations: list[Observation]) -> list[Observation]:
    clues = [item for item in observations if item.kind != "model"]
    comments = [item for item in observations if item.kind == "model"]
    clues.sort(key=lambda item: _SEVERITY_ORDER.get(item.severity, 9))
    seen: set[str] = set()
    ordered: list[Observation] = []
    for item in clues + comments:
        if item.id in seen:
            continue
        seen.add(item.id)
        ordered.append(item)
    return ordered


def _join(items: list[str]) -> str:
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} and {items[1]}"
    return f"{', '.join(items[:-1])}, and {items[-1]}"


def build_assessment(verdict: str, observations: list[Observation]) -> str:
    if verdict == "low":
        text = (
            "The checks that ran did not find strong phishing clues. "
            "A low-risk result does not mean this message is safe."
        )
    elif verdict == "suspicious":
        text = (
            "Some clues need a closer look before you click, reply, or share information. "
            "This is an assessment, not a determination that the message is an attack."
        )
    else:
        text = (
            "The clues line up with patterns often used in phishing. "
            "Treat the message with caution until you confirm it through a channel you already trust. "
            "This score is not proof of an attack."
        )
    strongest = [
        item.title
        for item in observations
        if item.kind == "clue" and item.severity in {"medium", "high"}
    ][:3]
    if strongest:
        text += f" Strongest clues: {_join(strongest)}."
    return text


def next_steps(verdict: str) -> list[str]:
    shared = [
        "Open the organization by typing the address yourself or by using a bookmark. Do not rely on a link in the message.",
        "Contact the sender through a phone number, app, or previous conversation you already trust. Do not use contact details that arrived in the message.",
    ]
    if verdict == "likely_phishing":
        return [
            "Do not enter a password, a one-time code, or payment details, and do not reply to the message.",
            *shared,
            "Report the message to the service where you received it, or to your IT team if it came to a work account.",
            "If you already entered a password, change it from the official site and turn on multi-factor authentication. If you already paid or sent a code, contact the real organization using a number from its own site or the back of your card.",
        ]
    if verdict == "suspicious":
        return [
            "Do not click the link or open an attachment until you have verified the message.",
            *shared,
            "Check the host of any link, which is the part after the scheme and before the first single slash. That is where the link actually goes.",
        ]
    return [
        *shared,
        "Keep passwords, security codes, and payment details out of email and text replies, including when the result is low risk.",
        "If the message was unexpected or something about it feels off, verify it anyway.",
    ]
