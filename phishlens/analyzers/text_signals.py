"""Phrase checks. These are clues about wording, not proof of intent."""

from __future__ import annotations

import re

from phishlens.analyzers.base import BaseAnalyzer, Submission
from phishlens.extract import visible_text
from phishlens.models import Observation, SourceReport

NEGATION_RE = re.compile(
    r"\b(never|do not|don't|dont|avoid|not|ikke|aldri|inte|aldrig|nicht|kein|ne|pas|no|nunca)\s*$",
    re.I,
)
CODE_DELIVERY_RE = re.compile(
    r"\b((your|the)\s+)?(verification|security|one[- ]time|login|sign[- ]in)?\s*code is\b",
    re.I,
)
CODE_REQUEST_RE = re.compile(
    r"\b(send|reply with|share|give|tell|forward|enter|confirm|verify|"
    r"sende|skicka|schick|schicken|envoyer|envoie|envía|enviar|envíe)\b"
    r".{0,48}\b(code|password|otp|passord|kode|koden|kod|"
    r"lösenord|adgangskode|passwort|mot de passe|contraseña|código|codigo)\b",
    re.I,
)
# A bare fee or refund mention is not a request. The nearby words have to ask for payment or action.
PHRASE_CONTEXT = {
    "delivery fee": re.compile(r"\b(pay|paid|unpaid|outstanding|click|confirm)\b", re.I),
    "claim your refund": re.compile(r"\b(click|confirm|password|now|link)\b", re.I),
    "you are owed a refund": re.compile(r"\b(click|confirm|password|enter|link)\b", re.I),
    "tax refund": re.compile(r"\b(click|claim|confirm|password|link)\b", re.I),
    "bank transfer": re.compile(r"\b(send|make|wire|please|request)\b", re.I),
    "pay the fee": re.compile(r"\b(pay|click|now|link)\b", re.I),
}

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
            "provide your password",
            "one-time password",
            "one time password",
            "login credentials",
            "sign-in credentials",
            "seed phrase",
            "recovery phrase",
            "social security number",
            "two-factor code",
            "send the verification code",
            "send your verification code",
            "reply with the code",
            "share the code",
            "share your code",
            "bekreft passord",
            "bekreft ditt passord",
            "oppgi passord",
            "skriv inn passord",
            "bekreft bankid",
            "logg inn med bankid",
            "bekreft med bankid",
            "bekräfta lösenord",
            "ange ditt lösenord",
            "bekræft adgangskode",
            "indtast din adgangskode",
            "bestätigen sie ihr passwort",
            "geben sie ihr passwort ein",
            "confirmez votre mot de passe",
            "saisissez votre mot de passe",
            "confirme su contraseña",
            "introduzca su contraseña",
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
            "buy gift cards",
            "buy a gift card",
            "send gift cards",
            "send the gift card",
            "gift card codes",
            "wire transfer",
            "bank transfer",
            "routing number",
            "send bitcoin",
            "pay in bitcoin",
            "crypto wallet",
            "western union",
            "prepaid card",
            "customs fee",
            "delivery fee",
            "pay the toll",
            "unpaid toll",
            "toll fee",
            "claim your refund",
            "tax refund",
            "you are owed a refund",
            "fortolling",
            "tollavgift",
            "betal gebyr",
            "ubetalt faktura",
            "pay the fee",
            "unpaid parking",
            "parking fee",
            "zahlen sie die gebühr",
            "payez les frais",
            "pague la tasa",
            "betala avgiften",
            "betal gebyret",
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
            "kontoen din er sperret",
            "kontoen blir stengt",
            "bekreft kontoen",
            "uautorisert aktivitet",
            "konto är spärrat",
            "ditt konto är spärrat",
            "konto er spærret",
            "din konto er spærret",
            "konto wird gesperrt",
            "ihr konto wurde gesperrt",
            "votre compte sera bloqué",
            "compte bloqué",
            "su cuenta será bloqueada",
            "cuenta bloqueada",
            "bekräfta lösenord",
            "bekræft din konto",
        ],
    },
    {
        "id": "parcel-notice",
        "title": "Says a parcel or delivery needs action",
        "detail": "Fake parcel, toll, and customs messages often push you to a payment or sign-in page. Check the carrier from a bookmark or the official app.",
        "severity": "medium",
        "phrases": [
            "parcel is waiting",
            "package is waiting",
            "delivery failed",
            "unable to deliver",
            "update your delivery",
            "reschedule delivery",
            "pakken din",
            "pakke venter",
            "kunne ikke leveres",
            "hent pakken",
            "spor pakken",
            "paketet väntar",
            "pakken venter",
            "ihr paket wartet",
            "votre colis est en attente",
            "su paquete está esperando",
        ],
    },
    {
        "id": "impersonation",
        "title": "Pretends to be someone you know",
        "detail": "A sudden new number, a boss asking for a quiet favour, or a family emergency is a common way to start a scam. Call the person on a number you already have.",
        "severity": "high",
        "phrases": [
            "this is my new number",
            "i lost my phone",
            "i have a new number",
            "dette er mitt nye nummer",
            "jeg har mistet telefonen",
            "are you at your desk",
            "are you available for a quick task",
            "i need a favour",
            "i need a favor",
            "kan du hjelpe meg med en gave",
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
            "ikke si det til noen",
            "hold dette hemmelig",
            "berätta inte för någon",
            "sig det ikke til nogen",
            "sagen sie es niemandem",
            "ne le dites à personne",
            "no se lo digas a nadie",
        ],
    },
    {
        "id": "password-reminder",
        "title": "Mentions resetting or updating a password",
        "detail": (
            "A reminder to change a password is common in ordinary mail. "
            "It is a mild clue unless the same message also asks you to send the password or open an unfamiliar link."
        ),
        "severity": "low",
        "phrases": [
            "reset your password",
            "update your password",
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
            "innen 24 timer",
            "haster",
            "siste varsel",
            "inom 24 timmar",
            "inden 24 timer",
            "innerhalb von 24 stunden",
            "dans les 24 heures",
            "en 24 horas",
            "omedelbart",
            "sofort",
            "immédiatement",
            "inmediatamente",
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
            if not _bounded(lowered, phrase, index):
                start = index + 1
                continue
            prefix = lowered[max(0, index - 18) : index]
            if NEGATION_RE.search(prefix):
                start = index + len(phrase)
                continue
            context = PHRASE_CONTEXT.get(phrase)
            if context and not context.search(lowered):
                start = index + len(phrase)
                continue
            found.append(phrase)
            break
    return found


def _bounded(text: str, phrase: str, index: int) -> bool:
    before = text[index - 1] if index else " "
    end = index + len(phrase)
    after = text[end] if end < len(text) else " "
    return not before.isalnum() and not after.isalnum()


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


def _family_new_number(text: str) -> bool:
    lowered = text.lower()
    greeting = any(token in lowered for token in ("hi mum", "hey mum", "hi mom", "hey mom", "hei mamma", "hei pappa"))
    changed = any(token in lowered for token in ("new number", "lost my phone", "nytt nummer", "mistet telefonen"))
    return greeting and changed


def _code_request(text: str) -> bool:
    if CODE_DELIVERY_RE.search(text) and not re.search(
        r"\b(send|reply with|give me|tell me|forward|sende|skicka|envoyer|enviar)\b", text, re.I
    ):
        return False
    match = CODE_REQUEST_RE.search(text)
    if not match:
        return False
    prefix = text.lower()[max(0, match.start() - 18) : match.start()]
    return not NEGATION_RE.search(prefix)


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
            if category["id"] == "credential-request" and _code_request(text):
                matched = matched or ["asks for a code or password"]
            if category["id"] == "impersonation" and _family_new_number(text):
                matched = matched or ["new number"]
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
