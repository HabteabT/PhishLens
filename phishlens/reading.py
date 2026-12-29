"""Local facts shown with a result. They never add or remove points."""

from __future__ import annotations

import urllib.parse

from phishlens.analyzers.base import Submission
from phishlens.brands import SHORTENERS, registrable_domain
from phishlens.extract import domain_of, split_mailbox
from phishlens.models import Observation
from phishlens.scoring import scored_observations

_WEIGHTS = {"high": 56, "medium": 24, "low": 10}
_NAMES = {"high": "serious", "medium": "strong", "low": "mild"}


def reading_facts(submission: Submission, observations: list[Observation]) -> list[str]:
    facts: list[str] = []
    if submission.urls:
        facts.append("No link in this paste was opened, and no short link was expanded.")
        for url in submission.urls[:2]:
            facts.append(_link_fact(url.raw, url.scheme, url.host))
        extra = len(submission.urls) - 2
        if extra > 0:
            facts.append(f"{extra} more links were read locally and were not opened.")
    else:
        facts.append("No web address was found in the paste, so no link was opened.")

    sender = submission.headers.get("from", "")
    if sender:
        _name, address = split_mailbox(sender)
        domain = domain_of(address or sender)
        if domain:
            auth = submission.headers.get("authentication-results") or submission.headers.get("received-spf")
            if auth:
                facts.append(
                    f"From domain {domain}. The paste includes a mail-server authentication line. "
                    "PhishLens reads that line and does not query SPF, DKIM, or DMARC itself."
                )
            else:
                facts.append(
                    f"From domain {domain}. SPF, DKIM, and DMARC were not queried. "
                    "Those results come from a mail server, not from pasted text."
                )
        reply = submission.headers.get("reply-to", "")
        if reply:
            _reply_name, reply_address = split_mailbox(reply)
            reply_domain = domain_of(reply_address or reply)
            if reply_domain:
                facts.append(f"Reply-To domain {reply_domain}.")

    facts.append(_score_fact(observations))
    return facts[:8]


def _link_fact(raw: str, scheme: str, host: str) -> str:
    shown_host = host or "no host"
    shown_scheme = scheme or "an unknown scheme"
    registered = registrable_domain(host) if host else ""
    site = registered or shown_host
    line = f"The site in this address is {site}. Host {shown_host}, scheme {shown_scheme}."
    if host in SHORTENERS or registered in SHORTENERS:
        line += f" {shown_host} is a shortener, so the final site is not written in the address."
    try:
        parsed = urllib.parse.urlparse(raw if "://" in raw else f"{shown_scheme}://{raw}")
        port = parsed.port
        query = parsed.query
    except ValueError:
        line += " This address could not be read completely."
        return line
    if port and port not in {80, 443}:
        line += f" Port {port} is not the usual web port."
    if query:
        line += " The query string stayed on this machine."
    return line


def _score_fact(observations: list[Observation]) -> str:
    parts: list[str] = []
    raw = 0
    counted = scored_observations(observations)
    for severity in ("high", "medium", "low"):
        count = sum(1 for item in counted if item.kind == "clue" and item.severity == severity)
        if not count:
            continue
        word = _NAMES[severity]
        noun = "clue" if count == 1 else "clues"
        verb = "adds" if count == 1 else "add"
        weight = count * _WEIGHTS[severity]
        raw += weight
        parts.append(f"{count} {word} {noun} {verb} {weight}")
    if not parts:
        return "No clue added points. A low score is not a certificate of safety."
    sentence = f"{', '.join(parts)}. Points are only added."
    if raw > 100:
        sentence += " The score stops at 100."
    return sentence
