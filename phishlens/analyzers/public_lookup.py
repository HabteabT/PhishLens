"""Registration date and an optional public list. Neither one opens the link.

A young registration or a list hit can raise the score. An older registration,
or a name the list does not contain, adds no safety and removes no points.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import httpx

from phishlens.analyzers.base import BaseAnalyzer, Submission
from phishlens.brands import is_ip_host, registrable_domain
from phishlens.config import Settings
from phishlens.models import Observation, SourceReport

logger = logging.getLogger("phishlens")

RDAP_URL = "https://rdap.org/domain/"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/host/"
NEW_DAYS = 30
RESERVED_TLDS = {"example", "invalid", "test", "localhost", "local"}
_MONTHS = (
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
)


class PublicLookupAnalyzer(BaseAnalyzer):
    id = "public_lookup"
    label = "Registration and list"
    source_kind = "threat_intel"

    def __init__(self, settings: Settings, client: httpx.Client | None = None) -> None:
        self.settings = settings
        self.client = client

    def execute(self, submission: Submission) -> tuple[SourceReport, list[Observation]]:
        if not self.settings.allow_lookups:
            return (
                self.report(
                    "not_configured",
                    "Registration lookup is off. No domain name was sent, and the link was not opened.",
                ),
                [],
            )
        domains = _public_domains(submission)
        if not domains:
            return self.report("skipped", "No public domain to look up. Links were not opened."), []

        findings = []
        registered = 0
        listed = 0
        missed = 0
        for domain in domains:
            try:
                clue = self._registration(domain)
            except Exception:
                logger.error("Registration lookup did not finish")
                missed += 1
                clue = None
            if clue is not None:
                findings.append(clue)
                registered += 1
            if not self.settings.urlhaus_auth_key:
                continue
            try:
                hit = self._list(domain)
            except Exception:
                logger.error("Phishing list lookup did not finish")
                missed += 1
                hit = None
            if hit is not None:
                findings.append(hit)
                listed += 1

        if registered == 0 and listed == 0 and missed:
            return (
                self.report("unavailable", "The registration service did not answer. Local checks still ran."),
                [],
            )
        return self.report("used", _summary(len(domains), listed, bool(self.settings.urlhaus_auth_key))), findings

    def _registration(self, domain: str):
        status, payload = self._get_json(RDAP_URL + domain)
        if status == 404 or _error_code(payload) == 404:
            return self.clue(
                observation_id=f"unregistered-{_slug(domain)}",
                title="This domain name is not in the public registration data",
                detail=(
                    "It may be a typo, or a name that was never registered. "
                    "PhishLens did not open the link. Missing registration data is not proof of phishing."
                ),
                evidence=domain,
                severity="low",
            )
        if status != 200 or not isinstance(payload, dict):
            raise ValueError("Registration response was not usable.")
        registered_on = _registration_date(payload)
        if registered_on is None:
            return self.clue(
                observation_id=f"registered-{_slug(domain)}",
                title="This domain is in the public registration data",
                detail=(
                    "The registration date was not included. "
                    "Being registered does not make a message safe. PhishLens did not open the link."
                ),
                evidence=domain,
                severity="info",
            )
        age = (datetime.now(timezone.utc) - registered_on).days
        shown = f"{registered_on.day} {_MONTHS[registered_on.month - 1]} {registered_on.year}"
        if 0 <= age <= NEW_DAYS:
            when = "today" if age == 0 else f"{age} day ago" if age == 1 else f"{age} days ago"
            return self.clue(
                observation_id=f"new-domain-{_slug(domain)}",
                title=f"This domain was registered {when}",
                detail=(
                    f"The public registration date is {shown}. A newly registered domain is a clue. "
                    "PhishLens did not open the link. An older registration would not have made the message safe."
                ),
                evidence=domain,
                severity="medium",
            )
        return self.clue(
            observation_id=f"registered-{_slug(domain)}",
            title=f"Registered on {shown}",
            detail=(
                "An older registration does not make this message safe, and it does not lower the score. "
                "PhishLens did not open the link."
            ),
            evidence=domain,
            severity="info",
        )

    def _list(self, domain: str):
        status, payload = self._post_form(URLHAUS_URL, {"host": domain})
        if status == 401:
            raise ValueError("The phishing list refused the request.")
        if status != 200 or not isinstance(payload, dict):
            raise ValueError("Phishing list response was not usable.")
        if payload.get("query_status") != "ok":
            return None
        return self.clue(
            observation_id=f"listed-{_slug(domain)}",
            title="A public malware list includes this host",
            detail=(
                "URLhaus lists this host. PhishLens did not open the link and did not download anything from it. "
                "Absence from that list would not have made the message safe."
            ),
            evidence=domain,
            severity="high",
        )

    def _get_json(self, url: str) -> tuple[int, dict]:
        response = self._send("GET", url)
        return _read_json(response)

    def _post_form(self, url: str, data: dict[str, str]) -> tuple[int, dict]:
        headers = {"Auth-Key": self.settings.urlhaus_auth_key}
        response = self._send("POST", url, data=data, headers=headers)
        return _read_json(response)

    def _send(self, method: str, url: str, **kwargs) -> httpx.Response:
        headers = {"User-Agent": "PhishLens registration-lookup"}
        headers.update(kwargs.pop("headers", {}))
        follow = method == "GET"
        if self.client is not None:
            response = self.client.request(method, url, headers=headers, follow_redirects=follow, **kwargs)
            response.read()
            return response
        with httpx.Client(timeout=8.0) as client:
            response = client.request(method, url, headers=headers, follow_redirects=follow, **kwargs)
            response.read()
            return response


def _public_domains(submission: Submission) -> list[str]:
    found: list[str] = []
    for url in submission.urls:
        if url.scheme not in {"http", "https"}:
            continue
        host = url.host
        if not host or is_ip_host(host):
            continue
        registered = registrable_domain(host)
        if not registered or "." not in registered:
            continue
        tld = registered.rsplit(".", 1)[-1].lower()
        if tld in RESERVED_TLDS:
            continue
        try:
            name = registered.encode("idna").decode("ascii")
        except UnicodeError:
            continue
        if name not in found:
            found.append(name)
        if len(found) == 3:
            break
    return found


def _registration_date(payload: dict) -> datetime | None:
    events = payload.get("events")
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction") or "").lower()
        if action not in {"registration", "registered"}:
            continue
        parsed = _parse_time(str(event.get("eventDate") or ""))
        if parsed is not None:
            return parsed
    return None


def _parse_time(value: str) -> datetime | None:
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _error_code(payload: dict) -> int | None:
    if not isinstance(payload, dict):
        return None
    raw = payload.get("errorCode")
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _read_json(response: httpx.Response) -> tuple[int, dict]:
    if not response.content:
        return response.status_code, {}
    try:
        payload = response.json()
    except ValueError:
        return response.status_code, {}
    return response.status_code, payload if isinstance(payload, dict) else {}


def _summary(count: int, listed: int, list_on: bool) -> str:
    names = "1 domain" if count == 1 else f"{count} domains"
    if not list_on:
        return (
            f"Looked up {names} in the public registration data. "
            "No phishing list was queried. The link was not opened."
        )
    if listed:
        hosts = "1 host" if listed == 1 else f"{listed} hosts"
        return f"Looked up {names}. The phishing list includes {hosts}. The link was not opened."
    return (
        f"Looked up {names}. The phishing list did not include them. "
        "That is not a clearance. The link was not opened."
    )


def _slug(domain: str) -> str:
    return domain.replace(".", "-")[:40]
