"""Public certificate and Google Safe Browsing checks. The submitted page is not opened.

A new certificate or a Safe Browsing hit can raise the score. A miss adds nothing
and cannot lower the local checks.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import httpx

from phishlens import __version__
from phishlens.analyzers.base import BaseAnalyzer, Submission
from phishlens.analyzers.public_lookup import _public_domains, _slug
from phishlens.config import Settings
from phishlens.models import Observation, SourceReport

logger = logging.getLogger("phishlens")

CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
CRT_URL = "https://crt.sh/"
SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
NEW_CERT_DAYS = 14
MAX_CERT_BYTES = 1_500_000


class PublicIntelAnalyzer(BaseAnalyzer):
    id = "public_intel"
    label = "Public sources"
    source_kind = "threat_intel"

    def __init__(self, settings: Settings, client: httpx.Client | None = None) -> None:
        self.settings = settings
        self.client = client

    def execute(self, submission: Submission) -> tuple[SourceReport, list[Observation]]:
        lookups = self.settings.allow_lookups
        google = bool(self.settings.safe_browsing_key)
        if not lookups and not google:
            return (
                self.report(
                    "not_configured",
                    "Public certificate and Google checks are off. Links were not opened.",
                ),
                [],
            )

        findings: list[Observation] = []
        missed = 0
        checked = 0

        if lookups:
            domains = _public_domains(submission)
            for domain in domains:
                try:
                    clue = self._certificate(domain)
                except Exception:
                    logger.error("Certificate lookup did not finish")
                    missed += 1
                    clue = None
                checked += 1
                if clue is not None:
                    findings.append(clue)

        if google:
            urls = [
                url.raw
                for url in submission.urls[:5]
                if url.scheme in {"http", "https"} and url.raw and not url.invalid
            ]
            if urls:
                try:
                    findings.extend(self._safe_browsing(urls))
                    checked += 1
                except Exception:
                    logger.error("Google Safe Browsing did not finish")
                    missed += 1

        if not findings and missed and checked == missed:
            return (
                self.report("unavailable", "The public sources did not answer. Local checks still ran."),
                [],
            )
        if not checked:
            return self.report("skipped", "No public domain or link to check. Links were not opened."), []
        return self.report("used", _summary(lookups, google, bool(findings))), findings

    def _certificate(self, domain: str):
        payload = self._certificate_rows(domain)
        if not payload:
            return None
        first = _earliest_cert(payload)
        if first is None:
            return None
        age = (datetime.now(timezone.utc) - first).days
        if 0 <= age <= NEW_CERT_DAYS:
            when = "today" if age == 0 else f"{age} day ago" if age == 1 else f"{age} days ago"
            return self.clue(
                observation_id=f"new-cert-{_slug(domain)}",
                title=f"A public certificate for this domain first appeared {when}",
                detail=(
                    "Certificate Transparency logs show a recent certificate for this name. "
                    "That can happen when a new site is set up. PhishLens did not open the link. "
                    "An older certificate would not have made the message safe."
                ),
                evidence=domain,
                severity="medium",
            )
        return self.clue(
            observation_id=f"cert-{_slug(domain)}",
            title="A public certificate exists for this domain",
            detail=(
                "Certificate Transparency logs list this name. That does not make the message safe, "
                "and it does not lower the score. PhishLens did not open the link."
            ),
            evidence=domain,
            severity="info",
        )

    def _certificate_rows(self, domain: str) -> list:
        errors: list[Exception] = []
        for loader in (self._certspotter_rows, self._crtsh_rows):
            try:
                return loader(domain)
            except Exception as exc:
                errors.append(exc)
        raise errors[-1] if errors else ValueError("Certificate response was not usable.")

    def _certspotter_rows(self, domain: str) -> list:
        response = self._send(
            "GET",
            CERTSPOTTER_URL,
            params={"domain": domain, "include_subdomains": "false"},
        )
        return _json_list(response)

    def _crtsh_rows(self, domain: str) -> list:
        response = self._send(
            "GET",
            CRT_URL,
            params={"q": domain, "output": "json", "exclude": "expired"},
        )
        return _json_list(response)

    def _safe_browsing(self, urls: list[str]) -> list[Observation]:
        body = {
            "client": {"clientId": "phishlens", "clientVersion": __version__},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url} for url in urls],
            },
        }
        response = self._send(
            "POST",
            SAFE_BROWSING_URL,
            params={"key": self.settings.safe_browsing_key},
            json=body,
        )
        if response.status_code != 200:
            raise ValueError("Safe Browsing response was not usable.")
        try:
            payload = response.json()
        except ValueError as exc:
            raise ValueError("Safe Browsing response was not usable.") from exc
        matches = payload.get("matches") if isinstance(payload, dict) else None
        if not isinstance(matches, list) or not matches:
            return []
        findings = []
        seen: set[str] = set()
        for match in matches:
            if not isinstance(match, dict):
                continue
            threat = match.get("threat") if isinstance(match.get("threat"), dict) else {}
            listed = str(threat.get("url") or "").strip()
            kind = str(match.get("threatType") or "threat").replace("_", " ").lower()
            key = listed or kind
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                self.clue(
                    observation_id=f"safebrowsing-{_slug(listed or kind)}",
                    title="Google Safe Browsing lists this link",
                    detail=(
                        f"Google lists this address as {kind}. PhishLens sent the link text to Google "
                        "and did not open the page. Absence from that list would not have made the message safe."
                    ),
                    evidence=listed or urls[0],
                    severity="high",
                )
            )
        return findings

    def _send(self, method: str, url: str, **kwargs) -> httpx.Response:
        headers = {"User-Agent": "PhishLens public-check"}
        if self.client is not None:
            response = self.client.request(
                method, url, headers=headers, follow_redirects=True, timeout=6.0, **kwargs
            )
            response.read()
            return response
        with httpx.Client(timeout=6.0) as client:
            response = client.request(method, url, headers=headers, follow_redirects=True, **kwargs)
            response.read()
            return response


def _json_list(response: httpx.Response) -> list:
    if response.status_code == 404:
        return []
    if response.status_code != 200:
        raise ValueError("Certificate response was not usable.")
    if len(response.content) > MAX_CERT_BYTES:
        raise ValueError("Certificate response was too large.")
    try:
        payload = response.json()
    except ValueError as exc:
        raise ValueError("Certificate response was not usable.") from exc
    if not isinstance(payload, list):
        raise ValueError("Certificate response was not usable.")
    return payload


def _earliest_cert(rows: list) -> datetime | None:
    found: datetime | None = None
    for row in rows:
        if not isinstance(row, dict):
            continue
        parsed = _parse_time(str(row.get("not_before") or row.get("entry_timestamp") or ""))
        if parsed is None:
            continue
        if found is None or parsed < found:
            found = parsed
    return found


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


def _summary(lookups: bool, google: bool, hit: bool) -> str:
    parts = []
    if lookups:
        parts.append("Checked public certificate logs")
    if google:
        parts.append("asked Google Safe Browsing")
    text = " and ".join(parts) if parts else "Checked public sources"
    if hit:
        return f"{text}. A public source raised a clue. The link was not opened."
    return f"{text}. No public hit was found. That is not a clearance. The link was not opened."
