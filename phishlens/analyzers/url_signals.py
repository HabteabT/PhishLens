"""Local checks on link hosts, schemes, and shape. No network requests."""

from __future__ import annotations

import re

from phishlens.analyzers.base import BaseAnalyzer, Submission
from phishlens.brands import (
    SHORTENERS,
    brand_hits,
    decode_host,
    host_list_status,
    ip_display,
    is_ip_host,
    mixed_script,
    registrable_domain,
)
from phishlens.extract import MAX_URLS
from phishlens.extract import ParsedUrl
from phishlens.models import Observation, SourceReport

SENSITIVE_RE = re.compile(
    r"(login|log-in|signin|sign-in|verify|verification|account|password|wallet|unlock|webscr|secure)",
    re.I,
)
DANGEROUS_SCHEMES = {"javascript", "data", "vbscript"}
RISKY_TLDS = {"zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "click", "country", "kim", "work"}


class UrlSignalAnalyzer(BaseAnalyzer):
    id = "url_signals"
    label = "Link and domain checks"
    source_kind = "heuristic"

    def execute(self, submission: Submission) -> tuple[SourceReport, list[Observation]]:
        if not submission.urls:
            if submission.kind == "url":
                return (
                    self.report("used", "The input was treated as a link."),
                    [
                        self.clue(
                            observation_id="invalid-link",
                            title="This does not look like a web address",
                            detail="PhishLens could not find a host name in the text marked as a link.",
                            severity="low",
                        )
                    ],
                )
            return self.report("skipped", "No web address was found in the text."), []

        findings: list[Observation] = []
        checked = submission.urls[:MAX_URLS]
        for index, url in enumerate(checked):
            findings.extend(self.inspect(url, index))
        if submission.url_total > MAX_URLS:
            findings.append(
                self.clue(
                    observation_id="url-limit",
                    title=f"Only {MAX_URLS} of {submission.url_total} links were checked",
                    detail="A later lookalike is kept when one is found. Extra ordinary links were left out so one very long message cannot crowd the result.",
                    severity="info",
                )
            )
        return (
            self.report("used", f"Checked {len(checked)} link(s). None were opened."),
            findings,
        )

    def inspect(self, url: ParsedUrl, index: int = 0) -> list[Observation]:
        if url.invalid or (url.scheme in {"http", "https"} and not url.host):
            return [
                self.clue(
                    observation_id=f"invalid-link-{index}",
                    title="This link could not be read",
                    detail="The address is incomplete or uses a port that is not valid. Leave it closed.",
                    evidence=url.raw,
                    severity="medium",
                )
            ]
        if url.scheme in DANGEROUS_SCHEMES:
            return [
                self.clue(
                    observation_id=f"scheme-{index}-{url.scheme}",
                    title="The link is not a normal web address",
                    detail=(
                        f"It uses the {url.scheme}: scheme, so opening it from a message would not "
                        "simply visit a site. Leave it closed."
                    ),
                    evidence=url.raw,
                    severity="high",
                )
            ]
        if url.scheme not in {"http", "https"}:
            return [
                self.clue(
                    observation_id=f"scheme-{index}-{url.scheme or 'unknown'}",
                    title="The link uses an unusual scheme",
                    detail="PhishLens expected an http or https address. Treat other schemes in a message with caution.",
                    evidence=url.raw,
                    severity="medium",
                )
            ]

        host = url.host
        slug = re.sub(r"[^a-z0-9]+", "-", host.lower()).strip("-")[:32] or "host"
        slug = f"{index}-{slug}"
        sensitive = bool(SENSITIVE_RE.search(url.path) or SENSITIVE_RE.search(host))
        findings: list[Observation] = []

        if url.username:
            findings.append(
                self.clue(
                    observation_id=f"userinfo-{slug}",
                    title="The link hides its real destination",
                    detail=(
                        "Text before an @ sign in a web address is not the site you visit. "
                        f"The host that would be contacted is {host or 'missing'}."
                    ),
                    evidence=url.raw,
                    severity="high",
                )
            )

        if is_ip_host(host):
            shown = ip_display(host)
            detail = f"The link uses a numeric address ({shown}), so there is no organization name to read."
            if sensitive:
                detail += " The path also looks like a sign-in or account page."
            findings.append(
                self.clue(
                    observation_id=f"ip-{slug}",
                    title="The link uses a raw IP address",
                    detail=detail,
                    evidence=url.raw,
                    severity="medium",
                )
            )
            return findings

        decoded = decode_host(host)
        hits = brand_hits(decoded)
        disguised = mixed_script(decoded) or "xn--" in host or "xn--" in url.raw.lower()
        if hits:
            hit = hits[0]
            if hit.reason == "typo":
                detail = (
                    f"The domain name {hit.evidence} is one small change away from {hit.brand}. "
                    f"The registered domain is {registrable_domain(decoded)}."
                )
            elif hit.reason == "token":
                detail = (
                    f"The host includes {hit.brand} beside words often used on fake account pages. "
                    f"The registered domain is {registrable_domain(decoded)}, which is not the usual domain for {hit.brand}."
                )
            else:
                detail = (
                    f"The host contains {hit.brand}, but the registered domain is {registrable_domain(decoded)}, "
                    f"not the usual domain for {hit.brand}."
                )
            if disguised:
                detail += " The address also uses mixed letters or punycode, which can imitate another name."
            findings.append(
                self.clue(
                    observation_id=f"lookalike-{slug}",
                    title="The domain imitates a familiar name",
                    detail=detail,
                    evidence=url.raw,
                    severity="high",
                )
            )
        elif mixed_script(decoded):
            findings.append(
                self.clue(
                    observation_id=f"mixed-script-{slug}",
                    title="The domain mixes writing systems",
                    detail="Mixing scripts in a host name is a common way to imitate a trusted address.",
                    evidence=url.raw,
                    severity="high",
                )
            )
        elif "xn--" in host or "xn--" in url.raw.lower():
            findings.append(
                self.clue(
                    observation_id=f"punycode-{slug}",
                    title="The domain is written in punycode",
                    detail=(
                        "Punycode can represent international names, including lookalike letters. "
                        "This one did not match the local brand list. Compare it with an address you already trust."
                    ),
                    evidence=url.raw,
                    severity="low",
                )
            )

        registered = registrable_domain(host)
        if registered in SHORTENERS or host in SHORTENERS:
            findings.append(
                self.clue(
                    observation_id=f"shortener-{slug}",
                    title="The link hides the destination behind a shortener",
                    detail=(
                        "A short link does not show the final site in the address. "
                        "PhishLens does not open short links, because requesting them can tell the sender that the message was checked."
                    ),
                    evidence=url.raw,
                    severity="medium",
                )
            )
            return findings

        if findings:
            return findings

        registered_label = registered.rsplit(".", 1)[0] if registered else ""
        tld = registered.rsplit(".", 1)[-1].lower() if registered and "." in registered else ""
        if tld in RISKY_TLDS:
            detail = f"The address ends in .{tld}, a suffix often used for short-lived sites."
            if sensitive:
                detail += " The path also looks like a sign-in or account page."
            findings.append(
                self.clue(
                    observation_id=f"risky-tld-{slug}",
                    title="The link uses a high-risk domain ending",
                    detail=detail,
                    evidence=url.raw,
                    severity="medium" if sensitive else "low",
                )
            )
        hyphen_count = registered_label.count("-")
        if hyphen_count >= 3:
            findings.append(
                self.clue(
                    observation_id=f"hyphen-{slug}",
                    title="The domain name is packed with hyphens",
                    detail="Several hyphens in one name are often used to imitate a longer official address.",
                    evidence=url.raw,
                    severity="medium" if sensitive else "low",
                )
            )
        digits = sum(char.isdigit() for char in registered_label)
        if len(registered_label) >= 6 and digits * 2 >= len(registered_label):
            findings.append(
                self.clue(
                    observation_id=f"digits-{slug}",
                    title="The domain name is mostly numbers",
                    detail="A name made mostly of digits is hard to recognize and is sometimes used for throwaway sites.",
                    evidence=url.raw,
                    severity="low",
                )
            )
        if findings:
            return findings

        status = host_list_status(host)
        if sensitive and status != "organization":
            detail = "The address looks like a sign-in, account, or payment page, and the domain is not on the local organization list."
            if url.scheme == "http":
                detail += " It also does not use HTTPS."
            findings.append(
                self.clue(
                    observation_id=f"sensitive-{slug}",
                    title="The link looks like an account page on an unknown domain",
                    detail=detail,
                    evidence=url.raw,
                    severity="low",
                )
            )
            return findings

        if status == "organization":
            findings.append(
                self.clue(
                    observation_id=f"known-org-{slug}",
                    title="The domain is on the local organization list",
                    detail=(
                        f"{registered} is on a built-in list of domains used by well-known organizations. "
                        "That does not prove this message is genuine or that the page is safe."
                    ),
                    evidence=url.raw,
                    severity="info",
                )
            )
        elif status == "infrastructure":
            findings.append(
                self.clue(
                    observation_id=f"infra-{slug}",
                    title="The link uses a shared hosting domain",
                    detail=(
                        f"{registered} is shared infrastructure. The name in front of it is chosen by whoever set the site up, "
                        "which may or may not be the organization you expect."
                    ),
                    evidence=url.raw,
                    severity="info",
                )
            )
        elif len(url.raw) > 300:
            findings.append(
                self.clue(
                    observation_id=f"long-{slug}",
                    title="The link is unusually long",
                    detail="A very long address can hide the host that you would actually open.",
                    evidence=url.raw,
                    severity="low",
                )
            )
        return findings
