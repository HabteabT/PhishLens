"""Checks on a pasted From header and Reply-To header."""

from __future__ import annotations

import re

from phishlens.analyzers.base import BaseAnalyzer, Submission
from phishlens.brands import BRANDS, DISPLAY_ALIASES, brand_hits, brands_in_text, fold, official_domain, registrable_domain
from phishlens.extract import domain_of, split_mailbox
from phishlens.models import Observation, SourceReport


def _original_brand(display_name: str, brand: str) -> str:
    folded = fold(display_name)
    tokens = [brand, *[alias for alias, mapped in DISPLAY_ALIASES.items() if mapped == brand]]
    for token in tokens:
        match = re.search(rf"\b{re.escape(token)}\b", folded)
        if match is not None:
            return display_name[match.start() : match.end()]
    return brand


class EmailStructureAnalyzer(BaseAnalyzer):
    id = "email_structure"
    label = "Email header checks"
    source_kind = "heuristic"

    def execute(self, submission: Submission) -> tuple[SourceReport, list[Observation]]:
        headers = submission.headers
        if "from" not in headers:
            return (
                self.report("skipped", "No From header was found, so this was not read as an email header block."),
                [],
            )
        findings: list[Observation] = []
        display_name, address = split_mailbox(headers["from"])
        from_domain = domain_of(address)
        if from_domain:
            hits = brand_hits(from_domain)
            if hits:
                hit = hits[0]
                findings.append(
                    self.clue(
                        observation_id="from-lookalike",
                        title="The sender address imitates a familiar name",
                        detail=(
                            f"The From address uses {from_domain}. That resembles {hit.brand}, "
                            f"but the registered domain is {registrable_domain(from_domain)}."
                        ),
                        evidence=headers["from"],
                        severity="high",
                    )
                )
            for brand in brands_in_text(display_name):
                if not official_domain(brand, registrable_domain(from_domain)):
                    shown = _original_brand(display_name, brand)
                    findings.append(
                        self.clue(
                            observation_id=f"display-name-{brand}",
                            title="The display name and the sender domain disagree",
                            detail=(
                                f"The name says {shown}, but the address is at {from_domain}. "
                                "The domain in the address is the part that identifies the mailbox."
                            ),
                            evidence=headers["from"],
                            severity="high",
                        )
                    )
                    break
        reply_to = headers.get("reply-to", "")
        if reply_to and from_domain:
            _, reply_address = split_mailbox(reply_to)
            reply_domain = domain_of(reply_address) or reply_to
            if reply_domain and registrable_domain(reply_domain) != registrable_domain(from_domain):
                findings.append(
                    self.clue(
                        observation_id="reply-to-mismatch",
                        title="Replies would go to a different domain",
                        detail=(
                            f"The visible sender is at {registrable_domain(from_domain)}, "
                            f"while Reply-To uses {registrable_domain(reply_domain)}. "
                            "Mailing lists sometimes do this. It is still worth checking before you reply."
                        ),
                        evidence=reply_to,
                        severity="medium",
                    )
                )
        auth = " ".join(
            part
            for part in (
                headers.get("authentication-results", ""),
                headers.get("received-spf", ""),
            )
            if part
        ).lower()
        if auth:
            failed = []
            if re.search(r"\bspf\s*=\s*(fail|softfail|permerror)\b", auth) or auth.startswith("fail"):
                failed.append("SPF")
            if re.search(r"\bdkim\s*=\s*(fail|permerror)\b", auth):
                failed.append("DKIM")
            if re.search(r"\bdmarc\s*=\s*(fail|permerror)\b", auth):
                failed.append("DMARC")
            if failed:
                names = ", ".join(failed)
                findings.append(
                    self.clue(
                        observation_id="auth-fail",
                        title="The pasted mail check did not pass",
                        detail=(
                            f"The authentication line reports a failure for {names}. "
                            "That result came with the message. PhishLens did not query the mail server itself."
                        ),
                        evidence=auth[:180],
                        severity="medium",
                    )
                )
        if not findings:
            return self.report("used", "Read the From header and did not find a mismatch."), []
        return self.report("used", "Compared the display name, From address, Reply-To address, and any pasted authentication line."), findings
