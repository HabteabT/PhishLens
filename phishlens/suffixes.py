"""Registrable domains from the ICANN section of the Public Suffix List.

The list is stored in phishlens/public_suffix_list.dat.
It is the Mozilla Public Suffix List, used under the Mozilla Public License 2.0.
Private suffixes such as github.io stay outside this lookup, so shared hosts
keep the same registered name the brand checks already use.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

LIST_PATH = Path(__file__).resolve().parent / "public_suffix_list.dat"


@lru_cache(maxsize=1)
def _rules() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    exact: set[str] = set()
    wildcard: set[str] = set()
    exception: set[str] = set()
    if not LIST_PATH.is_file():
        return frozenset(), frozenset(), frozenset()
    private = False
    for raw in LIST_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if "BEGIN PRIVATE DOMAINS" in line:
            private = True
            continue
        if private or not line or line.startswith("//"):
            continue
        rule = line.split()[0].lower()
        if rule.startswith("!"):
            exception.add(rule[1:])
        elif rule.startswith("*."):
            wildcard.add(rule[2:])
        else:
            exact.add(rule)
    return frozenset(exact), frozenset(wildcard), frozenset(exception)


def public_suffix(host: str) -> str:
    """Return the public suffix, or the last label when the list has no match."""
    labels = [label for label in host.lower().strip(".").split(".") if label]
    if not labels:
        return ""
    exact, wildcard, exception = _rules()
    if not exact and not wildcard:
        return labels[-1]
    for index in range(len(labels)):
        candidate = ".".join(labels[index:])
        if candidate in exception:
            return ".".join(labels[index + 1 :])
    matched = ""
    for index in range(len(labels)):
        candidate = ".".join(labels[index:])
        parent = ".".join(labels[index + 1 :])
        if candidate in exact or (parent and parent in wildcard):
            if len(candidate) >= len(matched):
                matched = candidate
    return matched or labels[-1]


def registered_name(host: str) -> str:
    """Return the registrable domain: one label plus the public suffix."""
    labels = [label for label in host.lower().strip(".").split(".") if label]
    if len(labels) < 2:
        return ".".join(labels)
    suffix = public_suffix(host)
    suffix_labels = [label for label in suffix.split(".") if label]
    if len(labels) <= len(suffix_labels):
        return ".".join(labels)
    return ".".join(labels[-(len(suffix_labels) + 1) :])
