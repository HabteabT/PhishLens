"""Pull links and simple email headers out of pasted text."""

from __future__ import annotations

import html
import re
import urllib.parse
from dataclasses import dataclass

HEADER_NAMES = ("from", "to", "subject", "reply-to", "return-path", "date")
HEADER_LINE = re.compile(
    rf"(?i)^({'|'.join(HEADER_NAMES)}):\s*(.*)$"
)
HREF_RE = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.I)
MARKDOWN_URL_RE = re.compile(r"""\[[^\]]+\]\((https?://[^)\s]+)\)""", re.I)
RAW_URL_RE = re.compile(r"""https?://[^\s<>"'`]+|www\.[^\s<>"'`]+""", re.I)
ANCHOR_RE = re.compile(
    r"""<a\s+[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""",
    re.I | re.S,
)
MARKDOWN_PAIR_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", re.I)
ANGLE_PAIR_RE = re.compile(
    r"(https?://[^\s<>]+|(?:[a-z0-9-]+\.)+[a-z]{2,})\s*<\s*(https?://[^>\s]+)\s*>",
    re.I,
)
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
DOMAIN_RE = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}(?:[/?#].*)?$", re.I)
TRAILING = ".,);]>'\"”’"


@dataclass
class ParsedUrl:
    raw: str
    scheme: str
    host: str
    path: str
    username: str | None

    @property
    def display(self) -> str:
        return self.raw


def clip(text: str, limit: int = 180) -> str:
    compact = " ".join(text.split())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 1].rstrip() + "…"


def strip_tags(value: str) -> str:
    cleaned = re.sub(r"(?is)<script[\s\S]*?</script>", " ", value)
    cleaned = re.sub(r"(?is)<style[\s\S]*?</style>", " ", cleaned)
    cleaned = re.sub(r"(?s)<[^>]+>", " ", cleaned)
    return " ".join(html.unescape(cleaned).split())


def visible_text(content: str) -> str:
    without_urls = RAW_URL_RE.sub(" ", content)
    without_urls = HREF_RE.sub(" ", without_urls)
    return strip_tags(without_urls)


def _clean_candidate(raw: str) -> str:
    return raw.strip().strip("<>").rstrip(TRAILING)


def parse_url(raw: str) -> ParsedUrl | None:
    value = _clean_candidate(raw)
    if not value or any(char.isspace() for char in value):
        return None
    lowered = value.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:")):
        scheme = lowered.split(":", 1)[0]
        return ParsedUrl(raw=value, scheme=scheme, host="", path="", username=None)
    assumed_https = False
    if not SCHEME_RE.match(value):
        if not DOMAIN_RE.match(value):
            return None
        value = "https://" + value
        assumed_https = True
    parsed = urllib.parse.urlparse(value)
    scheme = "https" if assumed_https else (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme in {"http", "https"} and not host:
        return None
    username = parsed.username or None
    return ParsedUrl(
        raw=_clean_candidate(raw),
        scheme=scheme,
        host=host,
        path=parsed.path or "",
        username=username,
    )


def looks_like_single_url(text: str) -> bool:
    stripped = text.strip()
    if not stripped or any(char.isspace() for char in stripped):
        return False
    return parse_url(stripped) is not None


def extract_urls(content: str) -> list[ParsedUrl]:
    candidates: list[str] = []
    stripped = content.strip()
    if looks_like_single_url(stripped):
        candidates.append(stripped)
    candidates.extend(HREF_RE.findall(content))
    candidates.extend(MARKDOWN_URL_RE.findall(content))
    candidates.extend(RAW_URL_RE.findall(content))
    found: list[ParsedUrl] = []
    seen: set[str] = set()
    for candidate in candidates:
        parsed = parse_url(candidate)
        if parsed is None:
            continue
        key = parsed.raw.lower()
        if key in seen:
            continue
        seen.add(key)
        found.append(parsed)
    return found


def link_pairs(content: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(visible: str, href: str) -> None:
        visible_text_value = strip_tags(visible).strip()
        href_value = href.strip()
        if not visible_text_value or not href_value:
            return
        key = (visible_text_value, href_value)
        if key in seen:
            return
        seen.add(key)
        pairs.append(key)

    for href, inner in ANCHOR_RE.findall(content):
        add(inner, href)
    for visible, href in MARKDOWN_PAIR_RE.findall(content):
        add(visible, href)
    for visible, href in ANGLE_PAIR_RE.findall(content):
        add(visible, href)
    return pairs


def parse_headers(content: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    started = False
    for line in content.splitlines():
        if not line.strip():
            if started:
                break
            continue
        match = HEADER_LINE.match(line)
        if match:
            started = True
            headers[match.group(1).lower()] = match.group(2).strip()
            continue
        if started and (line.startswith(" ") or line.startswith("\t")):
            continue
        break
    if "from" not in headers or "@" not in headers["from"]:
        return {}
    return headers


def split_mailbox(value: str) -> tuple[str, str]:
    match = re.search(r"^(.*)<([^>]+)>$", value.strip())
    if not match:
        return "", value.strip()
    name = match.group(1).strip().strip('"').strip()
    address = match.group(2).strip()
    return name, address


def domain_of(address: str) -> str:
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower().strip(">")


def detect_kind(content: str) -> str:
    stripped = content.strip()
    if looks_like_single_url(stripped):
        return "url"
    if parse_headers(stripped):
        return "email"
    return "message"


def resolve_kind(content: str, requested: str) -> str:
    if requested in {"url", "email", "message"}:
        return requested
    return detect_kind(content)
