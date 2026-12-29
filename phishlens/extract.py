"""Pull links and simple email headers out of pasted text."""

from __future__ import annotations

import html
import re
import urllib.parse
from dataclasses import dataclass

HEADER_NAMES = (
    "from",
    "to",
    "subject",
    "reply-to",
    "return-path",
    "date",
    "sender",
    "cc",
    "authentication-results",
    "received-spf",
    "dkim-signature",
    "content-type",
    "content-transfer-encoding",
    "mime-version",
)
HEADER_LINE = re.compile(rf"(?i)^({'|'.join(HEADER_NAMES)}):\s*(.*)$")
ANY_HEADER = re.compile(r"(?i)^[a-z0-9-]+:\s+\S")
HREF_RE = re.compile(
    r"""href\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))""",
    re.I,
)
MARKDOWN_URL_RE = re.compile(r"""\[[^\]]+\]\((https?://[^)\s]+)\)""", re.I)
RAW_URL_RE = re.compile(r"""https?://[^\s<>"'`]+|www\.[^\s<>"'`]+""", re.I)
DANGEROUS_URL_RE = re.compile(r"""(?:javascript|data|vbscript):[^\s<>"'`]+""", re.I)
ANCHOR_RE = re.compile(
    r"""<a\s+[^>]*href\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))[^>]*>(.*?)</a>""",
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
MAX_URLS = 40
SCAN_URLS = 80
TAIL_URLS = 12


@dataclass
class ParsedUrl:
    raw: str
    scheme: str
    host: str
    path: str
    username: str | None
    invalid: bool = False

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


def _href_value(match: tuple[str, ...] | str) -> str:
    if isinstance(match, str):
        return match
    for part in match:
        if part:
            return part
    return ""


def parse_url(raw: str) -> ParsedUrl | None:
    value = _clean_candidate(raw)
    if not value or any(char.isspace() for char in value):
        return None
    lowered = value.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:")):
        scheme = lowered.split(":", 1)[0]
        return ParsedUrl(raw=value, scheme=scheme, host="", path="", username=None)
    assumed_https = False
    looks_like_url = bool(SCHEME_RE.match(value) or DOMAIN_RE.match(value) or lowered.startswith("www."))
    if not SCHEME_RE.match(value):
        if not DOMAIN_RE.match(value) and not lowered.startswith("www."):
            if looks_like_url or "://" in value:
                return ParsedUrl(raw=value, scheme="", host="", path="", username=None, invalid=True)
            return None
        value = "https://" + value
        assumed_https = True
    try:
        parsed = urllib.parse.urlparse(value)
        host = (parsed.hostname or "").lower()
        _ = parsed.port
    except ValueError:
        return ParsedUrl(
            raw=_clean_candidate(raw),
            scheme=(value.split(":", 1)[0].lower() if ":" in value else ""),
            host="",
            path="",
            username=None,
            invalid=True,
        )
    scheme = "https" if assumed_https else (parsed.scheme or "").lower()
    if scheme in {"http", "https"} and not host:
        return ParsedUrl(
            raw=_clean_candidate(raw),
            scheme=scheme,
            host="",
            path="",
            username=None,
            invalid=True,
        )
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
    if SCHEME_RE.match(stripped) or stripped.lower().startswith("www."):
        return True
    parsed = parse_url(stripped)
    return parsed is not None and not parsed.invalid


def extract_urls(content: str) -> list[ParsedUrl]:
    candidates: list[str] = []
    stripped = content.strip()
    if looks_like_single_url(stripped):
        candidates.append(stripped)
    candidates.extend(_href_value(item) for item in HREF_RE.findall(content))
    candidates.extend(MARKDOWN_URL_RE.findall(content))
    candidates.extend(RAW_URL_RE.findall(content))
    candidates.extend(DANGEROUS_URL_RE.findall(content))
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
        if len(found) >= SCAN_URLS:
            break
    return found


def bounded_urls(found: list[ParsedUrl]) -> list[ParsedUrl]:
    """Keep a bounded set, and keep a later lookalike instead of only the first links."""
    if len(found) <= MAX_URLS:
        return found
    interesting: list[ParsedUrl] = []
    ordinary: list[ParsedUrl] = []
    for url in found:
        if _looks_interesting(url):
            interesting.append(url)
        else:
            ordinary.append(url)
    chosen: list[ParsedUrl] = []
    seen: set[str] = set()

    def take(url: ParsedUrl) -> None:
        key = url.raw.lower()
        if key in seen or len(chosen) >= MAX_URLS:
            return
        seen.add(key)
        chosen.append(url)

    for url in interesting:
        take(url)
    head = MAX_URLS - TAIL_URLS
    for url in ordinary[:head] + ordinary[-TAIL_URLS:]:
        take(url)
    for url in ordinary:
        take(url)
    return chosen


def _looks_interesting(url: ParsedUrl) -> bool:
    from phishlens.brands import brand_hits

    host = url.host or ""
    if host and brand_hits(host):
        return True
    blob = f"{host} {url.path}".lower()
    return any(token in blob for token in ("login", "signin", "password", "verify", "secure", "account", "wallet"))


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

    for match in ANCHOR_RE.findall(content):
        href = _href_value(match[:3])
        inner = match[3]
        add(inner, href)
    for visible, href in MARKDOWN_PAIR_RE.findall(content):
        add(visible, href)
    for visible, href in ANGLE_PAIR_RE.findall(content):
        add(visible, href)
    return pairs


def parse_headers(content: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    started = False
    current = ""
    lines = content.splitlines()
    start_at = _header_start(lines)
    for line in lines[start_at:]:
        if not line.strip():
            if started:
                break
            continue
        if started and (line.startswith(" ") or line.startswith("\t")) and current:
            headers[current] = (headers[current] + " " + line.strip()).strip()
            continue
        match = HEADER_LINE.match(line)
        if match:
            started = True
            current = match.group(1).lower()
            headers[current] = match.group(2).strip()
            continue
        if started and ANY_HEADER.match(line):
            current = ""
            continue
        break
    if "from" not in headers or "@" not in headers["from"]:
        return {}
    return headers


def _header_start(lines: list[str]) -> int:
    for index, line in enumerate(lines[:40]):
        if HEADER_LINE.match(line) and line.lower().startswith("from:"):
            return index
        if line.lower().startswith("from:") and "@" in line:
            return index
    return 0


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
