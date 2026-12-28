"""Make pasted text readable before the checks run.

Invisible characters, fullwidth letters, and common mail encodings can hide
the same words and links. Decoding stays local. Nothing is opened.
"""

from __future__ import annotations

import base64
import quopri
import re
import unicodedata
from email.header import decode_header, make_header

INVISIBLE = dict.fromkeys(
    map(
        ord,
        "\u00ad\u034f\u061c\u180e\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\ufeff",
    )
)
BASE64_BLOCK = re.compile(r"(?:[A-Za-z0-9+/]{40,}={0,2}\s*){2,}")
PRINTABLE = re.compile(r"^[\t\r\n\x20-\x7e\u00a0-\uffff]+$")


def prepare_text(content: str) -> str:
    text = unicodedata.normalize("NFKC", content or "")
    text = text.translate(INVISIBLE)
    text = _decode_headers(text)
    text = _decode_transfer(text)
    text = _decode_base64_blocks(text)
    return text


def _decode_headers(text: str) -> str:
    lines = []
    for line in text.splitlines():
        if "=?" in line and "?=" in line:
            try:
                line = str(make_header(decode_header(line)))
            except Exception:
                pass
        lines.append(line)
    return "\n".join(lines)


def _decode_transfer(text: str) -> str:
    lowered = text.lower()
    if "quoted-printable" in lowered or re.search(r"=[0-9A-F]{2}", text):
        try:
            decoded = quopri.decodestring(text.encode("utf-8", "replace")).decode("utf-8", "replace")
        except Exception:
            decoded = text
        if decoded != text and _looks_like_text(decoded):
            text = decoded
    if "content-transfer-encoding: base64" in lowered:
        body = text.split("\n\n", 1)
        if len(body) == 2:
            decoded = _try_base64(body[1])
            if decoded:
                text = body[0] + "\n\n" + decoded
    return text


def _decode_base64_blocks(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        decoded = _try_base64(match.group(0))
        return decoded if decoded else match.group(0)

    return BASE64_BLOCK.sub(replace, text)


def _try_base64(value: str) -> str:
    compact = re.sub(r"\s+", "", value)
    if len(compact) < 24 or len(compact) % 4 != 0:
        return ""
    try:
        raw = base64.b64decode(compact, validate=True)
        decoded = raw.decode("utf-8")
    except Exception:
        return ""
    if not _looks_like_text(decoded):
        return ""
    if not any(token in decoded.lower() for token in ("http", "password", "account", "verify", "from:", "bank")):
        if " " not in decoded:
            return ""
    return decoded


def _looks_like_text(value: str) -> bool:
    if not value or "\x00" in value:
        return False
    sample = value[:4000]
    return bool(PRINTABLE.match(sample)) and (sample.count(" ") + sample.count("\n") >= 1 or "@" in sample)
