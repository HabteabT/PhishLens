"""Lexical brand and domain lists used by the local checks.

A hit means the name resembles an organization people often imitate.
It does not prove who operates the site.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata

from phishlens.suffixes import registered_name

# Official registrable domains. Used to avoid flagging that organization's own hosts.
BRANDS: dict[str, frozenset[str]] = {
    "paypal": frozenset({"paypal.com"}),
    "microsoft": frozenset(
        {
            "microsoft.com",
            "microsoftonline.com",
            "live.com",
            "outlook.com",
            "office.com",
            "office365.com",
            "windows.com",
            "windows.net",
            "msn.com",
        }
    ),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "google": frozenset(
        {
            "google.com",
            "google.no",
            "google.se",
            "google.dk",
            "google.fi",
            "google.de",
            "google.co.uk",
            "gmail.com",
            "youtube.com",
        }
    ),
    "amazon": frozenset(
        {
            "amazon.com",
            "amazon.no",
            "amazon.se",
            "amazon.co.uk",
            "amazon.de",
            "amazon.fr",
            "amazon.it",
            "amazon.es",
            "amazon.nl",
        }
    ),
    "netflix": frozenset({"netflix.com"}),
    "facebook": frozenset({"facebook.com", "fb.com", "facebookmail.com"}),
    "instagram": frozenset({"instagram.com"}),
    "whatsapp": frozenset({"whatsapp.com"}),
    "linkedin": frozenset({"linkedin.com"}),
    "dropbox": frozenset({"dropbox.com"}),
    "adobe": frozenset({"adobe.com"}),
    "dhl": frozenset({"dhl.com"}),
    "fedex": frozenset({"fedex.com"}),
    "ups": frozenset({"ups.com"}),
    "coinbase": frozenset({"coinbase.com"}),
    "binance": frozenset({"binance.com"}),
    "github": frozenset({"github.com"}),
    "steam": frozenset({"steampowered.com", "steamcommunity.com"}),
    "telegram": frozenset({"telegram.org", "t.me"}),
    "chase": frozenset({"chase.com"}),
    "wellsfargo": frozenset({"wellsfargo.com"}),
    "bankofamerica": frozenset({"bankofamerica.com"}),
    "posten": frozenset({"posten.no"}),
    "bring": frozenset({"bring.com", "bring.no"}),
    "bankid": frozenset({"bankid.no"}),
    "dnb": frozenset({"dnb.no"}),
    "vipps": frozenset({"vipps.no", "vippsmobilepay.com"}),
    "skatteetaten": frozenset({"skatteetaten.no"}),
    "experian": frozenset({"experian.com", "experian.no"}),
    "nav": frozenset({"nav.no"}),
    "sparebank": frozenset({"sparebank1.no"}),
    "nordea": frozenset({"nordea.com", "nordea.no", "nordea.se", "nordea.dk", "nordea.fi"}),
    "docusign": frozenset({"docusign.com", "docusign.net"}),
    "hmrc": frozenset({"hmrc.gov.uk"}),
    "irs": frozenset({"irs.gov"}),
    "outlook": frozenset({"outlook.com", "live.com", "office.com", "microsoft.com", "office365.com"}),
    "icloud": frozenset({"icloud.com", "apple.com"}),
    "onedrive": frozenset({"onedrive.com", "live.com", "office.com", "microsoft.com"}),
}

ALL_OFFICIAL: frozenset[str] = frozenset().union(*BRANDS.values())

# Two-word names people actually see. The brand key stays one token for domain checks.
DISPLAY_ALIASES: dict[str, str] = {
    "wells fargo": "wellsfargo",
    "bank of america": "bankofamerica",
    "sparebank 1": "sparebank",
}

# Product hosts that are real for one brand even though the registrable domain is shared.
PRODUCT_HOSTS: dict[str, frozenset[str]] = {
    "onedrive": frozenset({"sharepoint.com"}),
}

# Shared hosting domains. A page here can belong to many different people.
INFRASTRUCTURE_DOMAINS: frozenset[str] = frozenset(
    {
        "amazonaws.com",
        "cloudfront.net",
        "azurewebsites.net",
        "github.io",
        "pages.dev",
        "workers.dev",
        "netlify.app",
        "vercel.app",
        "web.app",
        "firebaseapp.com",
        "blogspot.com",
        "sharepoint.com",
    }
)

SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "tiny.cc",
        "bit.do",
        "buff.ly",
    }
)

# Words that, beside a brand token, make a made-up host look like an account page.
SUSPICIOUS_TOKENS: frozenset[str] = frozenset(
    {
        "login",
        "logon",
        "signin",
        "signon",
        "secure",
        "security",
        "account",
        "accounts",
        "verify",
        "verification",
        "update",
        "support",
        "billing",
        "wallet",
        "password",
        "alert",
        "locked",
        "unlock",
        "webscr",
        "confirm",
        "customer",
        "service",
    }
)

CONFUSABLES = {
    "0": "o",
    "1": "l",
    "3": "e",
    "5": "s",
    "7": "t",
    "а": "a",
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "х": "x",
    "у": "y",
    "і": "i",
    "ѕ": "s",
    "һ": "h",
    "ј": "j",
    "ɡ": "g",
    "ο": "o",
    "ν": "v",
    "ι": "i",
    "κ": "k",
    "τ": "t",
    "υ": "u",
    "α": "a",
}


class BrandHit:
    def __init__(self, brand: str, reason: str, evidence: str) -> None:
        self.brand = brand
        self.reason = reason
        self.evidence = evidence


def is_ip_host(host: str) -> bool:
    candidate = host.strip().strip("[]")
    if not candidate:
        return False
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        pass
    packed = _packed_ipv4(candidate)
    return packed is not None


def ip_display(host: str) -> str:
    candidate = host.strip().strip("[]")
    packed = _packed_ipv4(candidate)
    if packed is None:
        return candidate
    return socket.inet_ntoa(packed)


def _packed_ipv4(candidate: str) -> bytes | None:
    text = candidate.lower()
    try:
        if text.isdigit():
            value = int(text, 10)
        elif text.startswith("0x") and len(text) > 2:
            value = int(text, 16)
        else:
            return None
    except ValueError:
        return None
    if 0 <= value <= 0xFFFFFFFF:
        return value.to_bytes(4, "big")
    return None


def decode_host(host: str) -> str:
    value = host.strip().strip(".").lower()
    if not value:
        return ""
    try:
        return value.encode("ascii").decode("idna")
    except UnicodeError:
        return value


def fold(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text).lower()
    return "".join(CONFUSABLES.get(char, char) for char in normalized)


def registrable_domain(host: str) -> str:
    decoded = decode_host(host)
    if not decoded or is_ip_host(decoded):
        return ip_display(decoded) if decoded and is_ip_host(decoded) else decoded
    return registered_name(decoded)


def official_domain(brand: str, registered: str) -> bool:
    """True only for a domain listed for that organization.

    A name that merely starts with the brand, such as google.example, is not official.
    Country sites such as google.no and amazon.no are listed, so they stay official.
    """
    if registered in BRANDS.get(brand, ()):
        return True
    return registered in PRODUCT_HOSTS.get(brand, ())


def host_list_status(host: str) -> str | None:
    if is_ip_host(host):
        return None
    registered = registrable_domain(host)
    if registered in ALL_OFFICIAL or any(official_domain(brand, registered) for brand in BRANDS):
        return "organization"
    if registered in INFRASTRUCTURE_DOMAINS:
        return "infrastructure"
    return None


def _near_brand(label: str, brand: str) -> bool:
    if levenshtein(label, brand) == 1:
        return True
    # rn is a common stand-in for m, as in arnazon for amazon.
    squashed = label.replace("rn", "m")
    return squashed != label and levenshtein(squashed, brand) <= 1


def levenshtein(left: str, right: str) -> int:
    if left == right:
        return 0
    if abs(len(left) - len(right)) > 2:
        return 3
    previous = list(range(len(right) + 1))
    for index, left_char in enumerate(left, start=1):
        current = [index]
        for right_index, right_char in enumerate(right, start=1):
            insert = current[-1] + 1
            delete = previous[right_index] + 1
            replace = previous[right_index - 1] + (left_char != right_char)
            current.append(min(insert, delete, replace))
        previous = current
    return previous[-1]


def scripts_in(text: str) -> set[str]:
    found: set[str] = set()
    for char in text:
        if not char.isalpha():
            continue
        name = unicodedata.name(char, "")
        if "CYRILLIC" in name:
            found.add("cyrillic")
        elif "GREEK" in name:
            found.add("greek")
        elif "LATIN" in name:
            found.add("latin")
    return found


def mixed_script(host: str) -> bool:
    return len(scripts_in(decode_host(host))) >= 2


def brands_in_text(text: str) -> list[str]:
    folded = fold(text)
    found = []
    for brand in BRANDS:
        if re.search(rf"\b{re.escape(brand)}\b", folded):
            found.append(brand)
    for alias, brand in DISPLAY_ALIASES.items():
        if brand not in found and re.search(rf"\b{re.escape(alias)}\b", folded):
            found.append(brand)
    return found


def brand_hits(host: str) -> list[BrandHit]:
    """Find brand lookalikes on a host. Official domains for that brand are skipped."""
    if not host or is_ip_host(host):
        return []
    decoded = decode_host(host)
    registered = registrable_domain(decoded)
    labels = [label for label in decoded.split(".") if label]
    # Labels that belong to the hosting domain itself, such as "github" in github.io.
    infra_labels = (
        {fold(part) for part in registered.split(".")} if registered in INFRASTRUCTURE_DOMAINS else set()
    )
    hits: list[BrandHit] = []
    seen: set[tuple[str, str]] = set()

    def add(brand: str, reason: str, evidence: str) -> None:
        key = (brand, reason)
        if key in seen:
            return
        if official_domain(brand, registered):
            return
        seen.add(key)
        hits.append(BrandHit(brand, reason, evidence))

    for label in labels:
        folded = fold(label)
        if folded in infra_labels:
            continue
        for brand in BRANDS:
            if folded == brand:
                add(brand, "label", label)

    sld = registered.split(".")[0] if registered else ""
    folded_sld = fold(sld)
    if folded_sld not in infra_labels:
        for brand in BRANDS:
            if official_domain(brand, registered) or not folded_sld or folded_sld == brand:
                continue
            if len(brand) >= 6 and _near_brand(folded_sld, brand):
                add(brand, "typo", sld)
            elif (
                len(brand) >= 6
                and registered not in INFRASTRUCTURE_DOMAINS
                and brand in folded_sld
                and folded_sld != brand
            ):
                add(brand, "embedded", sld)

    for label in labels:
        parts = [part for part in label.split("-") if part]
        if len(parts) < 2:
            continue
        folded_parts = [fold(part) for part in parts]
        if not (set(folded_parts) & SUSPICIOUS_TOKENS):
            continue
        for brand in BRANDS:
            if brand in folded_parts:
                add(brand, "token", label)
            elif len(brand) >= 6 and any(_near_brand(part, brand) for part in folded_parts):
                add(brand, "typo", label)

    return hits
