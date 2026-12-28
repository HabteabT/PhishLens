"""Runtime settings. Secrets come from the environment, never from source."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_ROOT.parent

_TRUE = {"1", "true", "yes", "on"}


def load_env_file(path: Path | None) -> None:
    """Load a local env file without overriding variables already set."""
    if path is None or not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


def _flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in _TRUE


def _path(name: str, default: Path) -> Path:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    path = Path(raw)
    if path.is_absolute():
        return path
    return REPO_ROOT / path


@dataclass
class Settings:
    host: str = "127.0.0.1"
    port: int = 8000
    allow_storage: bool = False
    storage_path: Path = field(default_factory=lambda: REPO_ROOT / "data" / "analyses.jsonl")
    ai_api_key: str = ""
    ai_base_url: str = "https://api.openai.com/v1"
    ai_model: str = "gpt-4o-mini"
    threat_intel_url: str = ""
    threat_intel_api_key: str = ""
    blocklist_path: Path = field(default_factory=lambda: REPO_ROOT / "data" / "blocklist.txt")
    allow_training: bool = False
    training_path: Path = field(default_factory=lambda: REPO_ROOT / "data" / "training.jsonl")
    allow_lookups: bool = False
    urlhaus_auth_key: str = ""
    safe_browsing_key: str = ""
    rate_limit_per_minute: int = 0
    web_dir: Path = field(default_factory=lambda: PACKAGE_ROOT / "web")


def load_settings() -> Settings:
    load_env_file(REPO_ROOT / ".env")
    port_raw = os.environ.get("PHISHLENS_PORT", "8000").strip()
    try:
        port = int(port_raw)
    except ValueError:
        port = 8000
    return Settings(
        host=os.environ.get("PHISHLENS_HOST", "127.0.0.1").strip() or "127.0.0.1",
        port=port,
        allow_storage=_flag("PHISHLENS_ALLOW_STORAGE", False),
        storage_path=_path("PHISHLENS_STORAGE_PATH", REPO_ROOT / "data" / "analyses.jsonl"),
        ai_api_key=os.environ.get("PHISHLENS_AI_API_KEY", "").strip(),
        ai_base_url=os.environ.get("PHISHLENS_AI_BASE_URL", "https://api.openai.com/v1").strip()
        or "https://api.openai.com/v1",
        ai_model=os.environ.get("PHISHLENS_AI_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini",
        threat_intel_url=os.environ.get("PHISHLENS_THREAT_INTEL_URL", "").strip(),
        threat_intel_api_key=os.environ.get("PHISHLENS_THREAT_INTEL_API_KEY", "").strip(),
        blocklist_path=_path("PHISHLENS_BLOCKLIST_PATH", REPO_ROOT / "data" / "blocklist.txt"),
        allow_training=_flag("PHISHLENS_ALLOW_TRAINING", False),
        training_path=_path("PHISHLENS_TRAINING_PATH", REPO_ROOT / "data" / "training.jsonl"),
        allow_lookups=_flag("PHISHLENS_ALLOW_LOOKUPS", True),
        urlhaus_auth_key=os.environ.get("PHISHLENS_URLHAUS_AUTH_KEY", "").strip(),
        safe_browsing_key=os.environ.get("PHISHLENS_SAFE_BROWSING_KEY", "").strip(),
        rate_limit_per_minute=_rate_limit(),
        web_dir=PACKAGE_ROOT / "web",
    )


def _rate_limit() -> int:
    raw = os.environ.get("PHISHLENS_RATE_LIMIT", "30").strip()
    try:
        value = int(raw)
    except ValueError:
        return 30
    return max(0, value)


def configure_logging() -> None:
    logger = logging.getLogger("phishlens")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        logger.addHandler(handler)
        logger.propagate = False
    logger.setLevel(logging.INFO)
    # Keep HTTP client debug logs off so an API key in a header is not printed.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
