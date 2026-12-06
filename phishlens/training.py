"""Operator-labeled examples for the optional model.

The file stays on this machine. Examples are sent to a model only when training
is turned on and an API key is set. A label cannot lower the local score.
"""

from __future__ import annotations

import json
from pathlib import Path

LABELS = {"phishing", "ordinary"}
MAX_STORED = 200
MAX_TEXT = 2000


def example_count(path: Path) -> int:
    return len(load_examples(path, limit=MAX_STORED))


def load_examples(path: Path, limit: int = 8) -> list[dict[str, str]]:
    if limit < 1 or not path.is_file():
        return []
    rows: list[dict[str, str]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        label = str(item.get("label", "")).strip().lower()
        text = " ".join(str(item.get("text", "")).split())
        if label not in LABELS or not text:
            continue
        rows.append({"label": label, "text": text[:MAX_TEXT]})
    return rows[-limit:]
