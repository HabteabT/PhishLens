"""Optional local storage. Off unless the operator and the user both opt in."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from phishlens.config import Settings
from phishlens.models import AnalysisResult


class AnalysisStore:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def save(self, content: str, result: AnalysisResult) -> bool:
        if not self.settings.allow_storage:
            return False
        path = self.settings.storage_path
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "saved_at": datetime.now(timezone.utc).isoformat(),
            "input_kind": result.input_kind,
            "verdict": result.verdict,
            "score": result.score,
            "content": content,
        }
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        return True


def storage_note(remember: bool, allowed: bool, stored: bool) -> str:
    if stored:
        return "You opted in, so this submission was saved on the server."
    if remember and not allowed:
        return "You asked to save this result, but storage is turned off. Nothing was written."
    return "This submission was not saved."
