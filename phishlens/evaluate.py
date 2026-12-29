"""Score the fictional corpus and print miss and false-alarm rates."""

from __future__ import annotations

from collections import Counter

from phishlens.config import Settings
from phishlens.corpus import CASES
from phishlens.pipeline import Pipeline

RANK = {"low": 0, "suspicious": 1, "likely_phishing": 2}


def _ok(expect: str, verdict: str) -> bool:
    if expect == "low":
        return verdict == "low"
    if expect == "suspicious":
        return verdict in {"suspicious", "likely_phishing"}
    return verdict == "likely_phishing"


def evaluate(pipeline: Pipeline | None = None) -> dict:
    checker = pipeline or Pipeline(Settings())
    rows = []
    misses = []
    false_alarms = []
    for case in CASES:
        result = checker.analyze(case["content"])
        passed = _ok(case["expect"], result.verdict)
        row = {
            "id": case["id"],
            "group": case["group"],
            "expect": case["expect"],
            "verdict": result.verdict,
            "score": result.score,
            "passed": passed,
        }
        rows.append(row)
        if not passed and case["group"] == "ordinary":
            false_alarms.append(row)
        elif not passed:
            misses.append(row)
    counts = Counter(case["group"] for case in CASES)
    return {
        "total": len(CASES),
        "passed": sum(1 for row in rows if row["passed"]),
        "groups": dict(counts),
        "misses": misses,
        "false_alarms": false_alarms,
        "rows": rows,
    }


def main() -> None:
    report = evaluate()
    print(f"cases {report['total']}  passed {report['passed']}")
    print("groups", report["groups"])
    print(f"misses {len(report['misses'])}  false alarms {len(report['false_alarms'])}")
    for row in report["misses"] + report["false_alarms"]:
        print(f"{row['id']}: expected {row['expect']}, got {row['verdict']} ({row['score']})")


if __name__ == "__main__":
    main()
