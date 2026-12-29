from phishlens.corpus import CASES
from phishlens.evaluate import evaluate
from phishlens.pipeline import Pipeline
from phishlens.config import Settings


def test_corpus_has_a_larger_realistic_set():
    assert len(CASES) >= 150
    assert len({case["id"] for case in CASES}) == len(CASES)
    groups = {case["group"] for case in CASES}
    assert groups == {"ordinary", "suspicious", "phishing"}


def test_corpus_miss_and_false_alarm_rates():
    report = evaluate(Pipeline(Settings()))
    ordinary = [row for row in report["rows"] if row["group"] == "ordinary"]
    phishing = [row for row in report["rows"] if row["group"] == "phishing"]
    assert ordinary
    assert phishing
    assert report["false_alarms"] == []
    assert report["misses"] == []
    assert all(row["verdict"] == "low" for row in ordinary)
    assert all(row["verdict"] == "likely_phishing" or row["expect"] != "likely_phishing" for row in phishing)
