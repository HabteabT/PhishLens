import json
from datetime import datetime, timedelta, timezone

import httpx
from fastapi.testclient import TestClient

from phishlens.analyzers import build_analyzers
from phishlens.analyzers.base import BaseAnalyzer
from phishlens.analyzers.optional_ai import OptionalAIAnalyzer
from phishlens.config import Settings
from phishlens.examples import EXAMPLES
from phishlens.pipeline import Pipeline
from phishlens.scoring import (
    DISCLAIMER,
    LOW_MAX,
    SEVERITY_WEIGHTS,
    SUSPICIOUS_MAX,
    verdict_for,
)

EXPECTED = {
    "phishing-email": "likely_phishing",
    "short-link": "suspicious",
    "urgent-note": "low",
    "ordinary-note": "low",
}


def pipeline(tmp_path, **kwargs):
    settings = Settings(storage_path=tmp_path / "analyses.jsonl", **kwargs)
    return Pipeline(settings), settings


def test_score_bands_are_stable():
    assert SEVERITY_WEIGHTS == {"info": 0, "low": 10, "medium": 24, "high": 56}
    assert LOW_MAX == 20
    assert SUSPICIOUS_MAX == 55
    assert verdict_for(0) == "low"
    assert verdict_for(20) == "low"
    assert verdict_for(21) == "suspicious"
    assert verdict_for(55) == "suspicious"
    assert verdict_for(56) == "likely_phishing"


def test_fictional_examples_match_their_labels(tmp_path):
    checker, _settings = pipeline(tmp_path)
    for sample in EXAMPLES:
        result = checker.analyze(sample["content"])
        assert result.verdict == EXPECTED[sample["id"]]
        assert result.disclaimer == DISCLAIMER
        assert result.stored is False
        assert result.assessment
        assert result.observations is not None
        assert result.sources


def test_urgent_note_keeps_the_clue_separate_from_a_low_assessment(tmp_path):
    checker, _settings = pipeline(tmp_path)
    sample = next(item for item in EXAMPLES if item["id"] == "urgent-note")
    result = checker.analyze(sample["content"])
    clue = next(item for item in result.observations if item.id == "urgency")
    assert clue.severity == "low"
    assert clue.kind == "clue"
    assert "does not mean this message is safe" in result.assessment
    assert result.assessment != clue.detail
    assert result.score == SEVERITY_WEIGHTS["low"]


def test_short_link_is_suspicious_and_is_not_opened(tmp_path):
    checker, _settings = pipeline(tmp_path)
    result = checker.analyze("https://bit.ly/club-notes")
    assert result.input_kind == "url"
    assert result.verdict == "suspicious"
    assert result.score == SEVERITY_WEIGHTS["medium"]
    source = next(item for item in result.sources if item.id == "url_signals")
    assert "None were opened" in source.detail
    assert any("bit.ly is a shortener" in fact for fact in result.facts)
    assert any("No link in this paste was opened" in fact for fact in result.facts)
    assert any("1 strong clue adds 24" in fact for fact in result.facts)


def test_email_reading_does_not_claim_mail_authentication(tmp_path):
    checker, _settings = pipeline(tmp_path)
    sample = next(item for item in EXAMPLES if item["id"] == "phishing-email")
    result = checker.analyze(sample["content"])
    assert result.verdict == "likely_phishing"
    joined = " ".join(result.facts)
    assert "paypa1-secure-login.example" in joined
    assert "SPF, DKIM, and DMARC were not queried" in joined
    assert "The score stops at 100." in joined


def test_official_signin_page_stays_low_risk(tmp_path):
    checker, _settings = pipeline(tmp_path)
    result = checker.analyze("https://www.paypal.com/signin")
    assert result.verdict == "low"
    assert not any(item.severity == "high" for item in result.observations)
    assert any(item.severity == "info" for item in result.observations)


def test_shared_host_without_a_brand_is_not_a_lookalike(tmp_path):
    checker, _settings = pipeline(tmp_path)
    result = checker.analyze("https://notes.github.io/class")
    assert result.verdict == "low"
    assert not any(item.id.startswith("lookalike") for item in result.observations)


def test_brand_on_shared_hosting_is_likely_phishing(tmp_path):
    checker, _settings = pipeline(tmp_path)
    result = checker.analyze("https://paypal.github.io/verify")
    assert result.verdict == "likely_phishing"


def test_typosquat_and_benign_compound_word(tmp_path):
    checker, _settings = pipeline(tmp_path)
    phish = checker.analyze("https://paypa1.com/login")
    benign = checker.analyze("https://apple-pie.example")
    assert phish.verdict == "likely_phishing"
    assert benign.verdict == "low"
    assert not any(item.severity in {"medium", "high"} for item in benign.observations)


def test_mixed_script_host_is_likely_phishing(tmp_path):
    checker, _settings = pipeline(tmp_path)
    result = checker.analyze("https://\u0430bcdef.com/")
    assert result.verdict == "likely_phishing"
    assert any("mix" in item.title.lower() or "familiar" in item.title.lower() for item in result.observations)


def test_homoglyph_brand_is_likely_phishing(tmp_path):
    checker, _settings = pipeline(tmp_path)
    host = "\u0430pple.com".encode("idna").decode("ascii")
    result = checker.analyze(f"https://{host}/login")
    assert result.verdict == "likely_phishing"


def test_misleading_link_text(tmp_path):
    checker, _settings = pipeline(tmp_path)
    mismatched = checker.analyze(
        '<a href="https://evil.example/login">https://paypal.com/login</a>'
    )
    matched = checker.analyze(
        '<a href="https://www.paypal.com/signin">https://paypal.com/signin</a>'
    )
    assert mismatched.verdict == "likely_phishing"
    assert any(item.id.startswith("mismatch") for item in mismatched.observations)
    assert matched.verdict == "low"
    assert not any(item.id.startswith("mismatch") for item in matched.observations)


def test_reply_to_mismatch_is_suspicious_on_its_own(tmp_path):
    checker, _settings = pipeline(tmp_path)
    message = (
        "From: Alex <alex@school.example>\n"
        "Reply-To: alex@other.example\n"
        "Subject: Notes\n"
        "\n"
        "See you tomorrow.\n"
    )
    result = checker.analyze(message)
    assert result.input_kind == "email"
    assert result.verdict == "suspicious"
    assert any(item.id == "reply-to-mismatch" for item in result.observations)


def test_negated_password_advice_is_not_treated_as_a_request(tmp_path):
    checker, _settings = pipeline(tmp_path)
    result = checker.analyze("Do not verify your password from a random email.")
    assert result.verdict == "low"
    assert not any(item.id == "credential-request" for item in result.observations)


def test_password_request_is_likely_phishing(tmp_path):
    checker, _settings = pipeline(tmp_path)
    result = checker.analyze("Please verify your password now.")
    assert result.verdict == "likely_phishing"


def test_ip_link_is_suspicious(tmp_path):
    checker, _settings = pipeline(tmp_path)
    result = checker.analyze("http://203.0.113.10/login")
    assert result.verdict == "suspicious"


def test_storage_requires_both_the_server_and_the_user(tmp_path):
    message = "Please verify your password now."
    off, _off_settings = pipeline(tmp_path, allow_storage=False)
    refused = off.analyze(message, remember=True)
    assert refused.stored is False
    assert not (tmp_path / "analyses.jsonl").exists()

    allowed_path = tmp_path / "kept.jsonl"
    allowed = Pipeline(Settings(allow_storage=True, storage_path=allowed_path))
    skipped = allowed.analyze(message, remember=False)
    assert skipped.stored is False
    assert not allowed_path.exists()
    saved = allowed.analyze(message, remember=True)
    assert saved.stored is True
    record = json.loads(allowed_path.read_text(encoding="utf-8"))
    assert record["content"] == message


def test_blocklist_hit_is_reported_as_its_own_source(tmp_path):
    blocklist = tmp_path / "blocklist.txt"
    blocklist.write_text("# comment\nphish.example\n", encoding="utf-8")
    checker = Pipeline(
        Settings(
            blocklist_path=blocklist,
            storage_path=tmp_path / "analyses.jsonl",
        )
    )
    result = checker.analyze("https://login.phish.example/account")
    assert any(item.source_id == "blocklist" for item in result.observations)
    source = next(item for item in result.sources if item.id == "blocklist")
    assert source.status == "used"


def test_threat_intel_sends_the_link_to_the_service_not_to_the_link(tmp_path):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["host"] = request.url.host
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content.decode())
        return httpx.Response(200, json={"threat": True, "detail": "Listed as phishing."})

    settings = Settings(
        threat_intel_url="https://reputation.example/check",
        threat_intel_api_key="test-key",
        storage_path=tmp_path / "analyses.jsonl",
    )
    client = httpx.Client(transport=httpx.MockTransport(handler))
    analyzers = build_analyzers(settings)
    analyzers = [
        type(item)(settings, client=client) if item.id == "threat_intel" else item for item in analyzers
    ]
    result = Pipeline(settings, analyzers).analyze("https://bit.ly/club-notes")
    assert seen["host"] == "reputation.example"
    assert seen["auth"] == "Bearer test-key"
    assert seen["body"]["url"] == "https://bit.ly/club-notes"
    assert result.verdict == "likely_phishing"
    assert any(item.source_id == "threat_intel" for item in result.observations)


def test_optional_model_cannot_lower_a_local_result(tmp_path):
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"concern":"low","explanation":"No extra clue."}'}}]},
        )

    settings = Settings(ai_api_key="test-key", ai_base_url="https://models.example/v1")
    client = httpx.Client(transport=httpx.MockTransport(handler))
    analyzers = build_analyzers(settings)
    analyzers = [
        OptionalAIAnalyzer(settings, client=client) if item.id == "optional_ai" else item for item in analyzers
    ]
    result = Pipeline(settings, analyzers).analyze("https://paypa1.com/login")
    assert result.verdict == "likely_phishing"
    comment = next(item for item in result.observations if item.kind == "model")
    assert comment.severity == "info"
    assert comment.source_label == "Optional AI review"


def test_saved_labels_reach_the_model_and_cannot_lower_the_score(tmp_path):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(request.content.decode())
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"concern":"low","explanation":"No extra clue."}'}}]},
        )

    training = tmp_path / "training.jsonl"
    training.write_text(
        json.dumps({"label": "phishing", "text": "verify your account at paypa1.example"}) + "\n",
        encoding="utf-8",
    )
    settings = Settings(
        ai_api_key="test-key",
        ai_base_url="https://models.example/v1",
        allow_training=True,
        training_path=training,
        storage_path=tmp_path / "analyses.jsonl",
    )
    client = httpx.Client(transport=httpx.MockTransport(handler))
    analyzers = [
        OptionalAIAnalyzer(settings, client=client) if item.id == "optional_ai" else item
        for item in build_analyzers(settings)
    ]
    result = Pipeline(settings, analyzers).analyze("https://paypa1.com/login")
    message = seen["body"]["messages"][1]["content"]
    assert "paypa1.example" in message
    assert result.verdict == "likely_phishing"
    assert next(item for item in result.observations if item.kind == "model").severity == "info"


def test_training_stays_off_until_the_operator_allows_it(tmp_path):
    from phishlens.api import create_app

    path = tmp_path / "training.jsonl"
    off = TestClient(
        create_app(Settings(allow_training=False, training_path=path, storage_path=tmp_path / "off.jsonl"))
    )
    refused = off.post("/api/train", json={"content": "verify now", "label": "phishing"})
    assert refused.status_code == 403
    assert not path.exists()
    assert off.get("/api/meta").json()["training_enabled"] is False

    on = TestClient(
        create_app(Settings(allow_training=True, training_path=path, storage_path=tmp_path / "on.jsonl"))
    )
    saved = on.post("/api/train", json={"content": "verify now", "label": "phishing"})
    assert saved.status_code == 200
    assert saved.json()["saved"] is True
    meta = on.get("/api/meta").json()
    assert meta["training_examples"] == 1
    assert "verify now" not in on.get("/api/meta").text


def test_extra_analyzer_can_be_registered(tmp_path):
    class Marker(BaseAnalyzer):
        id = "marker"
        label = "Marker"

        def execute(self, submission):
            return self.report("used", "Added by a test."), [
                self.clue(
                    observation_id="marker",
                    title="Extra check",
                    detail="Ran.",
                    severity="info",
                )
            ]

    result = Pipeline(Settings(), [Marker()]).analyze("Hello from the study group.")
    assert result.sources[0].id == "marker"
    assert result.verdict == "low"


def _quiet_intel_client():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.certspotter.com"
        assert request.url.params["domain"]
        assert "http" not in str(request.url)
        return httpx.Response(200, json=[])

    return httpx.Client(transport=httpx.MockTransport(handler))


def _with_lookup_clients(settings, lookup_client, intel_client=None):
    intel = intel_client or _quiet_intel_client()
    built = []
    for item in build_analyzers(settings):
        if item.id == "public_lookup":
            built.append(type(item)(settings, client=lookup_client))
        elif item.id == "public_intel":
            built.append(type(item)(settings, client=intel))
        else:
            built.append(item)
    return built


def _lookup_client(rdap_status, rdap_body, list_status=200, list_body=None):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "rdap.org":
            assert request.url.path.startswith("/domain/")
            assert "club-notes" not in request.url.path
            return httpx.Response(rdap_status, json=rdap_body)
        assert request.url.host == "urlhaus-api.abuse.ch"
        assert request.headers["Auth-Key"] == "list-key"
        assert b"host=" in request.content
        assert b"http" not in request.content
        return httpx.Response(list_status, json=list_body or {"query_status": "no_results"})

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_registration_lookup_can_raise_the_score_and_cannot_lower_it(tmp_path):
    young = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT00:00:00Z")
    settings = Settings(
        allow_lookups=True,
        urlhaus_auth_key="list-key",
        storage_path=tmp_path / "analyses.jsonl",
    )
    client = _lookup_client(200, {"events": [{"eventAction": "registration", "eventDate": young}]})
    analyzers = _with_lookup_clients(settings, client)
    raised = Pipeline(settings, analyzers).analyze("https://new-shop.net/login")
    assert any(item.id == "new-domain-new-shop-net" for item in raised.observations)
    assert raised.score >= SEVERITY_WEIGHTS["medium"]

    client = _lookup_client(
        200,
        {"events": [{"eventAction": "registration", "eventDate": "1999-03-04T00:00:00Z"}]},
        list_body={"query_status": "ok"},
    )
    analyzers = _with_lookup_clients(settings, client)
    listed = Pipeline(settings, analyzers).analyze("https://notes.net/class")
    assert any(item.severity == "high" and item.source_id == "public_lookup" for item in listed.observations)
    assert listed.verdict == "likely_phishing"
    assert any(item.title == "Registered on 4 March 1999" for item in listed.observations)

    missing = _lookup_client(404, {"errorCode": 404})
    analyzers = _with_lookup_clients(settings, missing)
    unknown = Pipeline(settings, analyzers).analyze("https://missing.net/page")
    assert any(item.id == "unregistered-missing-net" for item in unknown.observations)
    assert unknown.score < SEVERITY_WEIGHTS["high"]

    quiet = Settings(storage_path=tmp_path / "off.jsonl")
    assert quiet.allow_lookups is False
    skipped = Pipeline(quiet).analyze("https://notes.net/class")
    source = next(item for item in skipped.sources if item.id == "public_lookup")
    assert source.status == "not_configured"
    assert skipped.verdict == "low"

    fictional = Pipeline(settings, analyzers).analyze("https://paypa1-secure-login.example/verify")
    fictional_source = next(item for item in fictional.sources if item.id == "public_lookup")
    assert fictional_source.status == "skipped"


def test_meta_does_not_reveal_the_list_key(tmp_path):
    from phishlens.api import create_app

    client = TestClient(
        create_app(
            Settings(
                allow_lookups=True,
                urlhaus_auth_key="list-key",
                storage_path=tmp_path / "analyses.jsonl",
            )
        )
    )
    meta = client.get("/api/meta")
    body = meta.json()
    assert body["lookups_enabled"] is True
    assert body["urlhaus_configured"] is True
    assert body["fetches_submitted_urls"] is False
    assert "list-key" not in meta.text


def test_public_intel_can_raise_the_score_and_cannot_lower_it(tmp_path):
    young = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%dT00:00:00")
    settings = Settings(
        allow_lookups=True,
        safe_browsing_key="google-key",
        storage_path=tmp_path / "analyses.jsonl",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.certspotter.com":
            assert request.url.params["domain"] == "fresh-login.net"
            assert request.url.params["include_subdomains"] == "false"
            return httpx.Response(200, json=[{"not_before": young}])
        assert request.url.host == "safebrowsing.googleapis.com"
        assert request.url.params["key"] == "google-key"
        body = request.content.decode("utf-8")
        assert "https://fresh-login.net/login" in body
        return httpx.Response(
            200,
            json={
                "matches": [
                    {
                        "threatType": "SOCIAL_ENGINEERING",
                        "threat": {"url": "https://fresh-login.net/login"},
                    }
                ]
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    analyzers = [
        type(item)(settings, client=client) if item.id == "public_intel" else item
        for item in build_analyzers(settings)
    ]
    # Keep registration offline in this test.
    analyzers = [
        type(item)(settings, client=_lookup_client(200, {"events": []}))
        if item.id == "public_lookup"
        else item
        for item in analyzers
    ]
    raised = Pipeline(settings, analyzers).analyze("https://fresh-login.net/login")
    assert any(item.id.startswith("new-cert-") for item in raised.observations)
    assert any(item.id.startswith("safebrowsing-") for item in raised.observations)
    assert raised.verdict == "likely_phishing"

    def quiet(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.certspotter.com":
            return httpx.Response(200, json=[{"not_before": "2012-01-01T00:00:00"}])
        return httpx.Response(200, json={})

    quiet_client = httpx.Client(transport=httpx.MockTransport(quiet))
    quiet_analyzers = [
        type(item)(settings, client=quiet_client) if item.id == "public_intel" else item
        for item in build_analyzers(settings)
    ]
    quiet_analyzers = [
        type(item)(settings, client=_lookup_client(200, {"events": []}))
        if item.id == "public_lookup"
        else item
        for item in quiet_analyzers
    ]
    ordinary = Pipeline(settings, quiet_analyzers).analyze("https://notes.net/class")
    assert ordinary.verdict == "low"
    assert all(item.severity != "high" or item.source_id != "public_intel" for item in ordinary.observations)

    hidden = TestClient(create_app_for_secret(tmp_path))
    meta = hidden.get("/api/meta")
    assert meta.json()["safe_browsing_configured"] is True
    assert "google-key" not in meta.text


def create_app_for_secret(tmp_path):
    from phishlens.api import create_app

    return create_app(
        Settings(
            allow_lookups=True,
            safe_browsing_key="google-key",
            storage_path=tmp_path / "secret.jsonl",
        )
    )


def test_certificate_lookup_falls_back_when_the_first_log_fails(tmp_path):
    settings = Settings(allow_lookups=True, storage_path=tmp_path / "analyses.jsonl")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.certspotter.com":
            return httpx.Response(502, text="no")
        assert request.url.host == "crt.sh"
        assert request.url.params["q"] == "notes.net"
        return httpx.Response(200, json=[{"not_before": "2012-01-01T00:00:00"}])

    client = httpx.Client(transport=httpx.MockTransport(handler))
    analyzers = [
        type(item)(settings, client=client) if item.id == "public_intel" else item
        for item in build_analyzers(settings)
    ]
    analyzers = [
        type(item)(settings, client=_lookup_client(200, {"events": []}))
        if item.id == "public_lookup"
        else item
        for item in analyzers
    ]
    result = Pipeline(settings, analyzers).analyze("https://notes.net/class")
    source = next(item for item in result.sources if item.id == "public_intel")
    assert source.status == "used"
    assert any(item.id == "cert-notes-net" for item in result.observations)
    assert result.verdict == "low"


def test_risky_suffix_and_hyphen_names_are_clues(tmp_path):
    checker, _settings = pipeline(tmp_path)
    risky = checker.analyze("https://secure-login.account-update.zip/verify")
    assert any(item.id.startswith("risky-tld-") for item in risky.observations)
    assert risky.verdict in {"suspicious", "likely_phishing"}
    hyphen = checker.analyze("https://paypal-secure-login-update.com/account")
    assert hyphen.verdict == "likely_phishing"
