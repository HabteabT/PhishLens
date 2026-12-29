from fastapi.testclient import TestClient

from phishlens.config import PACKAGE_ROOT, Settings
from phishlens.scoring import DISCLAIMER
from phishlens.api import create_app


def test_page_is_local_and_states_the_limit():
    html = (PACKAGE_ROOT / "web" / "index.html").read_text(encoding="utf-8")
    script = (PACKAGE_ROOT / "web" / "app.js").read_text(encoding="utf-8")
    assert DISCLAIMER in html
    assert "0-20" in html
    assert "21-55" in html
    assert "56-100" in html
    for token in ("innerHTML", "outerHTML", "insertAdjacentHTML", "localStorage", "sessionStorage", "document.write"):
        assert token not in script
    assert "Observed clues" in script
    assert "Assessment" in script
    assert "A low score is not a certificate of safety." in script
    assert "Lab tools and server options" in html
    assert "Is this message trying to trick you?" in html
    assert "The link is not opened." in html
    assert "Live check is on." in html
    assert "live: true" in script
    assert "Screenshot or QR code, optional" in html
    assert "Try a fictional QR sample" in html
    assert "jsQR.js" in html
    sample = TestClient(create_app(Settings())).get("/qr-sample.png")
    assert sample.status_code == 200
    assert sample.headers["content-type"].startswith("image/")
    qr = (PACKAGE_ROOT / "web" / "jsQR.js").read_text(encoding="utf-8")
    for token in ("innerHTML", "outerHTML", "insertAdjacentHTML", "localStorage", "sessionStorage", "document.write"):
        assert token not in qr
        assert token not in script


def test_meta_hides_secrets_and_analyze_does_not_store(tmp_path):
    settings = Settings(
        allow_storage=False,
        storage_path=tmp_path / "analyses.jsonl",
        ai_api_key="super-secret-value",
        ai_model="demo-model",
        threat_intel_url="https://reputation.example/check",
        threat_intel_api_key="another-secret",
    )
    client = TestClient(create_app(settings))
    meta = client.get("/api/meta")
    assert meta.status_code == 200
    body = meta.json()
    assert body["ai_configured"] is True
    assert body["ai_model"] == "demo-model"
    assert body["threat_intel_configured"] is True
    assert body["storage_enabled"] is False
    assert body["fetches_submitted_urls"] is False
    text = meta.text
    assert "super-secret-value" not in text
    assert "another-secret" not in text

    analyzed = client.post(
        "/api/analyze",
        json={"content": "Hey, can you send the form today? It's urgent.", "remember": True},
    )
    assert analyzed.status_code == 200
    payload = analyzed.json()
    assert payload["verdict"] == "low"
    assert payload["stored"] is False
    assert payload["disclaimer"] == DISCLAIMER
    assert "assessment" in payload and "observations" in payload
    assert not (tmp_path / "analyses.jsonl").exists()


def test_live_check_stays_local_and_does_not_store(tmp_path):
    settings = Settings(
        allow_storage=True,
        storage_path=tmp_path / "analyses.jsonl",
        allow_lookups=True,
        ai_api_key="super-secret-value",
        threat_intel_url="https://reputation.example/check",
        threat_intel_api_key="another-secret",
    )
    client = TestClient(create_app(settings))
    response = client.post(
        "/api/analyze",
        json={
            "content": "Please verify your password now.",
            "remember": True,
            "live": True,
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["verdict"] == "likely_phishing"
    assert payload["stored"] is False
    held = {item["id"]: item["status"] for item in payload["sources"]}
    assert held["public_lookup"] == "skipped"
    assert held["public_intel"] == "skipped"
    assert held["threat_intel"] == "skipped"
    assert held["optional_ai"] == "skipped"
    assert not (tmp_path / "analyses.jsonl").exists()


def test_blank_input_is_rejected(tmp_path):
    client = TestClient(create_app(Settings(storage_path=tmp_path / "analyses.jsonl")))
    response = client.post("/api/analyze", json={"content": "   "})
    assert response.status_code == 400
    assert "Paste" in response.json()["detail"]


def test_home_page_loads():
    client = TestClient(create_app(Settings()))
    page = client.get("/")
    assert page.status_code == 200
    assert "PhishLens" in page.text
    health = client.get("/api/health")
    assert health.json()["status"] == "ok"
    examples = client.get("/api/examples")
    ids = [item["id"] for item in examples.json()["examples"]]
    assert "phishing-email" in ids


def test_search_files_point_to_the_live_page():
    html = (PACKAGE_ROOT / "web" / "index.html").read_text(encoding="utf-8")
    assert 'rel="canonical" href="https://phishlens-livid.vercel.app/"' in html
    assert "check a suspicious link or message" in html
    client = TestClient(create_app(Settings()))
    robots = client.get("/robots.txt")
    sitemap = client.get("/sitemap.xml")
    assert robots.status_code == 200
    assert "Sitemap: https://phishlens-livid.vercel.app/sitemap.xml" in robots.text
    assert sitemap.status_code == 200
    assert "https://phishlens-livid.vercel.app/" in sitemap.text
