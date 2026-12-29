import base64

from fastapi.testclient import TestClient

from phishlens.api import create_app
from phishlens.brands import is_ip_host, registrable_domain
from phishlens.config import Settings
from phishlens.extract import parse_url
from phishlens.labcapture import ethernet, ipv4, pcap_bytes, tcp
from phishlens.network import investigate
from phishlens.pipeline import Pipeline
from phishlens.scoring import SEVERITY_WEIGHTS


def checker(tmp_path):
    return Pipeline(Settings(storage_path=tmp_path / "analyses.jsonl"))


def test_reading_names_the_site_in_the_address(tmp_path):
    result = checker(tmp_path).analyze("https://login.paypa1-secure.example/verify")
    assert any("The site in this address is paypa1-secure.example" in fact for fact in result.facts)
    assert any("No link in this paste was opened" in fact for fact in result.facts)


def test_outlook_lookalike_is_flagged_and_real_hosts_stay_low(tmp_path):
    pipe = checker(tmp_path)
    lookalike = pipe.analyze("https://outlook-secure.example/login")
    assert lookalike.verdict == "likely_phishing"
    for url in ("https://outlook.com/", "https://www.icloud.com/", "https://onedrive.live.com/"):
        result = pipe.analyze(url)
        assert result.verdict == "low"


def test_two_word_sender_name_is_flagged(tmp_path):
    result = checker(tmp_path).analyze(
        "From: Wells Fargo <alerts@random-mail.example>\nSubject: Account\n\nSee the note.\n"
    )
    assert result.verdict == "likely_phishing"
    assert any(item.id == "display-name-wellsfargo" for item in result.observations)


def test_rn_lookalike_of_amazon_is_flagged(tmp_path):
    result = checker(tmp_path).analyze("https://arnazon.com/login")
    assert result.verdict == "likely_phishing"


def test_brand_glued_into_a_longer_name_is_flagged(tmp_path):
    result = checker(tmp_path).analyze("https://paypalsecure.com/login")
    assert result.verdict == "likely_phishing"
    hosted = checker(tmp_path).analyze("https://files.amazonaws.com/notes")
    assert hosted.verdict == "low"


def test_norwegian_code_request_is_likely_phishing(tmp_path):
    result = checker(tmp_path).analyze("Kan du sende koden som nettopp kom?")
    assert result.verdict == "likely_phishing"
    delivered = checker(tmp_path).analyze("Din kode er 193044. Den gjelder i fem minutter.")
    assert delivered.verdict == "low"


def test_ordinary_fee_and_refund_mentions_stay_low(tmp_path):
    pipe = checker(tmp_path)
    for text in (
        "The delivery fee is included in the total.",
        "You can claim your refund in the shop account.",
    ):
        result = pipe.analyze(text)
        assert result.verdict == "low"


def test_ordinary_password_reminder_stays_low(tmp_path):
    pipe = checker(tmp_path)
    for text in (
        "Please reset your password from the official site when you have time.",
        "IT reminder: please update your password before Friday.",
    ):
        result = pipe.analyze(text)
        assert result.verdict == "low"
        assert result.score <= 20


def test_urgent_inside_another_word_stays_low(tmp_path):
    result = checker(tmp_path).analyze("The insurgent group was mentioned in class.")
    assert result.verdict == "low"
    assert not any(item.id == "urgency" for item in result.observations)


def test_verification_code_delivery_stays_low(tmp_path):
    result = checker(tmp_path).analyze("Your verification code is 482193. Do not share it.")
    assert result.verdict == "low"
    assert not any(item.id == "credential-request" for item in result.observations)


def test_official_country_domains_stay_low(tmp_path):
    pipe = checker(tmp_path)
    for url in ("https://www.amazon.no/", "https://www.google.no/"):
        result = pipe.analyze(url)
        assert result.verdict == "low"
        assert not any(item.severity == "high" for item in result.observations)


def test_example_hosts_are_not_treated_as_google_or_amazon(tmp_path):
    pipe = checker(tmp_path)
    for url in ("https://google.example/", "https://amazon.example/orders"):
        result = pipe.analyze(url)
        assert result.verdict == "likely_phishing"
        assert not any(item.id.startswith("known-org-") for item in result.observations)


def test_repeated_short_links_count_once(tmp_path):
    result = checker(tmp_path).analyze(
        "https://bit.ly/one https://bit.ly/two https://bit.ly/three"
    )
    assert result.score == SEVERITY_WEIGHTS["medium"]
    assert result.verdict == "suspicious"


def test_bad_links_still_return_a_result(tmp_path):
    pipe = checker(tmp_path)
    for raw in ("http://[", "http://example.com:99999/"):
        parsed = parse_url(raw)
        assert parsed is not None and parsed.invalid
        result = pipe.analyze(raw)
        assert result.score >= 0
        assert any(item.id.startswith("invalid-link") for item in result.observations)


def test_link_after_ten_harmless_ones_is_still_checked(tmp_path):
    harmless = " ".join(f"https://n{index}.example/page" for index in range(10))
    result = checker(tmp_path).analyze(harmless + " https://paypa1.com/login")
    assert result.verdict == "likely_phishing"


def test_link_after_forty_harmless_ones_is_still_checked(tmp_path):
    harmless = " ".join(f"https://note{index}.example/page" for index in range(40))
    result = checker(tmp_path).analyze(harmless + " https://paypa1.com/login")
    assert result.verdict == "likely_phishing"
    assert any(item.id == "url-limit" for item in result.observations)


def test_hidden_and_fullwidth_letters_are_read(tmp_path):
    hidden = "Please verify\u200b your password now."
    fullwidth = "https://ｐａｙｐａ１.com/login"
    pipe = checker(tmp_path)
    assert pipe.analyze(hidden).verdict == "likely_phishing"
    assert pipe.analyze(fullwidth).verdict == "likely_phishing"


def test_unquoted_html_link_is_read(tmp_path):
    result = checker(tmp_path).analyze("<a href=https://paypa1.com/login>open</a>")
    assert result.verdict == "likely_phishing"


def test_integer_ip_is_treated_as_an_address(tmp_path):
    assert is_ip_host("3232235777")
    result = checker(tmp_path).analyze("http://3232235777/login")
    assert result.verdict == "suspicious"
    assert any(item.id.startswith("ip-") for item in result.observations)


def test_encoded_email_body_is_read(tmp_path):
    body = base64.b64encode(b"Please verify your password now.").decode("ascii")
    message = (
        "From: Desk <desk@school.example>\n"
        "Subject: Hello\n"
        "Content-Transfer-Encoding: base64\n"
        "\n"
        f"{body}\n"
    )
    result = checker(tmp_path).analyze(message)
    assert result.verdict == "likely_phishing"


def test_headers_after_a_short_intro_are_read(tmp_path):
    message = (
        "Forwarded message\n"
        "From: PayPal <billing@paypa1.example>\n"
        "Subject: Account\n"
        "\n"
        "See the note.\n"
    )
    result = checker(tmp_path).analyze(message)
    assert result.input_kind == "email"
    assert any(item.id == "from-lookalike" for item in result.observations)


def test_failed_authentication_line_is_a_clue(tmp_path):
    message = (
        "From: Alex <alex@school.example>\n"
        "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\n"
        "Subject: Notes\n"
        "\n"
        "See you tomorrow.\n"
    )
    result = checker(tmp_path).analyze(message)
    assert any(item.id == "auth-fail" for item in result.observations)
    assert result.verdict == "suspicious"


def test_norwegian_parcel_and_bank_wording(tmp_path):
    pipe = checker(tmp_path)
    parcel = pipe.analyze("Posten: pakken din venter. Betal fortolling her.")
    bank = pipe.analyze("DNB: bekreft BankID nå. Kontoen din er sperret.")
    family = pipe.analyze("Hei mamma, dette er mitt nye nummer.")
    assert parcel.verdict in {"suspicious", "likely_phishing"}
    assert bank.verdict == "likely_phishing"
    assert family.verdict == "likely_phishing"


def test_public_suffix_keeps_com_pl():
    assert registrable_domain("shop.com.pl") == "shop.com.pl"
    assert registrable_domain("www.paypal.com") == "paypal.com"


def test_likely_phishing_keeps_the_already_entered_step(tmp_path):
    result = checker(tmp_path).analyze("Please verify your password now.")
    assert any("already entered a password" in step for step in result.next_steps)


def test_rate_limit_returns_429(tmp_path):
    client = TestClient(
        create_app(Settings(storage_path=tmp_path / "analyses.jsonl", rate_limit_per_minute=2))
    )
    payload = {"content": "Hello from the study group."}
    assert client.post("/api/analyze", json=payload).status_code == 200
    assert client.post("/api/analyze", json=payload).status_code == 200
    blocked = client.post("/api/analyze", json=payload)
    assert blocked.status_code == 429


def test_syn_ack_is_not_marked_as_connection_start(tmp_path):
    syn_ack = tcp(443, 40000, b"", syn=True)
    flags = bytearray(syn_ack)
    flags[13] = 0x12
    frame = ethernet(ipv4("198.51.100.20", "192.0.2.10", 6, bytes(flags)))
    report = investigate(pcap_bytes([frame]), "", Pipeline(Settings()), "reply.pcap")
    assert report.capture.connections
    assert report.capture.connections[0].started is False


def test_page_announces_a_short_result():
    from phishlens.config import PACKAGE_ROOT

    html = (PACKAGE_ROOT / "web" / "index.html").read_text(encoding="utf-8")
    script = (PACKAGE_ROOT / "web" / "app.js").read_text(encoding="utf-8")
    assert 'id="announce"' in html
    assert "aria-live" in html
    assert "Analyzing..." in script
    assert "next_steps.slice(0, 3)" not in script
