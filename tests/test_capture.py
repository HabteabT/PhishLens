import pytest
from fastapi.testclient import TestClient

from phishlens.api import create_app
from phishlens.config import PACKAGE_ROOT, Settings
from phishlens.examples import EXAMPLES
from phishlens.labcapture import ethernet, fictional_capture, fictional_frames, ipv4, pcap_bytes, pcapng_bytes, tcp
from phishlens.network import investigate
from phishlens.pipeline import Pipeline


def _pipeline(tmp_path):
    return Pipeline(Settings(storage_path=tmp_path / "analyses.jsonl", allow_storage=True))


def _message(sample_id: str) -> str:
    return next(item["content"] for item in EXAMPLES if item["id"] == sample_id)


def test_fictional_capture_lines_the_message_up_without_saving(tmp_path):
    pipeline = _pipeline(tmp_path)
    content = _message("phishing-email")
    alone = pipeline.analyze(content)
    report = investigate(fictional_capture(), content, pipeline, "lab.pcap", fictional=True)
    assert report.stored is False
    assert report.message is not None
    assert report.message.verdict == alone.verdict
    assert report.message.score == alone.score
    assert "paypa1-secure-login.example" in report.names_in_both
    assert "study-group.example" in report.names_only_in_capture
    assert any(item.name == "paypa1-secure-login.example" for item in report.capture.dns_names)
    assert any(item.name == "paypa1-secure-login.example" for item in report.capture.tls_names)
    assert any(item.started and item.destination.endswith(":443") for item in report.capture.connections)
    assert "not proof" in report.summary.lower() or "does not prove" in report.summary
    assert not (tmp_path / "analyses.jsonl").exists()


def test_pcapng_reads_the_same_names(tmp_path):
    report = investigate(pcapng_bytes(fictional_frames()), "", _pipeline(tmp_path), "lab.pcapng")
    assert report.capture.file_format == "pcapng"
    assert report.message is None
    names = [item.name for item in report.capture.dns_names]
    assert "paypa1-secure-login.example" in names
    assert "study-group.example" in names


def test_http_host_is_kept_and_the_password_is_not(tmp_path):
    request = (
        b"GET /login?password=super-secret-value HTTP/1.1\r\n"
        b"Host: evil.example:80\r\n"
        b"\r\n"
        b"password=super-secret-value"
    )
    frame = ethernet(ipv4("192.0.2.10", "198.51.100.20", 6, tcp(40000, 80, request)))
    report = investigate(
        pcap_bytes([frame]),
        "https://evil.example/login",
        _pipeline(tmp_path),
        "web.pcap",
    )
    assert report.capture.http_hosts[0].name == "evil.example"
    assert "evil.example" in report.names_in_both
    assert "super-secret-value" not in report.model_dump_json()


def test_a_quiet_message_is_not_declared_safe_when_the_capture_differs(tmp_path):
    report = investigate(
        fictional_capture(),
        _message("ordinary-note"),
        _pipeline(tmp_path),
    )
    assert report.names_in_both == []
    assert report.message is not None
    assert report.message.verdict == "low"
    assert "does not mean the message is safe" in report.summary


def test_other_file_types_are_refused(tmp_path):
    with pytest.raises(ValueError, match="pcap"):
        investigate(b"this is not a capture", "", _pipeline(tmp_path))
