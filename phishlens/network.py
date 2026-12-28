"""Read a pcap or pcapng file and line its names up with a message.

The reader never opens a socket. It does not resolve names, decrypt
traffic, or decide that a packet is phishing.
"""

from __future__ import annotations

import socket
import struct
from collections import Counter

from pydantic import BaseModel, Field

from phishlens.brands import decode_host, registrable_domain
from phishlens.extract import domain_of, extract_urls, parse_headers, split_mailbox
from phishlens.models import AnalysisResult
from phishlens.pipeline import Pipeline

MAX_CAPTURE_BYTES = 8 * 1024 * 1024
MAX_PACKETS = 20000
MAX_SHOWN = 40

READS = [
    "DNS question names",
    "TCP endpoints, and whether a packet started a connection",
    "HTTP Host headers when the request was not encrypted",
    "TLS server names from the client handshake",
]

LIMITATIONS = [
    "A capture does not detect phishing. The message assessment comes only from the text checks, and it is not proof by itself.",
    "Do not open a suspicious link on your everyday computer to produce a capture. Use a controlled lab, or a file you already have.",
    "Encrypted page contents, passwords, and transferred files are not read. A TLS server name is only the name in the handshake.",
    "A name in the capture can be ordinary. A name that is missing does not mean the message is safe.",
    "DNS carried over TCP is not decoded. Only DNS in UDP port 53 is read.",
    "The capture is kept for this request and then discarded. PhishLens does not write it to disk and does not take a screenshot.",
]


class NameCount(BaseModel):
    name: str
    count: int


class ConnectionRecord(BaseModel):
    source: str
    destination: str
    packets: int
    started: bool


class CaptureReport(BaseModel):
    file_format: str
    file_name: str
    packet_count: int
    parsed_packets: int
    skipped_packets: int
    truncated: bool
    dns_names: list[NameCount]
    http_hosts: list[NameCount]
    tls_names: list[NameCount]
    connections: list[ConnectionRecord]
    reads: list[str]
    limitations: list[str]
    fictional: bool = False


class InvestigationReport(BaseModel):
    capture: CaptureReport
    message: AnalysisResult | None = None
    message_names: list[str] = Field(default_factory=list)
    names_in_both: list[str] = Field(default_factory=list)
    names_only_in_message: list[str] = Field(default_factory=list)
    names_only_in_capture: list[str] = Field(default_factory=list)
    summary: str
    stored: bool = False
    storage_note: str


class _Flow:
    def __init__(self) -> None:
        self.packets = 0
        self.started = False


class _Acc:
    def __init__(self) -> None:
        self.packet_count = 0
        self.parsed_packets = 0
        self.skipped_packets = 0
        self.truncated = False
        self.dns: Counter[str] = Counter()
        self.http: Counter[str] = Counter()
        self.tls: Counter[str] = Counter()
        self.flows: dict[tuple[str, str], _Flow] = {}


def investigate(
    blob: bytes,
    content: str,
    pipeline: Pipeline,
    file_name: str = "capture",
    *,
    fictional: bool = False,
) -> InvestigationReport:
    if len(blob) > MAX_CAPTURE_BYTES:
        raise ValueError("That capture is larger than 8 MB. Export a smaller file from the lab.")
    text = content.strip()
    if len(text) > 20000:
        raise ValueError("That message is too long. Submit 20,000 characters or fewer.")
    message = pipeline.analyze(text, "auto", remember=False) if text else None
    frames, file_format = _frames(blob)
    acc = _Acc()
    for link_type, payload in frames:
        if acc.packet_count >= MAX_PACKETS:
            acc.truncated = True
            break
        acc.packet_count += 1
        if _read_frame(link_type, payload, acc):
            acc.parsed_packets += 1
        else:
            acc.skipped_packets += 1
    capture = _capture_report(acc, file_format, _safe_name(file_name), fictional)
    return _line_up(capture, message, text)


def _safe_name(name: str) -> str:
    cleaned = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
    cleaned = "".join(char for char in cleaned if char.isprintable())
    return (cleaned or "capture")[:80]


def _capture_report(acc: _Acc, file_format: str, file_name: str, fictional: bool) -> CaptureReport:
    connections = [
        ConnectionRecord(
            source=source,
            destination=destination,
            packets=flow.packets,
            started=flow.started,
        )
        for (source, destination), flow in acc.flows.items()
    ]
    connections.sort(key=lambda item: (-int(item.started), -item.packets, item.destination))
    hidden = (
        len(acc.dns) > MAX_SHOWN
        or len(acc.http) > MAX_SHOWN
        or len(acc.tls) > MAX_SHOWN
        or len(connections) > MAX_SHOWN
    )
    return CaptureReport(
        file_format=file_format,
        file_name=file_name,
        packet_count=acc.packet_count,
        parsed_packets=acc.parsed_packets,
        skipped_packets=acc.skipped_packets,
        truncated=acc.truncated or hidden,
        dns_names=_top(acc.dns),
        http_hosts=_top(acc.http),
        tls_names=_top(acc.tls),
        connections=connections[:MAX_SHOWN],
        reads=list(READS),
        limitations=list(LIMITATIONS),
        fictional=fictional,
    )


def _top(counter: Counter[str]) -> list[NameCount]:
    ranked = sorted(counter.items(), key=lambda item: (-item[1], item[0]))
    return [NameCount(name=name, count=count) for name, count in ranked[:MAX_SHOWN]]


def _line_up(capture: CaptureReport, message: AnalysisResult | None, content: str) -> InvestigationReport:
    capture_names = [item.name for item in (*capture.dns_names, *capture.http_hosts, *capture.tls_names)]
    message_names = _names_from_submission(content) if content.strip() else []
    capture_keys = {key for key in (_key(name) for name in capture_names) if key}
    both: list[str] = []
    only_message: list[str] = []
    for name in message_names:
        key = _key(name)
        if key and key in capture_keys:
            both.append(name)
        else:
            only_message.append(name)
    matched = {_key(name) for name in both}
    only_capture: list[str] = []
    seen: set[str] = set()
    for name in capture_names:
        key = _key(name)
        if not key or key in matched or key in seen:
            continue
        seen.add(key)
        only_capture.append(name)
    note = "This capture was not saved. PhishLens read it in memory for this request and then discarded it."
    if message is not None:
        note += " The message was not saved either."
    return InvestigationReport(
        capture=capture,
        message=message,
        message_names=message_names,
        names_in_both=both,
        names_only_in_message=only_message,
        names_only_in_capture=only_capture[:MAX_SHOWN],
        summary=_summary(message, both, capture),
        stored=False,
        storage_note=note,
    )


def _names_from_submission(content: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        name = decode_host(value.strip().strip("[]"))
        if not name or name in seen:
            return
        seen.add(name)
        found.append(name)

    for url in extract_urls(content):
        if url.host:
            add(url.host)
    headers = parse_headers(content)
    for field in ("from", "reply-to", "return-path"):
        if field not in headers:
            continue
        _display, address = split_mailbox(headers[field])
        add(domain_of(address or headers[field]))
    return found


def _key(name: str) -> str:
    decoded = decode_host(name)
    if not decoded:
        return ""
    return registrable_domain(decoded) or decoded


def _summary(message: AnalysisResult | None, both: list[str], capture: CaptureReport) -> str:
    name_count = len({item.name for item in (*capture.dns_names, *capture.http_hosts, *capture.tls_names)})
    sentences = [
        "The capture is a record of packet headers and a few visible names. It does not decide whether a message is phishing.",
        (
            f"PhishLens read {capture.packet_count} packet{'s' if capture.packet_count != 1 else ''} "
            f"and listed {name_count} name{'s' if name_count != 1 else ''} and "
            f"{len(capture.connections)} TCP connection{'s' if len(capture.connections) != 1 else ''}."
        ),
    ]
    if message is None:
        sentences.append(
            "Paste the message beside the file if you want those names compared with the message. The comparison is still not proof."
        )
        return " ".join(sentences)
    sentences.append(
        f"The message assessment is {message.verdict_label}. That assessment comes only from the message checks."
    )
    if both:
        shown = ", ".join(both[:8])
        sentences.append(
            f"These names from the message also appear in the capture: {shown}. "
            "A shared name means the lab traffic mentioned that name. It does not prove the message caused the traffic."
        )
    else:
        sentences.append(
            "None of the names in the message appeared in this capture. "
            "That can happen when the file is from another moment, or when the traffic uses a different name. "
            "It does not mean the message is safe."
        )
    return " ".join(sentences)


def _frames(blob: bytes) -> tuple[list[tuple[int, bytes]], str]:
    if len(blob) >= 4 and blob[:4] == b"\x0a\x0d\x0d\x0a":
        return _pcapng_frames(blob), "pcapng"
    if len(blob) >= 24 and blob[:4] in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}:
        return _pcap_frames(blob), "pcap"
    raise ValueError("Choose a pcap or pcapng file. PhishLens cannot read other capture formats.")


def _pcap_frames(blob: bytes) -> list[tuple[int, bytes]]:
    endian = "<" if blob[:4] in {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"} else ">"
    link_type = struct.unpack_from(endian + "I", blob, 20)[0]
    frames: list[tuple[int, bytes]] = []
    offset = 24
    while offset + 16 <= len(blob) and len(frames) < MAX_PACKETS + 1:
        _ts_sec, _ts_frac, included, _original = struct.unpack_from(endian + "IIII", blob, offset)
        offset += 16
        if included > 1_000_000 or offset + included > len(blob):
            break
        frames.append((link_type, blob[offset : offset + included]))
        offset += included
    return frames


def _pcapng_frames(blob: bytes) -> list[tuple[int, bytes]]:
    frames: list[tuple[int, bytes]] = []
    offset = 0
    order = "little"
    interfaces: dict[int, int] = {}
    next_interface = 0
    while offset + 12 <= len(blob) and len(frames) < MAX_PACKETS + 1:
        if blob[offset : offset + 4] == b"\x0a\x0d\x0d\x0a" and offset + 12 <= len(blob):
            magic = blob[offset + 8 : offset + 12]
            if magic == b"\x4d\x3c\x2b\x1a":
                order = "little"
            elif magic == b"\x1a\x2b\x3c\x4d":
                order = "big"
            else:
                break
            interfaces = {}
            next_interface = 0
        block_type = int.from_bytes(blob[offset : offset + 4], order)
        total = int.from_bytes(blob[offset + 4 : offset + 8], order)
        if total < 12 or offset + total > len(blob):
            break
        body = blob[offset + 8 : offset + total - 4]
        if block_type == 0x00000001 and len(body) >= 2:
            interfaces[next_interface] = int.from_bytes(body[:2], order)
            next_interface += 1
        elif block_type == 0x00000006 and len(body) >= 20:
            interface_id = int.from_bytes(body[0:4], order)
            captured = int.from_bytes(body[12:16], order)
            if 0 <= captured <= len(body) - 20:
                frames.append((interfaces.get(interface_id, 1), body[20 : 20 + captured]))
        elif block_type == 0x00000003 and len(body) >= 4:
            packet_length = int.from_bytes(body[:4], order)
            packet = body[4 : 4 + packet_length]
            frames.append((interfaces.get(0, 1), packet))
        offset += total
    return frames


def _read_frame(link_type: int, payload: bytes, acc: _Acc) -> bool:
    if link_type == 1:
        return _ethernet(payload, acc)
    if link_type in {101, 228}:
        return _ip(payload, acc)
    if link_type == 0 and len(payload) >= 4:
        return _ip(payload[4:], acc)
    if link_type == 113 and len(payload) >= 16:
        ethertype = int.from_bytes(payload[14:16], "big")
        return _ethertype(ethertype, payload[16:], acc)
    return False


def _ethernet(payload: bytes, acc: _Acc) -> bool:
    if len(payload) < 14:
        return False
    ethertype = int.from_bytes(payload[12:14], "big")
    rest = payload[14:]
    while ethertype in {0x8100, 0x88A8} and len(rest) >= 4:
        ethertype = int.from_bytes(rest[2:4], "big")
        rest = rest[4:]
    return _ethertype(ethertype, rest, acc)


def _ethertype(ethertype: int, payload: bytes, acc: _Acc) -> bool:
    if ethertype == 0x0800:
        return _ipv4(payload, acc)
    if ethertype == 0x86DD:
        return _ipv6(payload, acc)
    return False


def _ip(payload: bytes, acc: _Acc) -> bool:
    if not payload:
        return False
    version = payload[0] >> 4
    if version == 4:
        return _ipv4(payload, acc)
    if version == 6:
        return _ipv6(payload, acc)
    return False


def _ipv4(payload: bytes, acc: _Acc) -> bool:
    if len(payload) < 20:
        return False
    header_length = (payload[0] & 0x0F) * 4
    if header_length < 20 or len(payload) < header_length:
        return False
    protocol = payload[9]
    source = socket.inet_ntoa(payload[12:16])
    destination = socket.inet_ntoa(payload[16:20])
    return _transport(protocol, source, destination, payload[header_length:], acc)


def _ipv6(payload: bytes, acc: _Acc) -> bool:
    if len(payload) < 40:
        return False
    next_header = payload[6]
    source = socket.inet_ntop(socket.AF_INET6, payload[8:24])
    destination = socket.inet_ntop(socket.AF_INET6, payload[24:40])
    rest = payload[40:]
    for _ in range(4):
        if next_header in {6, 17}:
            break
        if next_header in {0, 43, 60} and len(rest) >= 2:
            next_header = rest[0]
            rest = rest[8 + rest[1] * 8 :]
            continue
        if next_header == 44 and len(rest) >= 8:
            next_header = rest[0]
            rest = rest[8:]
            continue
        return False
    return _transport(next_header, source, destination, rest, acc)


def _transport(protocol: int, source: str, destination: str, payload: bytes, acc: _Acc) -> bool:
    if protocol == 6:
        return _tcp(source, destination, payload, acc)
    if protocol == 17:
        return _udp(source, destination, payload, acc)
    return False


def _tcp(source: str, destination: str, payload: bytes, acc: _Acc) -> bool:
    if len(payload) < 20:
        return False
    source_port, destination_port = struct.unpack_from("!HH", payload)
    offset = (payload[12] >> 4) * 4
    if offset < 20 or offset > len(payload):
        return False
    flags = payload[13]
    started = bool(flags & 0x02) and not bool(flags & 0x10)
    key = (f"{source}:{source_port}", f"{destination}:{destination_port}")
    flow = acc.flows.setdefault(key, _Flow())
    flow.packets += 1
    flow.started = flow.started or started
    _application(payload[offset:], acc)
    return True


def _udp(source: str, destination: str, payload: bytes, acc: _Acc) -> bool:
    if len(payload) < 8:
        return False
    source_port, destination_port, length, _checksum = struct.unpack_from("!HHHH", payload)
    body = payload[8 : 8 + max(0, length - 8)]
    if source_port == 53 or destination_port == 53:
        for name in _dns_questions(body):
            cleaned = _clean_name(name)
            if cleaned:
                acc.dns[cleaned] += 1
        return True
    return False


def _application(payload: bytes, acc: _Acc) -> None:
    host = _clean_name(_http_host(payload))
    if host:
        acc.http[host] += 1
    for name in _tls_server_names(payload):
        cleaned = _clean_name(name)
        if cleaned:
            acc.tls[cleaned] += 1


def _clean_name(name: str) -> str:
    cleaned = decode_host(name.strip().strip("."))
    if not cleaned or len(cleaned) > 253 or " " in cleaned:
        return ""
    return cleaned


def _http_host(payload: bytes) -> str:
    if not payload or payload[:1] not in {b"G", b"P", b"H", b"D", b"O", b"C", b"T"}:
        return ""
    header = payload[:4096].split(b"\r\n\r\n", 1)[0]
    first, _, rest = header.partition(b"\r\n")
    method = first.split(b" ", 1)[0]
    if method not in {b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT", b"TRACE"}:
        return ""
    for line in rest.split(b"\r\n"):
        if line.lower().startswith(b"host:"):
            value = line.split(b":", 1)[1].decode("ascii", "ignore").strip()
            if value.startswith("[") and "]" in value:
                return value[1 : value.index("]")]
            if value.count(":") == 1:
                return value.split(":", 1)[0]
            return value
    return ""


def _tls_server_names(payload: bytes) -> list[str]:
    if len(payload) < 5 or payload[0] != 22:
        return []
    record_length = int.from_bytes(payload[3:5], "big")
    record = payload[5 : 5 + record_length]
    if len(record) < 4 or record[0] != 1:
        return []
    hello_length = int.from_bytes(record[1:4], "big")
    body = record[4 : 4 + hello_length]
    if len(body) < 35:
        return []
    cursor = 34
    if cursor >= len(body):
        return []
    cursor += 1 + body[cursor]
    if cursor + 2 > len(body):
        return []
    suite_length = int.from_bytes(body[cursor : cursor + 2], "big")
    cursor += 2 + suite_length
    if cursor >= len(body):
        return []
    cursor += 1 + body[cursor]
    if cursor + 2 > len(body):
        return []
    extensions_length = int.from_bytes(body[cursor : cursor + 2], "big")
    cursor += 2
    end = min(len(body), cursor + extensions_length)
    names: list[str] = []
    while cursor + 4 <= end:
        extension_type = int.from_bytes(body[cursor : cursor + 2], "big")
        extension_length = int.from_bytes(body[cursor + 2 : cursor + 4], "big")
        cursor += 4
        chunk = body[cursor : cursor + extension_length]
        cursor += extension_length
        if extension_type != 0 or len(chunk) < 5:
            continue
        name_length = int.from_bytes(chunk[3:5], "big")
        name = chunk[5 : 5 + name_length].decode("ascii", "ignore").strip()
        if name:
            names.append(name)
    return names


def _dns_questions(payload: bytes) -> list[str]:
    if len(payload) < 12:
        return []
    question_count = int.from_bytes(payload[4:6], "big")
    offset = 12
    names: list[str] = []
    for _ in range(min(question_count, 8)):
        name, offset = _dns_name(payload, offset)
        if offset + 4 > len(payload):
            break
        offset += 4
        if name:
            names.append(name)
    return names


def _dns_name(payload: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    if depth > 10 or offset < 0 or offset >= len(payload):
        return "", offset
    labels: list[str] = []
    cursor = offset
    end = offset
    jumped = False
    for _ in range(32):
        if cursor >= len(payload):
            break
        length = payload[cursor]
        if length == 0:
            if not jumped:
                end = cursor + 1
            break
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(payload):
                break
            pointer = ((length & 0x3F) << 8) | payload[cursor + 1]
            if pointer >= len(payload):
                break
            if not jumped:
                end = cursor + 2
                jumped = True
            rest, _ignored = _dns_name(payload, pointer, depth + 1)
            if rest:
                labels.append(rest)
            break
        cursor += 1
        if cursor + length > len(payload):
            break
        label = payload[cursor : cursor + length].decode("ascii", "ignore")
        cursor += length
        if label:
            labels.append(label)
        if not jumped:
            end = cursor
    return ".".join(labels), end
