"""Build small fictional captures for the lab sample and the tests.

These packets use documentation names and the TEST-NET address range.
They are not a recording of anyone's network.
"""

from __future__ import annotations

import socket
import struct


def ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return b"\x00" * 12 + struct.pack("!H", ethertype) + payload


def ipv4(source: str, destination: str, protocol: int, payload: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        0,
        0,
        64,
        protocol,
        0,
        socket.inet_aton(source),
        socket.inet_aton(destination),
    )
    return header + payload


def udp(source_port: int, destination_port: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    return struct.pack("!HHHH", source_port, destination_port, length, 0) + payload


def tcp(
    source_port: int,
    destination_port: int,
    payload: bytes,
    *,
    syn: bool = False,
) -> bytes:
    flags = 0x02 if syn else 0x18
    offset_and_flags = (5 << 12) | flags
    return (
        struct.pack(
            "!HHIIHHHH",
            source_port,
            destination_port,
            1,
            0,
            offset_and_flags,
            65535,
            0,
            0,
        )
        + payload
    )


def dns_query(name: str) -> bytes:
    labels = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.split(".") if label
    )
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)


def tls_client_hello(server_name: str) -> bytes:
    host = server_name.encode("ascii")
    extension_data = struct.pack("!HBH", len(host) + 3, 0, len(host)) + host
    extension = struct.pack("!HH", 0, len(extension_data)) + extension_data
    hello = (
        struct.pack("!H", 0x0303)
        + b"\x11" * 32
        + b"\x00"
        + struct.pack("!HH", 2, 0x002F)
        + b"\x01\x00"
        + struct.pack("!H", len(extension))
        + extension
    )
    handshake = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return b"\x16" + struct.pack("!HH", 0x0301, len(handshake)) + handshake


def pcap_bytes(frames: list[bytes]) -> bytes:
    output = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for frame in frames:
        output += struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame
    return output


def pcapng_bytes(frames: list[bytes]) -> bytes:
    def block(block_type: int, body: bytes) -> bytes:
        padded = body + b"\x00" * ((4 - len(body) % 4) % 4)
        total = 12 + len(padded)
        return struct.pack("<II", block_type, total) + padded + struct.pack("<I", total)

    section = struct.pack("<IHHQ", 0x1A2B3C4D, 1, 0, 0xFFFFFFFFFFFFFFFF)
    interface = struct.pack("<HHI", 1, 0, 65535)
    output = block(0x0A0D0D0A, section) + block(0x00000001, interface)
    for frame in frames:
        body = struct.pack("<IIIII", 0, 0, 0, len(frame), len(frame)) + frame
        output += block(0x00000006, body)
    return output


def fictional_frames() -> list[bytes]:
    dns_server = ipv4("192.0.2.10", "192.0.2.53", 17, udp(53000, 53, dns_query("paypa1-secure-login.example")))
    other_dns = ipv4("192.0.2.10", "192.0.2.53", 17, udp(53001, 53, dns_query("study-group.example")))
    syn = ipv4("192.0.2.10", "203.0.113.10", 6, tcp(51515, 443, b"", syn=True))
    hello = ipv4(
        "192.0.2.10",
        "203.0.113.10",
        6,
        tcp(51515, 443, tls_client_hello("paypa1-secure-login.example")),
    )
    return [ethernet(frame) for frame in (dns_server, other_dns, syn, hello)]


def fictional_capture() -> bytes:
    return pcap_bytes(fictional_frames())
