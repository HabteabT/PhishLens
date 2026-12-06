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
