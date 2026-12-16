"""Anomalous text hunt: readable text in horrible zones is surfaced."""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules import story
from modules.capture import read_once


def _pcap(tmp_path, frames):
    path = tmp_path / "x.pcap"
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            fh.write(struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)))
            fh.write(frame)
    return str(path)


def _eth(ethertype, body):
    return bytes.fromhex("020000000002020000000001") + struct.pack(">H", ethertype) + body


def _ipv4(proto, body, src=(10, 0, 0, 1), dst=(10, 0, 0, 2)):
    header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0,
                         64, proto, 0, bytes(src), bytes(dst))
    return header + body


def _udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def test_flag_in_ntp_extension_is_surfaced(tmp_path):
    ntp = bytes(48) + b"\x00\x01\x00\x30" + b"FLAG{hidden_in_ntp_extension}"
    frames = [_eth(0x0800, _ipv4(17, _udp(51054, 123, ntp)))]
    text, findings, _d, _m = story.analyze_packets(read_once(_pcap(tmp_path, frames)).packets)
    assert "FLAG{hidden_in_ntp_extension}" in text
    assert any(f.pattern == "anomalous_text" for f in findings)


def test_text_in_unknown_ipv6_next_header_is_surfaced(tmp_path):
    payload = b"note: this sentence does not belong here at all"
    header = struct.pack(">IHBB16s16s", 0x60000000, len(payload), 253, 64,
                         bytes(15) + b"\x01", bytes(15) + b"\x02")
    frames = [_eth(0x86DD, header + payload)]
    text, findings, _d, _m = story.analyze_packets(read_once(_pcap(tmp_path, frames)).packets)
    assert "does not belong here" in text
    assert "IPv6" in text


def test_normal_http_text_is_not_anomalous(tmp_path):
    tcp = struct.pack(">HHIIHHHH", 12345, 80, 1, 0, 0x5018, 8192, 0, 0)
    frames = [_eth(0x0800, _ipv4(6, tcp + b"GET /index.html HTTP/1.1\r\nHost: example\r\n\r\n"))]
    text, findings, _d, _m = story.analyze_packets(read_once(_pcap(tmp_path, frames)).packets)
    assert not any(f.pattern == "anomalous_text" for f in findings)
