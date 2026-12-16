"""Shared single read + tshark evidence fields + weak synthetic signals."""
import os
import shutil

import pytest
from scapy.all import Ether, IP, TCP, Raw, wrpcap

from modules.capture import read_once, tshark_packets
from modules.synthetic import assess_packets
from modules.story import analyze_packets


def _pcap(tmp_path):
    pkts = []
    for i in range(30):
        p = Ether(src="00:11:22:33:44:55", dst="00:aa:bb:cc:dd:ee") / \
            IP(src="10.0.0.2", dst="10.0.0.1", ttl=40 + (i % 7)) / \
            TCP(sport=40000 + i, dport=80, flags="PA", seq=1000 + i * 10) / \
            Raw(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
        p.time = 1700000000 + i * 0.001  # bursts: many 0-1 ms deltas
        pkts.append(p)
    path = tmp_path / "mini.pcap"
    wrpcap(str(path), pkts)
    return str(path)


def test_read_once_buckets_verify(tmp_path):
    shared = read_once(_pcap(tmp_path))
    assert len(shared.packets) == 30
    assert shared.verify() == {"packets": 30, "bucketed": 30, "ok": True}
    assert shared.buckets["protocol"]["tcp"] == 30


def test_shared_packets_feed_story_and_synthetic(tmp_path):
    shared = read_once(_pcap(tmp_path))
    text, findings, devices, mails = analyze_packets(shared.packets)
    assert "CAPTURE STORY" in text
    assessment = assess_packets(shared.packets)
    # Weak signals alone (bursts, routed TTLs, no background) must not
    # accuse a filtered real capture.
    assert assessment["suspect"] is False


@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark not installed")
def test_tshark_fields_packets(tmp_path):
    packets = tshark_packets(_pcap(tmp_path))
    assert len(packets) == 30
    assert packets[0].ip.src == "10.0.0.2"
    assert packets[0].tcp.dstport == "80"
    assert packets[0].highest_layer == "HTTP"
