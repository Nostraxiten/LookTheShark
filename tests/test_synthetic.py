"""Synthetic-capture heuristic: Wally must trigger, irregular noise must not."""
import os
import random

import pytest

from modules.synthetic import (AUTO_AUDIT_MIN_SIGNALS, assess_capture,
                               assess_packets, decision, format_notice)

WALLY = os.environ.get(
    "WALLY_PCAP",
    os.path.expanduser("~/workspace/user/files/donde_esta_wally.pcap"))


def _assessment(score, n_signals):
    return {
        "score": score,
        "level": "high",
        "suspect": score >= 35,
        "threshold": 35,
        "signals": [{"name": f"senal {i}", "weight": 10, "evidence": "x"}
                    for i in range(n_signals)],
        "note": "Heuristic, not proof.",
    }


def test_auto_audit_only_near_total_with_many_signals():
    assert decision(_assessment(100, 8)) == "auto"
    assert decision(_assessment(99, AUTO_AUDIT_MIN_SIGNALS)) == "auto"
    # High score from few heavy signals could be a heuristic failure: ask.
    assert decision(_assessment(100, 2)) == "ask"
    assert decision(_assessment(99, AUTO_AUDIT_MIN_SIGNALS - 1)) == "ask"
    # The 35-98 band keeps asking however many signals coincide.
    assert decision(_assessment(98, 9)) == "ask"
    assert decision(_assessment(35, 3)) == "ask"
    assert decision(_assessment(10, 1)) == "proceed"


def test_check_synthetic_auto_never_asks(monkeypatch):
    """Wally-like assessment: interactive mode must not prompt."""
    import lookingtheshark

    def boom(*args, **kwargs):
        raise AssertionError("Confirm.ask must not be called on auto audit")

    monkeypatch.setattr(lookingtheshark.Confirm, "ask", boom)
    monkeypatch.setattr(lookingtheshark.modules.synthetic, "assess_capture",
                        lambda path: _assessment(100, 8))
    monkeypatch.setattr(lookingtheshark.sys.stdin, "isatty", lambda: True)

    class FakeConsole:
        is_terminal = True

        def print(self, *args, **kwargs):
            pass

    config = {}
    assert lookingtheshark.check_synthetic(
        "wally.pcap", config, FakeConsole()) is True
    assert "automatically" in config["synthetic_notice"]


def test_check_synthetic_few_signals_still_asks(monkeypatch):
    """Score 100 from 2 signals: interactive mode still asks, no = stop."""
    import lookingtheshark

    asked = []
    monkeypatch.setattr(lookingtheshark.Confirm, "ask",
                        lambda *a, **k: asked.append(True) or False)
    monkeypatch.setattr(lookingtheshark.modules.synthetic, "assess_capture",
                        lambda path: _assessment(100, 2))
    monkeypatch.setattr(lookingtheshark.sys.stdin, "isatty", lambda: True)

    class FakeConsole:
        is_terminal = True

        def print(self, *args, **kwargs):
            pass

    assert lookingtheshark.check_synthetic(
        "dudoso.pcap", {}, FakeConsole()) is False
    assert asked == [True]


@pytest.mark.skipif(not os.path.isfile(WALLY), reason="Wally pcap not present")
def test_wally_looks_synthetic():
    assessment = assess_capture(WALLY)
    assert assessment["suspect"] is True
    assert assessment["score"] >= assessment["threshold"]
    # Wally is 100/100 with many independent signals: automatic audit.
    assert assessment["score"] >= 99
    assert assessment["signal_count"] >= AUTO_AUDIT_MIN_SIGNALS
    assert assessment["auto_audit"] is True
    assert decision(assessment) == "auto"
    names = " ".join(s["name"] for s in assessment["signals"])
    assert "TEST-NET" in names
    assert "Laboratory" in names
    assert "sequence numbers" in names
    notice = format_notice(assessment)
    assert "POSSIBLY SYNTHETIC CAPTURE" in notice
    assert "not proof" in notice


def test_irregular_capture_not_accused():
    """Varied timing/TTL/windows, real-looking names, background diversity."""
    from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, Raw, IPv6

    rng = random.Random(42)
    packets = []
    when = 1700000000.123456
    macs = ["3c:52:82:11:22:33", "00:50:56:aa:bb:cc", "d4:be:d9:01:02:03",
            "54:e1:ad:44:55:66", "00:1b:0d:77:88:99", "f8:bc:12:10:20:30"]
    domains = ["www.google.com.", "api.github.com.", "news.bbc.co.uk.",
               "update.microsoft.com.", "en.wikipedia.org."]
    for i in range(900):
        when += rng.uniform(0.0001, 0.09)
        mac = rng.choice(macs)
        src = f"192.168.1.{rng.randint(2, 60)}"
        dst = f"{rng.randint(1, 180)}.{rng.randint(0, 250)}." \
              f"{rng.randint(0, 250)}.{rng.randint(1, 250)}"
        ttl = rng.choice([64, 63, 128, 127, 255, 52, 117])
        kind = i % 6
        if kind == 0:
            pkt = (Ether(src=mac) / IP(src=src, dst="8.8.8.8", ttl=ttl)
                   / UDP(sport=rng.randint(1024, 65000), dport=53)
                   / DNS(rd=1, qd=DNSQR(qname=rng.choice(domains))))
        elif kind == 1:
            pkt = (Ether(src=mac, type=0x86DD)
                   / IPv6(src="fe80::1", dst="ff02::1"))
        elif kind == 2:
            pkt = (Ether(src=mac) / IP(src=src, dst=dst, ttl=ttl, proto=1)
                   / Raw(load=b"\x08\x00" + bytes(rng.randrange(256) for _ in range(30))))
        else:
            flags = "S" if kind == 3 else "PA"
            pkt = (Ether(src=mac) / IP(src=src, dst=dst, ttl=ttl)
                   / TCP(sport=rng.randint(1024, 65000), dport=rng.choice([443, 80, 22]),
                         flags=flags, seq=rng.randint(0, 2**32 - 1),
                         window=rng.choice([64240, 65535, 29200, 14600, 8192, 501]))
                   / (Raw(load=b"data" * rng.randint(1, 40)) if flags == "PA" else b""))
        pkt.time = when
        packets.append(pkt)

    assessment = assess_packets(packets)
    assert assessment["suspect"] is False, format_notice(assessment)
    assert assessment["score"] < assessment["threshold"]
