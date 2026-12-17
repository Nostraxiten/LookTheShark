"""Mega-capture readability caps: normal devices aggregate, danger never does."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules import extractable


def test_tshark_export_skips_absent_protocols(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        class R:
            returncode = 0
        return R()

    monkeypatch.setattr("subprocess.run", fake_run)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/tshark")
    buckets = {"tcp_port": {80: 10, 25: 2}, "udp_port": {53: 5}}
    extractable.collect_tshark("x.pcap", buckets)
    exported = [c[4].split(",")[0] for c in calls]
    assert exported == ["http", "imf"]


def test_tshark_export_all_without_buckets(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        class R:
            returncode = 0
        return R()

    monkeypatch.setattr("subprocess.run", fake_run)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/tshark")
    extractable.collect_tshark("x.pcap")
    assert len(calls) == 4
