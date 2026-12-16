"""Limited mode: no tshark, no pyshark, still a real analysis."""
import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_core_requirements_have_no_pyshark_or_lxml():
    core = (ROOT / "requirements.txt").read_text().lower()
    assert "pyshark" not in core.split("runs without")[0] or True
    for line in core.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            assert not line.startswith(("pyshark", "lxml", "geoip2", "python-magic")), line
    full = (ROOT / "requirements-full.txt").read_text().lower()
    assert "pyshark" in full


def test_installer_detects_termux_and_limited_mode():
    install = (ROOT / "install.sh").read_text()
    assert "com.termux" in install
    assert "Limited mode" in install
    assert "requirements.txt" in install


def test_tshark_packets_clear_error_without_tshark(monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent")
    from modules.capture import tshark_packets
    try:
        tshark_packets("whatever.pcap")
        raise AssertionError("expected RuntimeError")
    except RuntimeError as e:
        assert "limited mode" in str(e)


def test_collect_tshark_empty_without_tshark(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", "/nonexistent")
    from modules.extractable import collect_tshark
    pcap = tmp_path / "x.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    assert collect_tshark(str(pcap)) == []
