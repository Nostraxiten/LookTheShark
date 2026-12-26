"""Unit tests for the upgraded offline reputation module."""

import io
from rich.console import Console

from modules.frames import Frame
from modules.reputation_offline import (
    _parse_feed_line,
    analyze_frames_reputation,
    load_feeds,
    run,
)
from ui.theme import SHARK_THEME


class _Layer:
    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)


class _Pkt:
    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)


def test_parse_feed_formats():
    assert _parse_feed_line("203.0.113.10") == ("ip", "203.0.113.10", "")
    assert _parse_feed_line("198.51.100.0/24 ; SBL12345") == ("cidr", "198.51.100.0/24", "SBL12345")
    assert _parse_feed_line("192.0.2.5#4#2#Scanning Host") == ("ip", "192.0.2.5", "4#2#Scanning Host")
    assert _parse_feed_line("0.0.0.0 evil.example.com") == ("domain", "evil.example.com", "")
    assert _parse_feed_line("hxxp://sub[.]bad[.]org:8080/payload") == ("domain", "sub.bad.org", "")
    assert _parse_feed_line("# comment line") == (None, None, "")


def test_load_match_cidr_subdomain_csv_and_hosts(tmp_path):
    (tmp_path / "spamhaus.txt").write_text("198.51.100.0/24 ; SBL999\n192.168.1.100 # lab host\n", encoding="utf-8")
    (tmp_path / "hosts.txt").write_text("0.0.0.0 malware.example\n", encoding="utf-8")
    (tmp_path / "urlhaus.csv").write_text("id,url,status\n1,http://phish.example/login,online\n", encoding="utf-8")

    feeds = load_feeds(str(tmp_path), force_reload=True)
    assert len(feeds["cidrs"]) == 1
    assert "192.168.1.100" in feeds["ips"]
    assert "malware.example" in feeds["domains"]
    assert "phish.example" in feeds["domains"]

    pkts = [
        _Pkt(
            ip=_Layer(src="10.0.0.5", dst="198.51.100.42"),
            dns=_Layer(qry_name="c2.malware.example", a="192.168.1.100"),
            http=_Layer(host="phish.example:8080"),
        ),
    ]
    buf = io.StringIO()
    con = Console(file=buf, width=120, theme=SHARK_THEME, force_terminal=False, no_color=True)
    findings = run(pkts, {"reputation_feeds_dir": str(tmp_path), "reputation_force_reload": True}, con)
    titles = " | ".join(f.title for f in findings)
    assert "198.51.100.42 (in 198.51.100.0/24)" in titles
    assert "192.168.1.100" in titles
    assert "c2.malware.example (sub of malware.example)" in titles
    assert "phish.example" in titles
    # Source attribution and peer context appear in output
    out = buf.getvalue()
    assert "spamhaus.txt" in out
    assert "hosts.txt" in out
    assert "10.0.0.5" in out


def test_analyze_frames_reputation(tmp_path):
    (tmp_path / "local.txt").write_text("bad-c2.example\n203.0.113.77\n", encoding="utf-8")
    fr = Frame()
    fr.ip_src = "10.0.0.9"
    fr.ip_dst = "203.0.113.77"
    fr.dns_qname = "beacon.bad-c2.example"
    findings = analyze_frames_reputation([fr], {"reputation_feeds_dir": str(tmp_path), "reputation_force_reload": True})
    assert len(findings) == 2
    assert {f.pattern for f in findings} == {"malicious_ip", "malicious_domain"}
