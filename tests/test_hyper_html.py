"""Hyper HTML is opt-in; normal HTML opens only critical/high."""
import re

from modules import Finding, reset_raw_findings
from modules.frames import Frame
from modules.report_builder import build_reports, numbered_report_base


def _finding(severity="high", title="Repeated <script>alert(1)</script>",
             evidence="10.0.0.5 <img src=x onerror=alert(1)>"):
    return Finding(
        title=title, description="desc <b>raw</b>", severity=severity,
        confidence="high", module="creds", evidence=evidence,
        mitre_id="T1040", mitre_name="Network Sniffing",
        pattern="cleartext_credentials", timestamp="2026-12-25T20:00:00",
        interpretation="attack | signal | legit", count=1,
        devices="10.0.0.5", recommendation="fix it")


def _packet(when=1000):
    fr = Frame()
    fr.time = when
    fr.eth_src, fr.eth_dst, fr.eth_type = (
        "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", 0x0800)
    fr.ip_src, fr.ip_dst, fr.ip_proto = "10.0.0.5", "10.0.0.9", 17
    fr.udp_sport, fr.udp_dport = 40000, 514
    fr.payload = b"<13>same log line <script>alert(2)</script>"
    fr.payload_len = len(fr.payload)
    return fr


class _Shared:
    pass


def _config(tmp_path, **overrides):
    shared = _Shared()
    shared.packets = [_packet(1000), _packet(1001)]
    config = {
        "format": "html",
        "output_base": str(tmp_path / "report"),
        "full_report": False,
        "shared_capture": shared,
        "story_text": "short story",
        "story_full_text": "FULL STORY <script>alert(3)</script>\nline two",
        "synthetic_notice": "SYNTHETIC <b>notice</b>",
        "findings_raw": [_finding(), _finding(), _finding("medium")],
        "extractable_files": [{
            "index": 1, "name": "evil<script>.txt", "size": 4,
            "data": b"data", "source": "HTTP", "category": "text",
            "sha256": "abc123", "src_ip": "10.0.0.5",
            "dst_ip": "10.0.0.9", "src_mac": "aa:bb:cc:dd:ee:01",
        }],
    }
    config.update(overrides)
    return config


_CAPTURE = {"name": "test<script>.pcap", "packets": 2, "duration": "0:01",
            "path": "test.pcap", "synthetic_assessment": {"score": 12},
            "api_token": "must-not-leak"}


def test_default_no_hyper_and_normal_html_hooks(tmp_path):
    reset_raw_findings()
    config = _config(tmp_path)
    findings = [_finding("critical"), _finding("high"),
                _finding("medium"), _finding("low")]
    build_reports(findings, config, dict(_CAPTURE))
    assert not list(tmp_path.glob("*-hyper.html"))
    assert "hyper_html_path" not in config
    html = (tmp_path / "report-001.html").read_text(encoding="utf-8")
    cards = re.findall(
        r'<details class="alert-card sev-(\w+)"[^>]*?( open)?>', html)
    assert cards == [("critical", " open"), ("high", " open"),
                     ("medium", ""), ("low", "")]
    assert 'id="alerts-empty"' in html
    assert "No alerts match the current filter." in html
    assert 'class="filter-btn copy-btn"' in html
    assert "data-copy-target=\"evidence-" in html
    assert "beforeprint" in html
    assert ".toolbar, .copy-btn { display: none !important; }" in html
    assert 'href="#alert-1"' in html
    assert html.count(">Count<") == 1
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_hyper_html_config_raw_story_files_packets_escaped(tmp_path):
    reset_raw_findings()
    config = _config(tmp_path, hyper_html=True)
    build_reports([_finding()], config, dict(_CAPTURE))
    hyper = (tmp_path / "report-001-hyper.html").read_text(encoding="utf-8")
    assert config["hyper_html_path"].endswith("report-001-hyper.html")
    # Raw repeats before aggregation, every field present.
    assert hyper.count("Repeated &lt;script&gt;alert(1)&lt;/script&gt;") >= 3
    assert "All findings before aggregation (3)" in hyper
    for field in ("mitre_id", "pattern", "interpretation", "devices",
                  "recommendation", "timestamp", "confidence"):
        assert f"<th>{field}</th>" in hyper
    assert "FULL STORY &lt;script&gt;alert(3)&lt;/script&gt;" in hyper
    assert "SYNTHETIC &lt;b&gt;notice&lt;/b&gt;" in hyper
    assert "evil&lt;script&gt;.txt" in hyper
    assert "abc123" in hyper
    assert hyper.count('class="packet-line searchable"') == 2
    assert "same log line" in hyper
    assert 'id="hyper-search"' in hyper
    assert 'id="hyper-empty"' in hyper
    assert 'href="#packets"' in hyper
    assert "Copy evidence" in hyper
    assert "beforeprint" in hyper
    assert "<script>alert" not in hyper
    assert "must-not-leak" not in hyper


def test_hyper_format_token_without_normal_html(tmp_path):
    reset_raw_findings()
    config = _config(tmp_path, format="hyper")
    build_reports([_finding()], config, dict(_CAPTURE))
    assert (tmp_path / "report-001-hyper.html").exists()
    assert not (tmp_path / "report-001.html").exists()


def test_numbered_base_considers_hyper(tmp_path):
    folder = tmp_path / "reports" / "wally"
    folder.mkdir(parents=True)
    (folder / "wally-007-hyper.html").write_text("old", encoding="utf-8")
    config = {"reports_dir": str(tmp_path / "reports")}
    base = numbered_report_base(config, {"name": "wally.pcap"})
    assert base.endswith("wally-008")
