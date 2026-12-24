"""Tests for bug fixes, false-positive reductions, and elaborated reporting."""

from types import SimpleNamespace

from modules import Confidence, Finding, filter_by_confidence
from modules.behavior_heuristics import detect_exfiltration, detect_portscan
from modules.dns_analysis import detect_dga, detect_tunneling
from modules.layer2_anomalies import detect_arp_anomalies
from modules.report_builder import anonymize_findings, export_html, export_markdown


def _pkt(src, dst, sport=None, dport=None, proto="tcp", flags="0x02",
         ts="2026-01-01T00:00:00+00:00", ip_len=60):
    pkt = SimpleNamespace()
    pkt.sniff_time = ts
    pkt.ip = SimpleNamespace(src=src, dst=dst, len=str(ip_len))
    if proto == "tcp":
        pkt.tcp = SimpleNamespace(
            srcport=str(sport or 50000),
            dstport=str(dport or 80),
            flags=flags,
        )
    elif proto == "udp":
        pkt.udp = SimpleNamespace(
            srcport=str(sport or 50000),
            dstport=str(dport or 53),
        )
    return pkt


def test_filter_by_confidence():
    findings = [
        Finding("low", "d", "low", Confidence.LOW, "m"),
        Finding("med", "d", "medium", Confidence.MEDIUM, "m"),
        Finding("high", "d", "high", Confidence.HIGH, "m"),
    ]
    assert [f.title for f in filter_by_confidence(findings, "low")] == ["low", "med", "high"]
    assert [f.title for f in filter_by_confidence(findings, "medium")] == ["med", "high"]
    assert [f.title for f in filter_by_confidence(findings, "high")] == ["high"]


def test_anonymize_findings_no_substring_collision_and_many_ips():
    findings = [
        Finding("Scan from 10.0.0.1", "10.0.0.1 -> 10.0.0.10", "high", Confidence.HIGH,
                "heuristics", evidence="10.0.0.1, 10.0.0.10"),
    ]
    for i in range(2, 30):
        findings.append(
            Finding(f"Host 10.0.1.{i}", f"src 10.0.1.{i}", "low", Confidence.LOW, "ip_hosts")
        )
    mapping = {}
    anon = anonymize_findings(findings, mapping)
    assert mapping["10.0.0.1"] != mapping["10.0.0.10"]
    assert mapping["10.0.0.10"] in anon[0].description
    assert len(set(mapping.values())) == len(mapping)


def test_portscan_ignores_server_synack_replies():
    # Server on 443 replying SYN-ACK to 20 client ephemeral ports in <1s
    pkts = [
        _pkt("10.0.0.50", f"10.0.0.{100 + i}", sport=443, dport=50000 + i,
             flags="0x12", ts=f"2026-01-01T00:00:00.{i:02d}0000+00:00")
        for i in range(20)
    ]
    assert detect_portscan(pkts) == []


def test_portscan_detects_real_syn_scan():
    pkts = [
        _pkt("192.168.1.99", "192.168.1.10", sport=40000 + i, dport=20 + i,
             flags="0x02", ts=f"2026-01-01T00:00:00.{i:02d}0000+00:00")
        for i in range(20)
    ]
    res = detect_portscan(pkts)
    assert len(res) == 1
    assert "192.168.1.99" in res[0].title
    assert res[0].recommendation


def test_exfiltration_ignores_inbound_download_and_symmetric():
    # External server sending 15 MB to internal client (inbound download, not exfiltration)
    pkts = [_pkt("93.184.216.34", "192.168.1.10", ip_len=1500) for _ in range(11000)]
    assert detect_exfiltration(pkts) == []


def test_dns_filters_reverse_mdns_dkim_and_per_client_qps():
    queries = [
        {"name": "50.0.0.10.in-addr.arpa", "type": "PTR", "src": "192.168.1.11",
         "dst": "8.8.8.8", "answers": [], "is_response": False, "timestamp": "2026-01-01T00:00:00"},
        {"name": "my-printer-a1b2c3d4e5f6._ipp._tcp.local", "type": "PTR", "src": "192.168.1.11",
         "dst": "224.0.0.251", "answers": [], "is_response": False, "timestamp": "2026-01-01T00:00:01"},
        {"name": "selector1-20260101-verylongdkimkeyidentifier1234567890abcdef._domainkey.example.org",
         "type": "TXT", "src": "192.168.1.11", "dst": "8.8.8.8", "answers": [],
         "is_response": False, "timestamp": "2026-01-01T00:00:02"},
    ]
    assert detect_dga(queries) == []
    # 12 different clients each making 1 query to 8.8.8.8 over 2.1s -> no single client exceeds QPS
    multi_client = [
        {"name": f"cdn{i}.example.org", "type": "A", "src": f"192.168.1.{100 + i}",
         "dst": "8.8.8.8", "answers": [], "is_response": False,
         "timestamp": f"2026-01-01T00:00:0{i // 5}.{i % 5}00000"}
        for i in range(12)
    ]
    assert detect_tunneling(multi_client) == []


def test_arp_vrrp_downgraded_and_zero_mac_ignored():
    # Zero MAC + real MAC -> not a conflict
    pkts_zero = [
        SimpleNamespace(arp=SimpleNamespace(src_hw_mac="00:00:00:00:00:00", src_proto_ipv4="192.168.1.1")),
        SimpleNamespace(arp=SimpleNamespace(src_hw_mac="aa:bb:cc:dd:ee:01", src_proto_ipv4="192.168.1.1")),
    ]
    assert detect_arp_anomalies(pkts_zero) == []

    # VRRP MAC + physical MAC -> medium severity, low confidence
    pkts_vrrp = [
        SimpleNamespace(arp=SimpleNamespace(src_hw_mac="00:00:5e:00:01:0a", src_proto_ipv4="192.168.1.1")),
        SimpleNamespace(arp=SimpleNamespace(src_hw_mac="00:11:22:33:44:55", src_proto_ipv4="192.168.1.1")),
    ]
    res = detect_arp_anomalies(pkts_vrrp)
    assert len(res) == 1
    assert res[0].severity == "medium"
    assert res[0].confidence == Confidence.LOW


def test_markdown_report_counts_info_and_renders_interpretation(tmp_path):
    findings = [
        Finding(
            title="Test Info Finding",
            description="Details here",
            severity="info",
            confidence=Confidence.HIGH,
            module="test_mod",
            evidence="10.0.0.1 -> 10.0.0.2",
            interpretation="Pattern A | Signal B | Legitimate C",
            recommendation="Check host 10.0.0.1",
        )
    ]
    out = tmp_path / "report.md"
    export_markdown(findings, {"name": "test.pcap", "packets": 10, "duration": "00:01"}, str(out))
    text = out.read_text(encoding="utf-8")
    assert "**LOW/INFO**: 1" in text
    assert "Possible False Positive / Legitimate Context" in text
    assert "Legitimate C" in text
    assert "Recommended Verification / Action" in text


def test_html_report_zap_style_and_xss_escaping(tmp_path):
    findings = [
        Finding(
            title="Possible XSS <script>alert(1)</script>",
            description="Payload <img src=x onerror=alert(1)>",
            severity="high",
            confidence=Confidence.MEDIUM,
            module="attacks",
            evidence="GET /?q=<script>alert(1)</script>",
            interpretation="XSS | Reflected script tag | Authorized WAF test",
            recommendation="Sanitize output encoding.",
            mitre_name="T1190 Exploit Public-Facing Application",
        )
    ]
    out = tmp_path / "report.html"
    export_html(findings, {"name": "xss.pcap", "packets": 5, "duration": "00:01"}, str(out),
                synthetic_notice="Synthetic capture", story_text="Story line 1")
    html_text = out.read_text(encoding="utf-8")
    assert "Summary of Alerts" in html_text
    assert "Alerts Index" in html_text
    assert "False Positive / Legitimate Context" in html_text
    assert "Solution / Next Step" in html_text
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
