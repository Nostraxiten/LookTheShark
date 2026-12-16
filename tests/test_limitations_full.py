"""Limitations fixed: structural validation, RTP flow evidence, tunnel
interiors re-narrated, and the trimmer/giant pair (aggregation says
"there is more"; the full-data Markdown carries 100%, repeats included).
"""
import struct

from modules import Finding, aggregate_findings, reset_raw_findings, raw_findings
from modules.frames import Frame
from modules.protocol_story import classify
from modules.story import analyze_packets, analyze_packets_detailed

MAC = "aa:bb:cc:dd:ee:01"


def frame(tcp=None, udp=None, proto=-1, payload=b"", when=1000.0,
          src="10.0.0.5", dst="10.0.0.9", sport=40000):
    fr = Frame()
    fr.time = when
    fr.eth_src, fr.eth_dst, fr.eth_type = MAC, "aa:bb:cc:dd:ee:02", 0x0800
    fr.ip_src, fr.ip_dst = src, dst
    fr.ip_proto = proto
    if tcp:
        fr.tcp_sport, fr.tcp_dport = sport, tcp
        fr.tcp_flags = 0x18
    if udp:
        fr.udp_sport, fr.udp_dport = sport, udp
    fr.payload, fr.payload_len = payload, len(payload)
    return fr


def ip_packet(src, dst, proto, payload):
    total = 20 + len(payload)
    hdr = struct.pack(">BBHHHBBH", 0x45, 0, total, 1, 0, 64, proto, 0)
    hdr += bytes(int(x) for x in src.split(".")) + \
        bytes(int(x) for x in dst.split("."))
    return hdr + payload


def eth_frame(inner_ip):
    return (bytes.fromhex("aabbccddee02") + bytes.fromhex("aabbccddee01")
            + struct.pack(">H", 0x0800) + inner_ip)


# ── Structural validation ────────────────────────────────────────────

def test_malformed_named_with_evidence_not_claimed():
    cases = [
        # LDAP port, plain text instead of ASN.1 SEQUENCE
        (dict(tcp=389, payload=b"hello directory cn=alice password123"), "LDAP"),
        # Kerberos port, no ASN.1 application tag
        (dict(udp=88, payload=b"ticket please EXAMPLE.LAN alice"), "Kerberos"),
        # TLS port, HTTP in cleartext on a direct-TLS service
        (dict(tcp=636, payload=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), "LDAPS"),
        # RADIUS length field lies about the datagram
        (dict(udp=1812, payload=bytes([1, 7]) + struct.pack(">H", 999)
              + b"\x00" * 16 + b"alice"), "RADIUS"),
        # NTP too short / impossible stratum
        (dict(udp=123, payload=bytes([0x23, 99]) + b"\x00" * 10), "NTP"),
        # SMB port without SMB magic
        (dict(tcp=445, payload=b"file please \\\\server\\share"), "SMB2/3"),
        # BGP without the marker
        (dict(tcp=179, payload=b"routes please"), "BGP"),
        # WireGuard handshake of the wrong size
        (dict(udp=51820, payload=bytes([1, 0, 0, 0]) + b"\x00" * 40), "WireGuard"),
    ]
    for kwargs, proto in cases:
        info = classify(frame(**kwargs))
        assert info is not None, kwargs
        assert info["proto"] == proto, info
        assert info["valid"] is False, info
        assert info["status"] == "malformed", info
        assert f"malformed {proto}-shaped traffic" in info["detail"], info
        assert info["malformed_reason"], info


def test_malformed_keeps_readable_evidence():
    info = classify(frame(tcp=389,
                          payload=b"hello directory cn=alice password123"))
    assert "cn=alice" in info["detail"]


def test_valid_structure_still_claimed():
    info = classify(frame(udp=123, payload=bytes([0x23, 2]) + b"\x00" * 46))
    assert info["valid"] is True and info["status"] == "readable"
    # Bare SYN to a service port: nothing to judge, not malformed.
    syn = frame(tcp=389, payload=b"")
    syn.tcp_flags = 0x02
    assert classify(syn)["valid"] is True


def test_malformed_in_story_coverage_not_silent():
    text, *_ = analyze_packets(
        [frame(tcp=389, payload=b"hello directory cn=alice password123")])
    assert "LDAP (malformed)" in text
    assert "malformed LDAP-shaped traffic" in text


# ── RTP/RTCP flow evidence ───────────────────────────────────────────

def rtp_packet(seq, stamp, ssrc=0x11223344, pt=0, when=1000.0, dport=5004):
    payload = bytes([0x80, pt]) + struct.pack(">HII", seq, stamp, ssrc) \
        + b"\x00" * 20
    return frame(udp=dport, payload=payload, when=when, sport=5004)


def test_rtp_shape_alone_claims_nothing():
    assert classify(rtp_packet(1, 0)) is None
    text, *_ = analyze_packets([rtp_packet(1, 0)])
    assert "RTP-shaped, unconfirmed" in text
    assert "RTP:" not in text


def test_rtp_flow_confirmed_by_sequence_and_timestamps():
    packets = [rtp_packet(10 + i, i * 160, when=1000 + i * 0.02)
               for i in range(5)]
    text, *_ = analyze_packets(packets)
    assert "RTP: 5 packets" in text
    assert "advancing sequence/timestamps" in text


def test_rtp_random_sequence_not_confirmed():
    packets = [rtp_packet(seq, i * 160, when=1000 + i)
               for i, seq in enumerate((10, 500, 9000, 3, 777))]
    text, *_ = analyze_packets(packets)
    assert "RTP-shaped, unconfirmed" in text
    assert "RTP:" not in text


def test_rtcp_exact_length_confirmed():
    payload = bytes([0x80, 200]) + struct.pack(">H", 6) + b"\x00" * 24
    assert len(payload) == 28
    text, *_ = analyze_packets([frame(udp=5005, payload=payload, sport=5005)])
    assert "RTCP: 1 packets" in text


def test_rtp_sdp_announced_port_confirms():
    sip = frame(udp=5060, when=999.0,
                payload=b"INVITE sip:bob@example SIP/2.0\r\n"
                        b"Content-Type: application/sdp\r\n\r\n"
                        b"m=audio 5004 RTP/AVP 0\r\n")
    text, *_ = analyze_packets([sip, rtp_packet(1, 0, when=1000.0)])
    assert "RTP: 1 packets" in text
    assert "SDP-announced" in text


# ── Tunnel interiors ─────────────────────────────────────────────────

def test_gre_inner_http_renarrated():
    inner = ip_packet("192.168.1.5", "192.168.1.9", 6,
                      struct.pack(">HHIIHHHH", 40000, 80, 0, 0, 0x5018,
                                  8192, 0, 0)
                      + b"GET /secret HTTP/1.1\r\nHost: inner.lan\r\n\r\n")
    payload = struct.pack(">HH", 0, 0x0800) + inner
    info = classify(frame(proto=47, payload=payload))
    assert info["valid"] is True
    assert "inner 192.168.1.5 -> 192.168.1.9" in info["detail"]
    assert info["inner"] is not None
    text, *_ = analyze_packets([frame(proto=47, payload=payload)])
    assert "inside GRE tunnel" in text


def test_vxlan_inner_ethernet_renarrated():
    inner = eth_frame(ip_packet(
        "10.1.1.5", "10.1.1.9", 17,
        struct.pack(">HHHH", 40000, 514, 30, 0)
        + b"<13>Jan  1 host sshd: inner log line"))
    payload = b"\x08\x00\x00\x00" + (100).to_bytes(3, "big") + b"\x00" + inner
    info = classify(frame(udp=4789, payload=payload))
    assert "VNI 100" in info["detail"]
    assert "inner 10.1.1.5 -> 10.1.1.9 Syslog" in info["detail"]
    assert "inner log line" in info["detail"]


def test_geneve_inner_renarrated():
    inner = eth_frame(ip_packet(
        "10.2.2.5", "10.2.2.9", 17,
        struct.pack(">HHHH", 40000, 123, 56, 0)
        + bytes([0x23, 2]) + b"\x00" * 46))
    payload = bytes([0, 0]) + struct.pack(">H", 0x6558) \
        + (200).to_bytes(3, "big") + b"\x00" + inner
    info = classify(frame(udp=6081, payload=payload))
    assert "VNI 200" in info["detail"]
    assert "inner 10.2.2.5 -> 10.2.2.9 NTP" in info["detail"]


def test_tunnel_truncated_inner_named_malformed():
    payload = b"\x08\x00\x00\x00" + (100).to_bytes(3, "big") + b"\x00\xaa\xbb"
    info = classify(frame(udp=4789, payload=payload))
    assert info["valid"] is False
    assert "malformed" in info["detail"]


# ── Trimmer says "there is more"; giant carries 100% ─────────────────

def test_aggregation_threshold_says_there_is_more():
    reset_raw_findings()
    findings = [Finding(title=f"POP3 credential intercepted: 10.0.0.{i}",
                        description="cleartext", severity="high",
                        confidence="high", module="creds",
                        evidence=f"10.0.0.{i}", pattern="cleartext_credentials")
                for i in range(31)]
    aggregated = aggregate_findings(findings)
    assert len(aggregated) == 1
    assert aggregated[0].count == 31
    assert "there is more in the full-data Markdown" in aggregated[0].description
    # Raw registry keeps every repeat for the giant.
    assert len(raw_findings()) == 31


def test_story_trim_says_there_is_more():
    packets = [frame(udp=514, payload=f"<13>log line number {i}".encode(),
                     when=1000 + i) for i in range(30)]
    text, *_ = analyze_packets(packets)
    assert "there is more in the full-data Markdown" in text


def test_full_markdown_100_percent_repeats(tmp_path, capsys):
    from modules.report_builder import build_reports
    reset_raw_findings()
    findings = [Finding(title=f"POP3 credential intercepted: 10.0.0.{i}",
                        description="cleartext credential", severity="high",
                        confidence="high", module="creds",
                        evidence=f"10.0.0.{i}", pattern="cleartext_credentials")
                for i in range(31)]
    aggregate_findings(findings)  # registers raw repeats
    packets = [frame(udp=514, payload=b"<13>same log line", when=1000 + i)
               for i in range(15)]

    class Shared:
        pass
    shared = Shared()
    shared.packets = packets
    result = analyze_packets_detailed(packets)
    config = {"format": "md", "output_base": str(tmp_path / "report"),
              "full_report": True, "shared_capture": shared,
              "story_text": result["story_text"],
              "story_full_text": result["full_text"],
              "findings_raw": raw_findings(),
              "extractable_files": []}
    build_reports(findings, config,
                  {"name": "test.pcap", "packets": 15, "duration": "0:14",
                   "path": "test.pcap"})
    out = capsys.readouterr().out
    assert "Full data Markdown generated (100%, repeats included" in out
    full = (tmp_path / "report-001-full.md").read_text(encoding="utf-8")
    # Every repeated finding and every packet, nothing trimmed.
    assert full.count("POP3 credential intercepted") == 31
    assert "All findings before aggregation (31)" in full
    packet_section = full.split("Every packet (repeats included)")[1]
    assert packet_section.count("same log line") == 30  # detail + readable, x15 packets
    assert "15 |" in packet_section
    # Trimmed report still aggregates.
    trimmed = (tmp_path / "report-001.md").read_text(encoding="utf-8")
    assert trimmed.count("POP3 credential intercepted") < 31


def test_no_full_report_opt_out(tmp_path):
    from modules.report_builder import build_reports
    config = {"format": "md", "output_base": str(tmp_path / "report"),
              "full_report": False}
    build_reports([], config, {"name": "t.pcap", "packets": 0})
    assert (tmp_path / "report-001.md").exists()
    assert not (tmp_path / "report-001-full.md").exists()


def test_full_story_untrimmed():
    packets = [frame(udp=514, payload=f"<13>log line number {i}".encode(),
                     when=1000 + i) for i in range(30)]
    result = analyze_packets_detailed(packets)
    assert "FULL CAPTURE STORY (nothing trimmed)" in result["full_text"]
    assert "PROTOCOL COVERAGE (all examples)" in result["full_text"]
