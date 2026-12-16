"""A probe to a known port is a question, not a service.

Bare SYNs and empty UDP datagrams must be counted probe-only in
PROTOCOL COVERAGE; a protocol is claimed only with valid payload, a
response, or recognised structure in the same flow.
"""
from modules.frames import Frame
from modules.protocol_story import PROBE_STATUS, classify
from modules.story import analyze_packets

MAC = "aa:bb:cc:dd:ee:01"
SERVER_MAC = "aa:bb:cc:dd:ee:02"


def frame(tcp=None, udp=None, payload=b"", when=1000.0,
          src="10.0.0.5", dst="10.0.0.9", sport=40000, flags=0x18,
          mac=MAC):
    fr = Frame()
    fr.time = when
    fr.eth_src, fr.eth_dst, fr.eth_type = mac, SERVER_MAC, 0x0800
    fr.ip_src, fr.ip_dst = src, dst
    fr.ip_proto = 6 if tcp else 17 if udp else -1
    if tcp:
        fr.tcp_sport, fr.tcp_dport = sport, tcp
        fr.tcp_flags = flags
    if udp:
        fr.udp_sport, fr.udp_dport = sport, udp
    fr.payload, fr.payload_len = payload, len(payload)
    return fr


def syn(port, when=1000.0, sport=40000):
    return frame(tcp=port, flags=0x02, when=when, sport=sport)


def test_bare_syn_is_probe_not_service():
    info = classify(syn(88))
    assert info["proto"] == "Kerberos"
    assert info["probe"] is True
    assert info["confirmed"] is False
    assert info["valid"] is True  # a probe is not malformed traffic
    assert info["status"] == PROBE_STATUS
    assert "service not confirmed" in info["detail"]


def test_empty_udp_is_probe_not_service():
    info = classify(frame(udp=88, payload=b""))
    assert info["proto"] == "Kerberos"
    assert info["probe"] is True
    assert info["status"] == PROBE_STATUS


def test_scan_probes_aggregated_probe_only_in_coverage():
    packets = []
    when = 1000.0
    for port in (88, 3306, 20000, 179):  # Kerberos, MySQL, DNP3, BGP
        for i in range(12):
            packets.append(syn(port, when=when, sport=40000 + i))
            when += 0.01
    text, *_ = analyze_packets(packets)
    for proto in ("Kerberos", "MySQL", "DNP3", "BGP"):
        assert f"{proto} (probe only): 12 packets" in text, proto
        assert f"{proto}: 12 packets" not in text, proto
    assert "readable" not in text.split("PROTOCOL COVERAGE")[1]
    assert PROBE_STATUS in text


def test_rst_answer_does_not_confirm_service():
    packets = [
        syn(3306),
        frame(tcp=40000, sport=3306, flags=0x14, when=1000.1,
              src="10.0.0.9", dst="10.0.0.5", mac=SERVER_MAC),
    ]
    text, *_ = analyze_packets(packets)
    assert "MySQL (probe only): 2 packets" in text
    assert "MySQL: " not in text


def test_syn_ack_response_confirms_without_claiming_readable():
    packets = [
        syn(88),
        frame(tcp=40000, sport=88, flags=0x12, when=1000.1,
              src="10.0.0.9", dst="10.0.0.5", mac=SERVER_MAC),
    ]
    text, *_ = analyze_packets(packets)
    assert "Kerberos: 2 packets" in text
    assert "counted" in text.split("Kerberos:")[1].splitlines()[0]
    assert "SYN-ACK response" in text
    assert "probe only" not in text


def test_valid_payload_confirms_flow_and_empty_ack_stays_with_it():
    packets = [
        syn(3306),
        frame(tcp=40000, sport=3306, flags=0x12, when=1000.1,
              src="10.0.0.9", dst="10.0.0.5", mac=SERVER_MAC),
        frame(tcp=3306, flags=0x10, when=1000.2),  # bare ACK
        frame(tcp=3306, flags=0x18, when=1000.3,
              payload=b"\x20\x00\x00\x00\x03SELECT * FROM users"),
    ]
    text, *_ = analyze_packets(packets)
    assert "MySQL: 4 packets" in text
    assert "readable" in text.split("MySQL:")[1].splitlines()[0]
    assert "probe only" not in text


def test_malformed_payload_still_malformed_not_probe():
    packets = [syn(179),
               frame(tcp=179, flags=0x18, when=1000.1,
                     payload=b"routes please")]
    text, *_ = analyze_packets(packets)
    assert "BGP (malformed): 1 packets" in text
    assert "BGP (probe only): 1 packets" in text
    assert "BGP: " not in text
