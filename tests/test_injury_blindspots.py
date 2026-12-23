import os

from modules import attacks, botnet
from modules.frames import Frame, read_frames

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "injury")


def patterns(name):
    path = os.path.join(FIXTURES, name)
    if not os.path.exists(path):
        from tests.make_injury_fixtures import main as make_fixtures
        make_fixtures()
    frames = read_frames(path)[0]
    result = attacks.analyze_frames(frames)
    return [finding.pattern for finding in result["findings"]]


def frame(src="192.0.2.66", dst="192.0.2.10", payload=b"", sport=-1,
          dport=-1, flags=0, when=1700000000.0, udp_sport=-1,
          udp_dport=-1, icmp_type=-1):
    item = Frame()
    item.time = when
    item.ip_src, item.ip_dst = src, dst
    item.payload = payload
    item.payload_len = len(payload)
    item.tcp_sport, item.tcp_dport = sport, dport
    item.tcp_flags = flags
    item.udp_sport, item.udp_dport = udp_sport, udp_dport
    item.icmp_type = icmp_type
    item.eth_src = "02:00:00:00:00:66"
    item.eth_dst = "02:00:00:00:00:02"
    return item


def test_brute_force_jitter_below_threshold_degrades():
    assert "brute_force_suspected" in patterns(
        "ssh_bruteforce_jitter.pcap")


def test_brute_force_single_session_detected():
    assert "brute_force_suspected" in patterns(
        "ssh_bruteforce_single.pcap")


def test_few_logins_without_corroboration_stay_quiet():
    frames = [frame(sport=40000 + index, dport=22, flags=0x02,
                    when=1700000000.0 + index * 60)
              for index in range(9)]
    result = attacks.detect_brute_force(frames)
    assert not result


def test_stealth_fin_scan_detected():
    assert "stealth_portscan" in patterns("stealth_fin_scan.pcap")


def test_stealth_null_xmas_ack_scans_detected():
    for flags in (0x00, 0x29, 0x10):
        frames = [frame(sport=44000, dport=port, flags=flags,
                        when=1700000000.0 + port)
                  for port in range(1, 21)]
        result = attacks.detect_portscan(frames)
        assert any(item.pattern == "stealth_portscan"
                   for item in result), flags


def test_normal_ack_traffic_stays_quiet():
    frames = [frame(sport=443, dport=50000 + index, flags=0x10,
                    when=1700000000.0 + index)
              for index in range(30)]
    assert not attacks.detect_portscan(frames)


def test_lowrate_syn_flood_degrades():
    assert "syn_flood_suspected" in patterns("synflood_lowrate.pcap")


def test_lowrate_udp_icmp_floods_degrade():
    found = patterns("udp_icmp_lowflood.pcap")
    assert "udp_flood_suspected" in found
    assert "icmp_flood_suspected" in found


def test_completed_handshakes_stay_quiet():
    frames = []
    for index in range(300):
        frames.append(frame(sport=40000 + index, dport=80, flags=0x02,
                            when=1700000000.0 + index * 0.02))
        frames.append(frame(src="192.0.2.10", dst="192.0.2.66",
                            sport=80, dport=40000 + index, flags=0x12,
                            when=1700000000.0 + index * 0.02 + 0.01))
    assert not attacks.detect_syn_flood(frames)


def test_sqli_in_cookie_header_detected():
    assert "sql_injection" in patterns("sqli_cookie.pcap")


def test_benign_cookie_stays_quiet():
    request = (b"GET /account HTTP/1.1\r\nHost: 192.0.2.10\r\n"
               b"Cookie: session=abc123; theme=dark; lang=es\r\n"
               b"Referer: http://192.0.2.10/home\r\n\r\n")
    frames = [frame(payload=request, sport=45000, dport=80,
                    flags=0x18)]
    assert not attacks.detect_web_attacks(frames)


def test_icmp_tunnel_small_chunks_suspected():
    assert "icmp_tunnel_suspected" in patterns(
        "icmp_tunnel_small.pcap")


def test_patterned_ping_stays_quiet():
    frames = [frame(payload=b"abcdefgh" * 8, icmp_type=8,
                    when=1700000000.0 + index)
              for index in range(120)]
    assert not attacks.detect_icmp_tunnel(frames)


def test_targeted_llmnr_poisoning_suspected():
    assert "name_poisoning_suspected" in patterns(
        "llmnr_targeted.pcap")


def test_host_answering_own_name_stays_quiet():
    frames = []
    for index in range(5):
        query = frame(src="192.0.2.50", dst="224.0.0.252",
                      udp_sport=51000 + index, udp_dport=5355,
                      when=1700000000.0 + index)
        query.dns_qr = 0
        query.dns_qname = "printer"
        answer = frame(src="192.0.2.60", dst="192.0.2.50",
                       udp_sport=5355, udp_dport=51000 + index,
                       when=1700000000.0 + index + 0.1)
        answer.dns_qr = 1
        answer.dns_qname = "printer"
        answer.dns_answers = ("192.0.2.60",)
        frames.extend([query, answer])
    assert not attacks.detect_name_poisoning(frames)


def test_periodic_ssh_brute_not_labeled_c2():
    path = os.path.join(FIXTURES, "ssh_periodic_brute.pcap")
    frames = read_frames(path)[0]
    result = botnet.analyze_frames(frames, set())
    found = [item.pattern for item in result["findings"]]
    assert "c2_beacon" not in found
    assert "brute_force_suspected" in patterns(
        "ssh_periodic_brute.pcap")


def test_cookie_separator_is_not_command_injection():
    request = (b"GET /account HTTP/1.1\r\nHost: 192.0.2.10\r\n"
               b"Cookie: session=abc123; id=42; cat=books\r\n\r\n")
    frames = [frame(payload=request, sport=45001, dport=80,
                    flags=0x18)]
    assert not attacks.detect_web_attacks(frames)
