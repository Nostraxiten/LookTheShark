import os

from modules.frames import read_frames
from modules import attacks

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "injury")


def patterns(name):
    path = os.path.join(FIXTURES, name)
    if not os.path.exists(path):
        from tests.make_injury_fixtures import main as make_fixtures
        make_fixtures()
    frames = read_frames(path)[0]
    result = attacks.analyze_frames(frames)
    return [finding.pattern for finding in result["findings"]]


def test_syn_flood_detected():
    assert "syn_flood" in patterns("syn_flood.pcap")


def test_ssh_brute_force_detected():
    assert "brute_force" in patterns("ssh_bruteforce.pcap")


def test_ipv6_portscan_detected():
    assert "portscan" in patterns("ipv6_portscan.pcap")


def test_rogue_ra_detected():
    assert "rogue_ra" in patterns("rogue_ra.pcap")


def test_llmnr_nbns_poisoning_detected():
    assert "name_poisoning" in patterns("llmnr_nbns_poisoning.pcap")


from modules.frames import Frame


def make_frame(src="192.0.2.66", dst="192.0.2.10", payload=b"",
               tcp_sport=-1, tcp_dport=-1, udp_sport=-1, udp_dport=-1,
               eth_src="02:00:00:00:00:66", eth_dst="02:00:00:00:00:02",
               eth_type=0x0800, when=1700000000.0):
    frame = Frame()
    frame.time = when
    frame.ip_src, frame.ip_dst = src, dst
    frame.payload = payload
    frame.payload_len = len(payload)
    frame.tcp_sport, frame.tcp_dport = tcp_sport, tcp_dport
    frame.udp_sport, frame.udp_dport = udp_sport, udp_dport
    frame.eth_src, frame.eth_dst = eth_src, eth_dst
    frame.eth_type = eth_type
    return frame


def test_ntlm_type3_detected_without_hash():
    payload = b"\xfeSMB" + b"NTLMSSP\x00" + (3).to_bytes(4, "little")
    frames = [make_frame(payload=payload, tcp_dport=445)]
    found = attacks.detect_ntlm_kerberos(frames)
    assert [f.pattern for f in found] == ["ntlm_auth"]


def test_kerberoasting_rc4_tgs():
    frames = [make_frame(payload=b"\x6c\x82\x00\x00\x02\x01\x17",
                         udp_dport=88, when=1700000000.0 + i)
              for i in range(6)]
    found = attacks.detect_ntlm_kerberos(frames)
    assert "kerberoasting" in [f.pattern for f in found]


def test_asrep_roasting_rc4():
    frames = [make_frame(src="192.0.2.10", dst="192.0.2.66",
                         payload=b"\x6b\x82\x00\x00\x02\x01\x17",
                         udp_sport=88, when=1700000000.0 + i)
              for i in range(6)]
    found = attacks.detect_ntlm_kerberos(frames)
    assert "asrep_roasting" in [f.pattern for f in found]


def test_lateral_movement_smb_emitted():
    payload = (b"\xfeSMB" + "\\\\192.0.2.10\\ADMIN$".encode("utf-16-le")
               + "svcctl".encode("utf-16-le"))
    frames = [make_frame(payload=payload, tcp_dport=445)]
    found = attacks.detect_lateral_smb(frames)
    assert [f.pattern for f in found] == ["lateral_movement_smb"]


def test_stp_attack_emitted():
    frames = []
    for index in range(30):
        body = bytes([0x42, 0x42, 0x03, 0, 0, 0, 0x80]) + \
            bytes([index % 2]) * 8 + bytes(40)
        frames.append(make_frame(payload=body,
                                 eth_dst="01:80:c2:00:00:00",
                                 eth_type=0x0026,
                                 when=1700000000.0 + index))
    found = attacks.detect_stp(frames)
    assert "stp_attack" in [f.pattern for f in found]


def test_icmp_tunnel_detected():
    assert "icmp_tunnel" in patterns("icmp_tunnel.pcap")


def test_sqli_sqlmap_detected():
    found = patterns("sqli_sqlmap.pcap")
    assert "sql_injection" in found
    assert "offensive_tool" in found


def test_adaptive_exfiltration_bidirectional():
    frames = []
    for index in range(20):
        frames.append(make_frame(src="192.168.1.50", dst="198.51.100.9",
                                 payload=bytes(8192), tcp_dport=443,
                                 when=1700000000.0 + index))
    for index in range(1000):
        frame = make_frame(src="192.168.1.50", dst="198.51.100.9",
                           payload=bytes(8192), tcp_dport=8443,
                           when=1700000100.0 + index)
        frame.payload_len = 8192
        frames.append(frame)
    found = attacks.detect_exfiltration_adaptive(frames)
    assert "exfiltration" in [f.pattern for f in found]
    download = []
    for index in range(1000):
        frame = make_frame(src="198.51.100.9", dst="192.168.1.50",
                           payload=bytes(8192), tcp_sport=443,
                           when=1700000000.0 + index)
        download.append(frame)
    assert attacks.detect_exfiltration_adaptive(download) == []
