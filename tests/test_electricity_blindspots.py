import os

from modules import attacks
from modules.frames import read_frames

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures",
                        "electricity")


def patterns(name):
    path = os.path.join(FIXTURES, name)
    if not os.path.exists(path):
        from tests.make_electricity_fixtures import main as make_fixtures
        make_fixtures()
    frames = read_frames(path)[0]
    result = attacks.analyze_frames(frames)
    return [finding.pattern for finding in result["findings"]]


def test_stp_single_root_suspected():
    assert "stp_suspected" in patterns("stp_single_root.pcap")


def test_rogue_ra_lowvolume_suspected():
    assert "rogue_ra_suspected" in patterns("rogue_ra_lowvolume.pcap")


def test_lateral_smb_encrypted_suspected():
    assert "lateral_smb_suspected" in patterns(
        "lateral_smb_encrypted.pcap")


def test_wifi_deauth_targeted_suspected():
    assert "wifi_deauth_suspected" in patterns(
        "wifi_deauth_targeted.pcap")


def test_exfiltration_fanout_suspected():
    assert "exfiltration_fanout" in patterns(
        "exfiltration_fanout.pcap")


def test_kerberoasting_lowvolume_suspected():
    assert "kerberoasting_suspected" in patterns(
        "kerberoasting_lowvolume.pcap")


def test_asrep_lowvolume_suspected():
    assert "asrep_roasting_suspected" in patterns(
        "asrep_lowvolume.pcap")


def test_kerberos_spray_lowvolume_suspected():
    assert "kerberos_spray_suspected" in patterns(
        "kerberos_spray_lowvolume.pcap")


def test_dns_tunnel_short_slow_still_detected():
    from scapy.all import rdpcap
    from modules import story
    path = os.path.join(FIXTURES, "dns_tunnel_short_slow.pcap")
    if not os.path.exists(path):
        from tests.make_electricity_fixtures import main as make_fixtures
        make_fixtures()
    packets = rdpcap(path)
    _, findings, _, _ = story.analyze_packets(packets)
    found = [finding.pattern for finding in findings]
    assert any("dns" in pattern for pattern in found)


def test_arp_spoof_stealthy_still_detected():
    from types import SimpleNamespace
    from modules.layer2_anomalies import detect_arp_anomalies
    packets = [
        SimpleNamespace(arp=SimpleNamespace(
            src_hw_mac="02:00:00:00:00:02",
            src_proto_ipv4="192.0.2.1")),
        SimpleNamespace(arp=SimpleNamespace(
            src_hw_mac="02:00:00:00:00:66",
            src_proto_ipv4="192.0.2.1")),
    ]
    findings = detect_arp_anomalies(packets)
    assert [finding.pattern for finding in findings] == ["arp_spoof"]


def test_lowvolume_without_corroboration_stays_quiet():
    from modules.frames import Frame
    frames = []
    for index in range(2):
        item = Frame()
        item.time = 1700000000.0 + index
        item.ip_src, item.ip_dst = "192.0.2.66", "192.0.2.10"
        item.udp_sport, item.udp_dport = 50000 + index, 88
        item.payload = b"\x6c\x02\x01\x17svc0$\x00" + b"\x00" * 40
        item.payload_len = len(item.payload)
        item.eth_src = "02:00:00:00:00:66"
        frames.append(item)
    result = attacks.detect_ntlm_kerberos(frames)
    assert not result
