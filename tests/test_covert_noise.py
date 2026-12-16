"""Real-capture covert/anomaly noise must not become claims.

Patterns are the generic shapes a real spoof capture showed: a
3-packet ping burst, a STUN/Tailscale marker, Apple mDNS TXT
"flags=", an LLDP system name containing "Secret...", the standard
IGMP Router Alert option, ARP-spoofing field anomalies, and a
flag-shaped token spelled by TLS ciphertext.
"""
import random

from modules.covert import hunt
from modules.frames import Frame
from modules.story import analyze_packets

_rng = random.Random(7)
MAC = "aa:bb:cc:dd:ee:01"


def frame(udp=None, tcp=None, proto=-1, payload=b"", when=1000.0,
          src="10.0.0.5", dst="10.0.0.9", eth_type=0x0800):
    fr = Frame()
    fr.time = when
    fr.eth_src, fr.eth_dst, fr.eth_type = MAC, "aa:bb:cc:dd:ee:02", eth_type
    fr.ip_src, fr.ip_dst = src, dst
    fr.ip_proto = proto
    if udp:
        fr.udp_sport, fr.udp_dport = udp
    if tcp:
        fr.tcp_sport, fr.tcp_dport = tcp
        fr.tcp_flags = 0x18
    fr.payload, fr.payload_len = payload, len(payload)
    return fr


def test_three_icmp_echoes_are_not_a_fragment_channel():
    packets = []
    for seq in (1, 2, 3):
        fr = frame(proto=1, when=1000 + seq,
                   payload=_rng.randbytes(32))
        fr.icmp_type, fr.icmp_id, fr.icmp_seq = 8, 0x2256, seq
        packets.append(fr)
    for i in range(15):
        fr = frame(proto=1, when=1100 + i, payload=_rng.randbytes(32))
        fr.icmp_type, fr.icmp_id, fr.icmp_seq = 8, 3000 + i, 1
        packets.append(fr)
    assert not [f for f in hunt(packets)
                if f["kind"] == "icmp_constant_id"]


def test_stun_marker_is_protocol_not_constant_identifier():
    packets = [frame(udp=(41641, 3478), when=1000 + i,
                     payload=b"\x00\x01\x00\x00tailnode"
                     + _rng.randbytes(48))
               for i in range(20)]
    findings = hunt(packets)
    assert not [f for f in findings
                if f["kind"] in ("constant_identifier",
                                 "encrypted_no_key")]


def test_igmp_router_alert_option_is_not_rare():
    packets = []
    for i in range(10):
        fr = frame(proto=2, when=1000 + i, dst="224.0.0.22",
                   payload=b"\x16\x00\x00\x00" + _rng.randbytes(8))
        fr.options = (("ipv4opt", 148),)
        fr.option_values = (("ipv4opt", 148, b"\x00\x00"),)
        packets.append(fr)
    findings = hunt(packets)
    assert not [f for f in findings
                if f["kind"] in ("rare_option", "rare_option_content")]


def test_arp_spoof_anomalies_are_not_a_covert_channel():
    packets = []
    for i in range(12):
        fr = frame(when=1000 + i, payload=b"\x00" * 18)
        fr.arp_op = 1
        fr.arp_hwsrc, fr.arp_psrc = "e8:b0:c5:2a:3f:73", "10.0.0.9"
        fr.arp_hwdst, fr.arp_pdst = "aa:bb:cc:dd:ee:02", "10.0.0.1"
        fr.ip_src = fr.ip_dst = ""
        packets.append(fr)
    assert not [f for f in hunt(packets)
                if f["kind"] == "arp_field_channel"]


def test_mdns_flags_keyword_is_not_anomalous():
    payload = (b"\x00\x00\x84\x00" + b"flags=0x204 model=MacBookAir10,1 "
               b"protovers=1.1 gid=DFD1CD6B")
    text, findings, _d, _m = analyze_packets(
        [frame(udp=(5353, 5353), payload=payload, dst="224.0.0.251")])
    assert "ANOMALOUS TEXT" not in text
    assert not [f for f in findings if f.pattern == "anomalous_text"]


def test_lldp_system_name_is_not_anomalous():
    fr = frame(payload=b"\x02\x07\x04\xaa\xbb\xcc\xdd\xee\x01"
               b"UAPACLR-Secretara UAP-AC-LR wifi1ap5",
               eth_type=0x88CC)
    fr.ip_src = fr.ip_dst = ""
    text, findings, _d, _m = analyze_packets([fr])
    assert "ANOMALOUS TEXT" not in text
    assert not [f for f in findings if f.pattern == "anomalous_text"]


def test_flag_token_inside_tls_ciphertext_not_affirmed():
    body = _rng.randbytes(80) + b"c6{PT2}" + _rng.randbytes(40) \
        + b"FLAG{0123456789abcdef0123456789abcdef}" \
        + _rng.randbytes(40)
    payload = b"\x17\x03\x03" + len(body).to_bytes(2, "big") + body
    text, findings, _d, _m = analyze_packets(
        [frame(tcp=(51000, 443), payload=payload)])
    assert "c6{PT2}" not in text
    assert "FLAG CANDIDATES" not in text
    assert not [f for f in findings if f.pattern == "anomalous_text"]


def test_flags_equals_is_not_a_sensitive_keyword_anywhere():
    text, findings, _d, _m = analyze_packets(
        [frame(udp=(40000, 9999),
               payload=b"flags=0x204,rsf=0x8,igl=0,gcgl=0,at=4")])
    assert "ANOMALOUS TEXT" not in text
    assert not [f for f in findings if f.pattern == "anomalous_text"]
