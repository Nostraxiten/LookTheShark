from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, UDP

from modules import botnet, story
from modules.frames import Frame
from modules.protocol_story import classify

MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"
MAC_C = "aa:bb:cc:dd:ee:03"


def dns_packet(src_mac, src, dst, sport, dport, qr, qtype, answer=None):
    dns = DNS(id=0x1234, qr=qr, rd=1,
              qd=DNSQR(qname="cdn.example", qtype=qtype))
    if answer:
        dns.an = DNSRR(rrname="cdn.example", type=qtype,
                       rdata=answer, ttl=60)
    packet = Ether(src=src_mac) / IP(src=src, dst=dst) / \
        UDP(sport=sport, dport=dport) / dns
    packet.time = 1000
    return packet


def test_dns_a_and_aaaa_answers_are_not_spoofing():
    packets = [
        dns_packet(MAC_A, "10.0.0.1", "10.0.0.53", 53000, 53, 0, "A"),
        dns_packet(MAC_A, "10.0.0.1", "10.0.0.53", 53000, 53, 0, "AAAA"),
        dns_packet(MAC_B, "10.0.0.53", "10.0.0.1", 53, 53000, 1, "A",
                   "1.2.3.4"),
        dns_packet(MAC_B, "10.0.0.53", "10.0.0.1", 53, 53000, 1, "AAAA",
                   "2001:db8::1"),
    ]
    _, findings, _, _ = story.analyze_packets(packets)
    assert not any(f.pattern == "dns_spoofing" for f in findings)


def test_dns_cdn_rotation_from_one_responder_mac_is_not_spoofing():
    packets = [
        dns_packet(MAC_A, "10.0.0.1", "10.0.0.53", 53000, 53, 0, "A"),
        dns_packet(MAC_B, "10.0.0.53", "10.0.0.1", 53, 53000, 1, "A",
                   "1.2.3.4"),
        dns_packet(MAC_B, "10.0.0.53", "10.0.0.1", 53, 53000, 1, "A",
                   "5.6.7.8"),
    ]
    _, findings, _, _ = story.analyze_packets(packets)
    assert not any(f.pattern == "dns_spoofing" for f in findings)


def tcp_frame(when, payload, dport=443, sport=40000):
    frame = Frame()
    frame.time = when
    frame.eth_src = MAC_A
    frame.eth_dst = MAC_B
    frame.eth_type = 0x0800
    frame.ip_src = "10.0.0.5"
    frame.ip_dst = "203.0.113.9"
    frame.ip_proto = 6
    frame.tcp_sport = sport
    frame.tcp_dport = dport
    frame.tcp_flags = 0x18
    frame.tcp_seq = int(when)
    frame.payload = payload
    frame.payload_len = len(payload)
    return frame


def test_cleartext_http_on_443_is_named_http():
    payload = (b"POST http://203.0.113.9/fakeurl.htm HTTP/1.1\r\n"
               b"Host: 203.0.113.9\r\nContent-Length: 4\r\n\r\nbody")
    info = classify(tcp_frame(1000, payload))
    assert info["proto"] == "HTTP"
    assert info["status"] == "readable"


def test_periodic_cleartext_http_on_443_is_possible_c2():
    payload = (b"POST http://203.0.113.9/fakeurl.htm HTTP/1.1\r\n"
               b"Host: 203.0.113.9\r\n"
               b"User-Agent: RemoteAdmin/1.3\r\n"
               b"Content-Length: 4\r\n\r\nbody")
    frames = [tcp_frame(1000 + index * 60, payload,
                        sport=40000 + index)
              for index in range(20)]
    result = botnet.analyze_frames(frames, {"203.0.113.9"})
    assert any(f.pattern == "c2_beacon" for f in result["findings"])


def test_periodic_opaque_tls_on_443_is_not_botnet_c2():
    payload = b"\x17\x03\x03\x00\x20" + bytes(range(32))
    frames = [tcp_frame(1000 + index * 45, payload,
                        sport=41000 + index)
              for index in range(20)]
    result = botnet.analyze_frames(frames, {"203.0.113.9"})
    assert not any(f.pattern == "c2_beacon" for f in result["findings"])


def test_periodic_multicast_routing_is_not_botnet_beacon():
    frames = []
    for index in range(20):
        frame = tcp_frame(1000 + index * 10, bytes(range(64)),
                          dport=520, sport=520)
        frame.ip_dst = "224.0.0.9"
        frame.udp_sport = 520
        frame.udp_dport = 520
        frame.tcp_sport = -1
        frame.tcp_dport = -1
        frames.append(frame)
    result = botnet.analyze_frames(frames, set())
    assert not result["candidates"]


def jittered_frames(payload, dport=8443):
    intervals = [32, 88, 45, 76, 38, 84, 52, 68, 34, 86, 48, 72,
                 40, 80, 55, 65, 36, 84, 50, 70, 42, 78, 60]
    frames = []
    when = 1000.0
    for index in range(24):
        frames.append(tcp_frame(when, payload, dport=dport,
                                sport=42000 + index))
        if index < len(intervals):
            when += intervals[index]
    return frames


def test_high_jitter_beacon_degrades_to_periodic_not_c2():
    result = botnet.analyze_frames(
        jittered_frames(bytes(range(128))), set())
    patterns = [f.pattern for f in result["findings"]]
    assert "periodic_beacon" in patterns
    assert "c2_beacon" not in patterns


def test_high_jitter_without_independent_signals_is_discarded():
    result = botnet.analyze_frames(
        jittered_frames(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
                        + b"x" * 2000, dport=80),
        {"203.0.113.9"})
    assert not result["candidates"]
