import random
import struct

from modules.frames import Frame
from modules.vpn import analyze_frames


def frame(src, dst, payload, sport=40000, dport=51820, proto="udp",
          when=1000.0, ip_proto=None):
    f = Frame()
    f.time, f.length = when, len(payload) + 42
    f.ip_src, f.ip_dst = src, dst
    f.payload, f.payload_len = payload, len(payload)
    if proto == "udp":
        f.udp_sport, f.udp_dport = sport, dport
        f.ip_proto = 17
    elif proto == "tcp":
        f.tcp_sport, f.tcp_dport = sport, dport
        f.ip_proto = 6
    else:
        f.ip_proto = ip_proto
    return f


def wg(kind, sender=0x11111111, receiver=0x22222222, size=None):
    sizes = {1: 148, 2: 92, 3: 64, 4: 48}
    data = bytearray(sizes.get(kind, size or 48))
    data[0] = kind
    if kind == 1:
        struct.pack_into("<I", data, 4, sender)
    elif kind == 2:
        struct.pack_into("<II", data, 4, sender, receiver)
    else:
        struct.pack_into("<I", data, 4, receiver)
    return bytes(data)


def test_wireguard_complete_offport_keepalive_and_leak():
    frames = [
        frame("192.168.1.5", "203.0.113.9", wg(1), dport=9999, when=1000),
        frame("203.0.113.9", "192.168.1.5", wg(2), sport=9999,
              dport=40000, when=1001),
        frame("192.168.1.5", "203.0.113.9", wg(4), dport=9999, when=1002),
        frame("192.168.1.5", "203.0.113.9",
              wg(4)[:32], dport=9999, when=1027),
    ]
    dns = frame("192.168.1.5", "8.8.8.8", b"\x00" * 29, dport=53,
                when=1010)
    dns.dns_qr = 0
    result = analyze_frames(frames + [dns])
    patterns = [f.pattern for f in result["findings"]]
    assert "vpn_session" in patterns
    assert "vpn_dns_leak" in patterns
    assert "vpn_handshake_incomplete" not in patterns
    assert result["sessions"][0].keepalives == 1
    assert "non-standard port" in result["lines"][1]


def test_wireguard_incomplete_handshake():
    result = analyze_frames([
        frame("192.168.1.5", "203.0.113.9", wg(1), when=1000)])
    assert any(f.pattern == "vpn_handshake_incomplete"
               for f in result["findings"])


def ovpn(opcode, key=0):
    data = bytearray(14 if opcode in (1, 2, 7, 8, 10) else 41)
    data[0] = (opcode << 3) | key
    data[1:9] = b"\x01" * 8          # session id
    data[9] = 0                       # ack array length
    return bytes(data)


def test_openvpn_udp_hard_reset_and_data_offport():
    frames = [
        frame("192.168.1.5", "203.0.113.9", ovpn(7), dport=8443,
              when=1000),
        frame("203.0.113.9", "192.168.1.5", ovpn(8), sport=8443,
              dport=40000, when=1001),
        frame("192.168.1.5", "203.0.113.9", ovpn(9), dport=8443,
              when=1002),
    ]
    result = analyze_frames(frames)
    assert result["sessions"][0].proto == "OpenVPN"
    assert result["sessions"][0].data_packets == 1


def test_openvpn_tcp_length_prefixed():
    payload = ovpn(7)
    framed = struct.pack(">H", len(payload)) + payload
    result = analyze_frames([
        frame("192.168.1.5", "203.0.113.9", framed, dport=443,
              proto="tcp", when=1000)])
    assert result["sessions"][0].proto == "OpenVPN"
    assert result["sessions"][0].transport == "TCP"


def ike(exchange=34, spi_r=0, version=0x20):
    data = bytearray(48)
    struct.pack_into(">QQ", data, 0, 0xAABBCCDD, spi_r)
    data[16], data[17], data[18] = 33, version, exchange
    data[19] = 0x08 if not spi_r else 0x20
    struct.pack_into(">I", data, 24, len(data))
    return bytes(data)


def test_ikev2_and_nat_t_esp():
    esp = struct.pack(">II", 0x1234, 7) + b"\x02" * 24
    frames = [
        frame("192.168.1.5", "203.0.113.9", ike(), dport=500, when=1000),
        frame("203.0.113.9", "192.168.1.5", ike(spi_r=0x99), sport=500,
              dport=40000, when=1001),
        frame("192.168.1.5", "203.0.113.9",
              esp, dport=4500, when=1002),
    ]
    result = analyze_frames(frames)
    protos = {s.proto for s in result["sessions"]}
    assert protos == {"IKE/IPsec", "IPsec ESP"}


def test_esp_replay_and_gap_and_ah():
    frames = []
    for i, seq in enumerate([1, 2, 2, 5]):
        frames.append(frame(
            "192.168.1.5", "203.0.113.9",
            struct.pack(">II", 0x55, seq) + b"\x03" * 24,
            proto="ip", ip_proto=50, when=1000 + i))
    ah = bytes([4, 1, 0, 0]) + struct.pack(">II", 0x66, 1) + b"\x04" * 12
    frames.append(frame("203.0.113.9", "192.168.1.5", ah, proto="ip",
                        ip_proto=51, when=1010))
    result = analyze_frames(frames)
    assert any(f.pattern == "esp_sequence_anomaly"
               for f in result["findings"])
    assert {s.proto for s in result["sessions"]} == {
        "IPsec ESP", "IPsec AH"}


def test_random_payloads_no_false_positive():
    rng = random.Random(42)
    frames = [
        frame("192.168.1.5", "203.0.113.9",
              bytes(rng.randrange(256) for _ in range(rng.choice(
                  [48, 64, 92, 148, 200]))),
              dport=rng.choice([9999, 8443, 51820, 1194, 500]),
              when=1000 + i)
        for i in range(500)]
    assert analyze_frames(frames)["sessions"] == []


def test_openvpn_tls_auth_hard_reset():
    # opcode + session(8) + HMAC(20) + replay id(8) + acklen + pkt id(4)
    client = bytearray(42); client[0] = 7 << 3; client[37] = 0
    client[1:9] = b"\x01" * 8
    server = bytearray(54); server[0] = 8 << 3; server[37] = 1
    server[1:9] = b"\x02" * 8
    frames = [frame("192.168.1.5", "203.0.113.9", bytes(client),
                    dport=1194, when=1000),
              frame("203.0.113.9", "192.168.1.5", bytes(server),
                    sport=1194, dport=40000, when=1001)]
    result = analyze_frames(frames)
    assert result["sessions"][0].proto == "OpenVPN"
    assert result["sessions"][0].hard_resets == 2


def test_dns_and_dtls_not_openvpn():
    dns = bytearray(29); dns[0] = 0x08  # opcode 1 if misread
    f1 = frame("192.168.1.5", "8.8.8.8", bytes(dns), dport=53, when=1000)
    dtls = bytes([22, 0xFE, 0xFD]) + b"\x00" * 100
    f2 = frame("192.168.1.5", "203.0.113.9", dtls, dport=1194, when=1001)
    assert analyze_frames([f1, f2])["sessions"] == []


def test_nat_t_ike_marker_and_bare_esp():
    esp = struct.pack(">II", 0x1234, 7) + b"\x02" * 24
    frames = [
        frame("192.168.1.5", "203.0.113.9", b"\x00" * 4 + ike(spi_r=0x99),
              dport=4500, when=1000),
        frame("192.168.1.5", "203.0.113.9", esp, dport=4500, when=1001),
    ]
    protos = {s.proto for s in analyze_frames(frames)["sessions"]}
    assert protos == {"IKE/IPsec", "IPsec ESP"}


def ovpn_control(opcode, session=b"\x01" * 8, acks=0, payload=b"",
                 hmac_len=0, replay_len=8, key=0):
    data = bytearray()
    data.append((opcode << 3) | key)
    data += session
    if hmac_len:
        data += b"\xaa" * hmac_len + b"\x00" * replay_len
    data.append(acks)
    data += b"\x00" * (acks * 4)
    if acks:
        data += b"\x02" * 8
    if opcode != 5:  # ACK_V1 has no packet-id and no payload
        data += b"\x00" * 4 + payload
    return bytes(data)


def test_openvpn_ack_v1_exact_length_joins_session():
    frames = [
        frame("192.168.1.5", "203.0.113.9", ovpn_control(7), dport=1194,
              when=1000),
        frame("203.0.113.9", "192.168.1.5",
              ovpn_control(8, session=b"\x02" * 8, acks=1), sport=1194,
              dport=40000, when=1001),
        frame("192.168.1.5", "203.0.113.9", ovpn_control(5, acks=1),
              dport=1194, when=1002),
    ]
    sess = analyze_frames(frames)["sessions"][0]
    assert sess.control == 1
    assert sum(sess.packets.values()) == 3


def test_openvpn_tls_auth_sha256_and_sha512_hard_resets():
    for hmac_len in (32, 64):
        client = ovpn_control(7, hmac_len=hmac_len)
        server = ovpn_control(8, session=b"\x02" * 8, acks=1,
                              hmac_len=hmac_len)
        frames = [
            frame("192.168.1.5", "203.0.113.9", client, dport=8443,
                  when=1000),
            frame("203.0.113.9", "192.168.1.5", server, sport=8443,
                  dport=40000, when=1001),
        ]
        sess = analyze_frames(frames)["sessions"][0]
        assert sess.hard_resets == 2


def test_openvpn_tls_crypt_and_tls_crypt_v2_hard_resets():
    # tls-crypt: opcode + session(8) + replay id(8) + tag(32) +
    # encrypted ack-len/packet-id (client 54 B, server acking 66 B).
    client = bytearray(b"\xff" * 54)
    client[0] = 7 << 3
    client[1:9] = b"\x01" * 8
    server = bytearray(b"\xff" * 66)
    server[0] = 8 << 3
    server[1:9] = b"\x02" * 8
    frames = [
        frame("192.168.1.5", "203.0.113.9", bytes(client), dport=8443,
              when=1000),
        frame("203.0.113.9", "192.168.1.5", bytes(server), sport=8443,
              dport=40000, when=1001),
    ]
    assert analyze_frames(frames)["sessions"][0].hard_resets == 2

    # tls-crypt-v2 client: tls-crypt hard reset + wrapped client key,
    # whose length is repeated in the last two bytes.
    v3 = bytearray(b"\xff" * 353)
    v3[0] = 10 << 3
    v3[1:9] = b"\x03" * 8
    struct.pack_into(">H", v3, len(v3) - 2, 299)
    result = analyze_frames([
        frame("192.168.1.5", "203.0.113.9", bytes(v3), dport=8443,
              when=1000)])
    assert result["sessions"][0].hard_resets == 1


def test_openvpn_hard_reset_key_id_and_zero_session_rejected():
    bad_key = ovpn_control(7, key=1)
    zero_session = ovpn_control(7, session=b"\x00" * 8)
    frames = [
        frame("192.168.1.5", "203.0.113.9", bad_key, dport=1194,
              when=1000),
        frame("192.168.1.6", "203.0.113.9", zero_session, dport=1194,
              when=1001),
    ]
    assert analyze_frames(frames)["sessions"] == []


def test_openvpn_tcp_coalesced_and_split_records():
    hard = ovpn_control(7)
    data = bytes([9 << 3]) + b"\x00\x00\x01" + b"\x99" * 40
    coalesced = (struct.pack(">H", len(hard)) + hard
                 + struct.pack(">H", len(data)) + data)
    f1 = frame("192.168.1.5", "203.0.113.9", coalesced, dport=443,
               proto="tcp", when=1000)
    f1.tcp_seq = 1000
    result = analyze_frames([f1])
    sess = result["sessions"][0]
    assert sess.hard_resets == 1
    assert sess.data_packets == 1
    assert sum(sess.packets.values()) == 2

    framed = struct.pack(">H", len(hard)) + hard
    part1 = frame("192.168.1.5", "203.0.113.9", framed[:6], dport=443,
                  proto="tcp", when=1000)
    part1.tcp_seq = 2000
    part2 = frame("192.168.1.5", "203.0.113.9", framed[6:], dport=443,
                  proto="tcp", when=1001)
    part2.tcp_seq = 2006
    # Retransmit of part1 must not double-count.
    again = frame("192.168.1.5", "203.0.113.9", framed[:6], dport=443,
                  proto="tcp", when=1002)
    again.tcp_seq = 2000
    result = analyze_frames([part2, part1, again])
    sess = result["sessions"][0]
    assert sess.hard_resets == 1
    assert sum(sess.packets.values()) == 1


def test_openvpn_reconnect_new_session_id_not_merged():
    frames = [
        frame("192.168.1.5", "203.0.113.9",
              ovpn_control(7, session=b"\x01" * 8), dport=1194, when=1000),
        frame("203.0.113.9", "192.168.1.5",
              ovpn_control(8, session=b"\x02" * 8, acks=1), sport=1194,
              dport=40000, when=1001),
        frame("192.168.1.5", "203.0.113.9",
              ovpn_control(7, session=b"\x03" * 8), dport=1194, when=2000),
        frame("203.0.113.9", "192.168.1.5",
              ovpn_control(8, session=b"\x04" * 8, acks=1), sport=1194,
              dport=40000, when=2001),
        # Control from an unknown session id must not join either.
        frame("192.168.1.5", "203.0.113.9",
              ovpn_control(4, session=b"\x09" * 8, payload=b"\x16\x03\x01"
                           + b"\x00" * 20), dport=1194, when=2002),
    ]
    sessions = analyze_frames(frames)["sessions"]
    assert len(sessions) == 2
    assert all(s.control == 0 for s in sessions)
