"""Every protocol family Nox listed: translated, encrypted-counted,
or named as not translated. Nothing known stays silent."""
import struct

from modules.frames import Frame
from modules.protocol_story import classify
from modules.story import analyze_packets

MAC = "aa:bb:cc:dd:ee:01"


def frame(tcp=None, udp=None, proto=-1, payload=b"", eth_type=0x0800, when=1000.0):
    fr = Frame()
    fr.time = when
    fr.eth_src, fr.eth_dst, fr.eth_type = MAC, "aa:bb:cc:dd:ee:02", eth_type
    fr.ip_src, fr.ip_dst = "10.0.0.5", "10.0.0.9"
    fr.ip_proto = proto
    if tcp:
        fr.tcp_sport, fr.tcp_dport = 40000, tcp
        fr.tcp_flags = 0x18
    if udp:
        fr.udp_sport, fr.udp_dport = 40000, udp
    fr.payload, fr.payload_len = payload, len(payload)
    return fr


CASES = [
    # (kwargs, expected proto, expected detail fragment)
    (dict(udp=88, payload=b"\x6a\x81\x00EXAMPLE.LAN\x00alice\x00krbtgt"), "Kerberos", "EXAMPLE.LAN"),
    (dict(tcp=389, payload=b"0\x84\x00\x00\x00\x00cn=alice,dc=example,dc=lan\x00password123"), "LDAP", "cn=alice"),
    (dict(tcp=636, payload=b"\x16\x03\x03\x00\x40" + b"\x00" * 60), "LDAPS", "encrypted"),
    (dict(udp=1812, payload=bytes([1, 7]) + struct.pack(">H", 27) + b"\x00" * 16 + bytes([1, 7]) + b"alice"), "RADIUS", "Access-Request for user alice"),
    (dict(tcp=49, payload=bytes([0xc0, 1, 1, 0]) + b"\x00" * 8), "TACACS+", "authentication"),
    (dict(tcp=465, payload=b"\x16\x03\x03\x00\x40" + b"\x00" * 60), "SMTPS", "encrypted"),
    (dict(tcp=993, payload=b"\x16\x03\x03\x00\x40" + b"\x00" * 60), "IMAPS", "encrypted"),
    (dict(tcp=995, payload=b"\x16\x03\x03\x00\x40" + b"\x00" * 60), "POP3S", "encrypted"),
    (dict(tcp=443, payload=b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), "HTTP/2", "preface"),
    (dict(tcp=80, payload=b"GET /chat HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: abc\r\n\r\n"), "WebSocket", "upgrade"),
    (dict(tcp=50051, payload=b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), "HTTP/2", "preface"),
    (dict(udp=443, payload=b"\xc0\x00\x00\x00\x01\x08" + b"\x00" * 20), "QUIC/HTTP/3", "QUIC long header"),
    (dict(tcp=22, payload=b"SSH-2.0-OpenSSH_9.6\r\n"), "SSH/SFTP", "OpenSSH"),
    (dict(tcp=445, payload=b"\x00\x00\x00\x40\xfeSMB" + b"\x00" * 8 + struct.pack("<H", 5) + b"\\\\server\\share"), "SMB2/3", "SMB2 command 5"),
    (dict(tcp=2049, payload=b"\x80\x00\x00\x28" + struct.pack(">IIIIII", 0x1234, 0, 2, 100003, 3, 1)), "NFS/RPC", "NFS v3"),
    (dict(tcp=3306, payload=b"\x20\x00\x00\x00\x03SELECT * FROM users"), "MySQL", "SELECT"),
    (dict(tcp=5432, payload=b"Q\x00\x00\x00\x10SELECT 1\x00"), "PostgreSQL", "SELECT 1"),
    (dict(tcp=6379, payload=b"*2\r\n$4\r\nAUTH\r\n$8\r\npassword\r\n"), "Redis", "AUTH"),
    (dict(tcp=27017, payload=b"\x00" * 16 + b"admin.users\x00find\x00"), "MongoDB", "admin.users"),
    (dict(udp=123, payload=bytes([0x23, 2]) + b"\x00" * 46), "NTP", "client request"),
    (dict(udp=161, payload=b"0\x26\x02\x01\x01\x04\x06public\xa0\x19"), "SNMP", "community public"),
    (dict(udp=514, payload=b"<13>Jan  1 host sshd: Accepted password for alice"), "Syslog", "Accepted password"),
    (dict(tcp=1883, payload=b"\x30\x10\x00\x09home/temp21.5"), "MQTT", "PUBLISH topic home/temp"),
    (dict(udp=5683, payload=bytes([0x40, 1, 0, 1]) + b"\xb8sensors\x04temp"), "CoAP", "GET"),
    (dict(tcp=5672, payload=b"AMQP\x00\x00\x09\x01"), "AMQP", "AMQP 0.9.1"),
    (dict(tcp=502, payload=struct.pack(">HHHBB", 1, 0, 6, 7, 3) + b"\x00\x00\x00\x02"), "Modbus TCP", "read holding registers unit 7"),
    (dict(tcp=20000, payload=b"\x05\x64\x05\xc0" + struct.pack("<HH", 10, 20)), "DNP3", "10 -> 20"),
    (dict(tcp=4840, payload=b"HELF\x00\x00\x00\x00opc.tcp://plc:4840"), "OPC UA", "opc.tcp://plc:4840"),
    (dict(udp=47808, payload=bytes([0x81, 0x0b, 0, 12]) + b"\x00" * 8), "BACnet/IP", "original-broadcast"),
    (dict(tcp=179, payload=b"\xff" * 16 + struct.pack(">HB", 19, 4)), "BGP", "KEEPALIVE"),
    (dict(proto=89, payload=bytes([2, 1]) + b"\x00" * 2 + bytes([10, 0, 0, 1, 0, 0, 0, 0]) + b"\x00" * 12), "OSPF", "Hello router 10.0.0.1"),
    (dict(proto=112, payload=bytes([0x21, 5, 100, 1]) + b"\x00" * 4), "VRRP", "VRID 5 priority 100"),
    (dict(udp=5060, payload=b"INVITE sip:bob@example SIP/2.0\r\nFrom: alice\r\n\r\n"), "SIP", "INVITE"),
    (dict(udp=9999, payload=bytes([0x80, 0]) + struct.pack(">H", 42) + b"\x00" * 8), "RTP", "payload type 0"),
    (dict(udp=3478, payload=struct.pack(">HH", 1, 0) + b"\x21\x12\xa4\x42" + b"\x00" * 12), "STUN/TURN", "Binding Request"),
    (dict(proto=47, payload=struct.pack(">HH", 0, 0x0800) + b"\x45" + b"\x00" * 19), "GRE", "ethertype 0x0800"),
    (dict(udp=4789, payload=b"\x08\x00\x00\x00" + (100).to_bytes(3, "big") + b"\x00\xaa\xbb\xcc\xdd\xee\xff"), "VXLAN", "VNI 100"),
    (dict(udp=6081, payload=b"\x00\x00\x65\x58" + (200).to_bytes(3, "big") + b"\x00"), "Geneve", "VNI 200"),
    (dict(udp=51820, payload=bytes([1, 0, 0, 0]) + b"\x00" * 100), "WireGuard", "handshake initiation"),
    (dict(udp=1194, payload=bytes([0x38]) + b"\x00" * 40), "OpenVPN", "opcode 7"),
    (dict(proto=50, payload=struct.pack(">I", 0xdead) + b"\x00" * 20), "IPsec ESP", "SPI 0xdead"),
]


def test_every_family_classifies():
    for kwargs, proto, fragment in CASES:
        info = classify(frame(**kwargs))
        assert info is not None, kwargs
        assert info["proto"] == proto, (kwargs, info)
        assert fragment in info["detail"], (kwargs, info)


def test_story_tells_families_and_coverage():
    packets = [frame(when=1000 + i, **kwargs) for i, (kwargs, _, _) in enumerate(CASES)]
    text, findings, devices, mails = analyze_packets(packets)
    assert "PROTOCOL COVERAGE" in text
    for _, proto, _ in CASES:
        assert proto in text, proto
    assert "Kerberos to 10.0.0.9" in text
    assert "encrypted, content not readable" in text or "content encrypted" in text


def test_unknown_protocol_is_counted_not_silent():
    text, *_ = analyze_packets([frame(udp=9998, payload=b"\x01\x02\x03\x04" * 4)])
    # RTP-shaped or untranslated: either way it is named, never dropped.
    assert "RTP" in text or "PRESENT BUT NOT TRANSLATED" in text
    text2, *_ = analyze_packets([frame(tcp=31337, payload=b"\x01\x02\x03\x04" * 4)])
    assert "PRESENT BUT NOT TRANSLATED" in text2


def test_aggregation_threshold_10():
    packets = [frame(udp=514, payload=f"<13>log line number {i}".encode(),
                     when=1000 + i) for i in range(30)]
    text, *_ = analyze_packets(packets)
    assert "aggregated so the story stays readable (threshold 10)" in text
    assert text.count("Syslog to 10.0.0.9") <= 4
