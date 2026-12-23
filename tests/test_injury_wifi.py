import struct

from modules import attacks
from modules.frames import parse_frame


def mac_bytes(text):
    return bytes(int(part, 16) for part in text.split(":"))


def dot11(subtype, addr1, addr2, addr3, body=b"", when=1700000000.0):
    fc = (subtype << 4)
    raw = struct.pack("<HH", fc, 0) + mac_bytes(addr1) + \
        mac_bytes(addr2) + mac_bytes(addr3) + struct.pack("<H", 0) + body
    return parse_frame(raw, 105, when)


def beacon(ssid, bssid, channel, security, when):
    tags = bytes([0, len(ssid)]) + ssid.encode()
    tags += bytes([3, 1, channel])
    if security == "rsn":
        tags += bytes([48, 4, 1, 0, 0, 0])
    body = bytes(8) + struct.pack("<HH", 100, 0x0431) + tags
    return dot11(8, "ff:ff:ff:ff:ff:ff", bssid, bssid, body, when)


def test_deauth_flood_and_radiotap():
    frames = []
    for index in range(30):
        frame = dot11(12, "ff:ff:ff:ff:ff:ff", "02:00:00:00:00:66",
                      "02:00:00:00:00:02", struct.pack("<H", 7),
                      1700000000.0 + index)
        frames.append(frame)
    found = attacks.detect_wifi(frames)
    assert "wifi_deauth" in [f.pattern for f in found]
    radiotap = struct.pack("<BBH", 0, 0, 8) + bytes(4)
    raw = radiotap + struct.pack("<HH", 12 << 4, 0) + bytes(18) + \
        struct.pack("<HH", 0, 7)
    frame = parse_frame(raw, 127, 1700000000.0)
    assert frame.wifi_subtype == 12
    assert frame.wifi_reason == 7


def test_evil_twin_mismatched_security():
    frames = [
        beacon("CorpWiFi", "02:00:00:00:00:02", 6, "rsn", 1700000000.0),
        beacon("CorpWiFi", "02:00:00:00:00:66", 6, "open", 1700000001.0),
    ]
    found = attacks.detect_wifi(frames)
    assert "evil_twin" in [f.pattern for f in found]


def test_wpa_handshake_messages():
    frames = []
    for index, (ack, mic, secure, install) in enumerate([
            (1, 0, 0, 0), (0, 1, 0, 0), (1, 1, 0, 1), (0, 1, 1, 0)]):
        key_info = (ack << 7) | (mic << 8) | (secure << 9) | \
            (install << 6)
        eapol = bytes([2, 3]) + struct.pack(">H", 95) + bytes([2]) + \
            struct.pack(">H", key_info) + bytes(90)
        body = bytes([0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]) + eapol
        fc = (2 << 2) | (8 << 4)
        raw = struct.pack("<HH", fc, 0) + \
            mac_bytes("02:00:00:00:00:01") + \
            mac_bytes("02:00:00:00:00:02") + \
            mac_bytes("02:00:00:00:00:02") + \
            struct.pack("<HH", 0, 0) + body
        frames.append(parse_frame(raw, 105, 1700000000.0 + index))
    assert [f.wifi_eapol for f in frames] == [1, 2, 3, 4]
    found = attacks.detect_wifi(frames)
    assert "wpa_handshake" in [f.pattern for f in found]


def test_pending_linktypes_parse():
    ip = bytes([0x45]) + bytes(19)
    assert parse_frame(ip, 228, 0).ip_src == "0.0.0.0"
    ip6 = bytes([0x60]) + bytes(39)
    assert parse_frame(ip6, 229, 0).ip6_src == "::"
    assert parse_frame(b"\x00\x21" + ip, 9, 0).ip_src == "0.0.0.0"
    assert parse_frame(b"\xff\x03\x00\x21" + ip, 50, 0).ip_src == \
        "0.0.0.0"
    nflog = bytes(20) + struct.pack("<HH", len(ip) + 4, 9) + ip
    assert parse_frame(nflog, 239, 0).ip_src == "0.0.0.0"
    usb = parse_frame(bytes(64) + b"hello", 220, 0)
    assert usb.link_protocol == "USB Linux mmapped"
    assert usb.payload == b"hello"
    zigbee = parse_frame(bytes([1, 0, 7]) + b"data", 195, 0)
    assert zigbee.link_protocol == "IEEE 802.15.4"
