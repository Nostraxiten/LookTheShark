import struct

from modules.frames import parse_frame, read_frames


def ethernet_ipv4_udp():
    udp = struct.pack(">HHHH", 5353, 5353, 12, 0) + b"\x00\x00\x00\x00"
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0,
                     255, 17, 0, bytes([192, 168, 11, 27]),
                     bytes([224, 0, 0, 251]))
    return (bytes.fromhex("01005e0000fb") +
            bytes.fromhex("d4a33d97606d") +
            struct.pack(">H", 0x0800) + ip + udp)


def mpacket(smd, mdata):
    if smd in (0x61, 0x52, 0x9E, 0x2A):
        return b"\x55" * 6 + bytes([smd, 0xE6]) + mdata + b"\x11\x22\x33\x44"
    return b"\x55" * 7 + bytes([smd]) + mdata + b"\x11\x22\x33\x44"


def test_express_mpacket_unwraps_ethernet():
    raw = mpacket(0xD5, ethernet_ipv4_udp())
    frame = parse_frame(raw, 274, 1000.0)
    assert frame.link_protocol == "IEEE 802.3br mPacket"
    assert frame.link_detail == "SMD-E express"
    assert frame.length == len(raw)
    assert frame.eth_dst == "01:00:5e:00:00:fb"
    assert frame.eth_src == "d4:a3:3d:97:60:6d"
    assert frame.eth_type == 0x0800
    assert frame.ip_src == "192.168.11.27"
    assert frame.ip_dst == "224.0.0.251"
    assert frame.udp_sport == 5353
    assert frame.udp_dport == 5353


def test_shortened_preamble_express_unwraps_ethernet():
    raw = b"\x55" * 6 + b"\xd5" + ethernet_ipv4_udp() + b"\x11\x22\x33\x44"
    frame = parse_frame(raw, 274, 0.0)
    assert frame.link_detail == "SMD-E express"
    assert frame.eth_src == "d4:a3:3d:97:60:6d"
    assert frame.ip_src == "192.168.11.27"


def test_initial_fragment_with_ethernet_header_unwraps():
    frame = parse_frame(mpacket(0xE6, ethernet_ipv4_udp()[:34]), 274, 0.0)
    assert frame.link_detail == "SMD-S0 initial fragment"
    assert frame.eth_src == "d4:a3:3d:97:60:6d"
    assert frame.ip_src == "192.168.11.27"


def test_continuation_fragment_is_named_without_ethernet():
    frame = parse_frame(mpacket(0x2A, bytes(range(40))), 274, 0.0)
    assert frame.link_protocol == "IEEE 802.3br mPacket"
    assert frame.link_detail == "SMD-C3 continuation fragment #0, 40 bytes mData"
    assert frame.eth_src == ""
    assert frame.ip_src == ""
    assert frame.payload == bytes(range(40))
    assert frame.payload_len == 40


def test_verify_and_respond_are_named():
    verify = parse_frame(mpacket(0x07, bytes(60)), 274, 0.0)
    respond = parse_frame(mpacket(0x19, bytes(60)), 274, 0.0)
    assert verify.link_detail == "SMD-V verify, 60 bytes mData"
    assert respond.link_detail == "SMD-R respond, 60 bytes mData"
    assert verify.eth_src == ""


def test_short_initial_fragment_does_not_invent_ethernet():
    frame = parse_frame(mpacket(0x4C, b"\x01\x02\x03"), 274, 0.0)
    assert frame.link_detail == \
        "SMD-S1 initial fragment without complete Ethernet header"
    assert frame.eth_src == ""
    assert frame.payload == b"\x01\x02\x03"


def test_unknown_smd_is_named_not_raised():
    frame = parse_frame(b"\x55" * 7 + b"\xff" + bytes(60) + bytes(4),
                        274, 0.0)
    assert frame.link_protocol == "IEEE 802.3br mPacket"
    assert frame.link_detail == "mPacket malformed preamble or unknown SMD"
    assert frame.eth_src == ""


def test_truncated_mpacket_is_named_not_raised():
    frame = parse_frame(b"\x55\x55\x55", 274, 0.0)
    assert frame.link_detail == "mPacket truncated before mData and CRC"
    assert frame.payload_len == 3


def test_read_frames_counts_mpacket_fragments(tmp_path):
    packets = [mpacket(0xD5, ethernet_ipv4_udp()),
               mpacket(0x61, bytes(40)),
               mpacket(0x07, bytes(60))]
    path = tmp_path / "mpacket.pcap"
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0,
                             65535, 274))
        for index, packet in enumerate(packets):
            fh.write(struct.pack("<IIII", index, 0, len(packet),
                                 len(packet)))
            fh.write(packet)
    frames, buckets = read_frames(str(path))
    assert len(frames) == 3
    assert frames[0].ip_src == "192.168.11.27"
    assert buckets["protocol"]["udp"] == 1
    assert buckets["protocol"]["mpacket"] == 2
