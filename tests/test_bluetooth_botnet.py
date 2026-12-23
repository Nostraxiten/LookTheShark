import struct

from modules.bluetooth import analyze_frames as analyze_bluetooth
from modules.botnet import analyze_frames as analyze_botnet
from modules.frames import Frame, parse_frame, read_frames
from modules.protocol_story import classify
from modules.story import analyze_packets

ADDR_WIRE = bytes.fromhex("fa2e076d0e00")
ADDR = "00:0e:6d:07:2e:fa"


def acl(l2cap_payload, cid=0x0001, handle=0x0029):
    l2cap = struct.pack("<HH", len(l2cap_payload), cid) + l2cap_payload
    return b"\x02" + struct.pack("<HH", 0x2000 | handle, len(l2cap)) + l2cap


def test_hci_inquiry_command_and_result():
    command = parse_frame(bytes.fromhex("01010405338b9e0800"), 187, 1000)
    assert command.bt_protocol == "Bluetooth HCI"
    assert "Inquiry" in command.bt_detail
    assert command.bt_direction == "host to controller"
    params = b"\x01" + ADDR_WIRE + b"\x01\x00\x00\x04\x02\x5a\x00\x00"
    event = parse_frame(b"\x04\x02" + bytes([len(params)]) + params, 187, 1001)
    assert event.bt_addr == ADDR
    assert ADDR in event.bt_detail
    assert event.bt_direction == "controller to host"


def test_hci_phdr_direction_matches_wireshark():
    raw = bytes.fromhex("01010405338b9e0800")
    sent = parse_frame(struct.pack(">I", 0) + raw, 201, 1000)
    received = parse_frame(struct.pack(">I", 1) + raw, 201, 1000)
    assert sent.bt_direction == "host to controller"
    assert received.bt_direction == "controller to host"


def test_l2cap_echo_att_and_smp():
    echo = parse_frame(acl(bytes([0x08, 0x01, 0x00, 0x00])), 187, 1000)
    assert echo.bt_l2cap_code == 0x08
    assert "Echo Request" in echo.bt_detail
    att = parse_frame(acl(b"\x12\x25\x00\x01\x02", cid=0x0004), 187, 1000)
    assert att.bt_protocol == "Bluetooth ATT"
    assert att.bt_att_opcode == 0x12
    assert "0x0025" in att.bt_detail
    smp = parse_frame(acl(bytes([0x01, 0x03, 0x00, 0x01, 0x10, 0x00, 0x00]),
                          cid=0x0006), 187, 1000)
    assert smp.bt_protocol == "Bluetooth SMP"
    assert smp.bt_pairing_io == 3
    assert "Just Works" in smp.bt_detail


def test_pin_and_link_key_values_are_not_repeated():
    pin_params = ADDR_WIRE + b"\x04" + b"1234" + b"\x00" * 12
    pin = parse_frame(b"\x01\x0d\x04" + bytes([len(pin_params)]) + pin_params,
                      187, 1000)
    assert pin.bt_pin_length == 4
    assert "1234" not in pin.bt_detail
    key = bytes(range(16))
    key_params = ADDR_WIRE + key + b"\x00"
    event = parse_frame(b"\x04\x18" + bytes([len(key_params)]) + key_params,
                        187, 1000)
    assert event.bt_link_key_type == 0
    assert key.hex() not in event.bt_detail


def test_malformed_bluetooth_frame_named():
    frame = parse_frame(bytes.fromhex("01130c056162"), 187, 1000)
    assert frame.bt_malformed
    assert "malformed" in frame.bt_detail
    result = analyze_bluetooth([frame])
    assert result["findings"][0].pattern == "bluetooth_malformed"


def test_hcidump_and_btsnoop_files(tmp_path):
    command = bytes.fromhex("01010405338b9e0800")
    event = bytes.fromhex("04010f00")
    hcidump = b""
    for incoming, payload in ((0, command), (1, event)):
        hcidump += struct.pack("<HBxII", len(payload), incoming,
                               1700000000, 123456) + payload
    path = tmp_path / "sample.cap"
    path.write_bytes(hcidump)
    frames, buckets = read_frames(str(path))
    assert len(frames) == 2
    assert buckets["protocol"]["bluetooth"] == 2
    assert frames[0].bt_direction == "host to controller"
    assert frames[1].bt_direction == "controller to host"
    btsnoop = b"btsnoop\x00" + struct.pack(">II", 1, 1002)
    for flags, payload in ((0, command), (1, event)):
        btsnoop += struct.pack(">IIIIq", len(payload), len(payload), flags,
                               0, 0x00DCDDB30F2F8000 + 1700000000000000)
        btsnoop += payload
    path = tmp_path / "sample.btsnoop"
    path.write_bytes(btsnoop)
    frames, _buckets = read_frames(str(path))
    assert len(frames) == 2
    assert frames[0].time == 1700000000
    assert frames[1].bt_direction == "controller to host"


def test_linux_monitor_new_index_and_acl():
    body = b"\x01\x00" + ADDR_WIRE + b"hci0\x00\x00\x00\x00"
    frame = parse_frame(struct.pack(">HH", 0, 0) + body, 254, 1000)
    assert frame.bt_addr == ADDR
    assert frame.bt_name == "hci0"
    acl_body = acl(bytes([0x08, 0x01, 0x00, 0x00]))[1:]
    frame = parse_frame(struct.pack(">HH", 0, 4) + acl_body, 254, 1000)
    assert frame.bt_l2cap_code == 0x08
    assert frame.bt_direction == "host to controller"


def test_ble_advertising_and_radio_phdr():
    ad = b"\x02\x01\x06" + b"\x05\x09Test" + b"\x03\x03\x0f\x18"
    payload = ADDR_WIRE + ad
    packet = bytes.fromhex("d6be898e") + bytes([0x00, len(payload)]) + payload
    packet += b"\x00\x00\x00"
    frame = parse_frame(packet, 251, 1000)
    assert frame.bt_protocol == "Bluetooth LE"
    assert frame.bt_addr == ADDR
    assert frame.bt_name == "Test"
    assert "0x180f" in frame.bt_uuids
    phdr = bytes([37, 0xC4, 0xA0, 0]) + struct.pack("<I", 0x8E89BED6)
    phdr += struct.pack("<H", 0x0002)
    frame = parse_frame(phdr + packet, 256, 1000)
    assert frame.bt_channel == 37
    assert frame.bt_rssi == -60


def test_bnep_inner_ip_is_read():
    ip_packet = bytearray(40)
    ip_packet[0] = 0x45
    struct.pack_into(">H", ip_packet, 2, 40)
    ip_packet[8] = 64
    ip_packet[9] = 6
    ip_packet[12:16] = bytes([192, 168, 44, 2])
    ip_packet[16:20] = bytes([192, 168, 44, 1])
    struct.pack_into(">HH", ip_packet, 20, 40000, 80)
    ip_packet[32] = 0x50
    ip_packet[33] = 0x02
    bnep = b"\x00" + bytes.fromhex("aabbccddeeff")
    bnep += bytes.fromhex("112233445566") + b"\x08\x00" + bytes(ip_packet)
    frame = parse_frame(acl(bnep, cid=0x0040), 187, 1000)
    assert frame.bt_protocol == "Bluetooth BNEP"
    assert frame.ip_src == "192.168.44.2"
    assert frame.tcp_dport == 80


def test_bluetooth_story_coverage_and_device():
    params = b"\x01" + ADDR_WIRE + b"\x01\x00\x00\x04\x02\x5a\x00\x00"
    frames = [parse_frame(b"\x04\x02" + bytes([len(params)]) + params,
                          187, 1000)]
    text, _findings, devices, _mails = analyze_packets(frames)
    assert "BLUETOOTH" in text
    assert "Bluetooth HCI: 1 packets" in text
    assert ADDR in devices
    assert devices[ADDR].bluetooth is True


def tcp(when, src, dst, sport, dport, flags=0x18, seq=1,
        mac="aa:bb:cc:dd:ee:01", payload=b""):
    frame = Frame()
    frame.time = when
    frame.eth_src = mac
    frame.eth_dst = "aa:bb:cc:dd:ee:02"
    frame.eth_type = 0x0800
    frame.ip_src = src
    frame.ip_dst = dst
    frame.ip_proto = 6
    frame.tcp_sport = sport
    frame.tcp_dport = dport
    frame.tcp_flags = flags
    frame.tcp_seq = seq
    frame.payload = payload
    frame.payload_len = len(payload)
    return frame


def udp(when, src, dst, sport, dport, payload):
    frame = Frame()
    frame.time = when
    frame.eth_src = "aa:bb:cc:dd:ee:01"
    frame.eth_dst = "aa:bb:cc:dd:ee:02"
    frame.eth_type = 0x0800
    frame.ip_src = src
    frame.ip_dst = dst
    frame.ip_proto = 17
    frame.udp_sport = sport
    frame.udp_dport = dport
    frame.payload = payload
    frame.payload_len = len(payload)
    return frame


def test_tcp_beacon_nonstandard_port_with_jitter():
    frames = [tcp(1000, "10.0.0.5", "203.0.113.9", 40000, 6251,
                  flags=0x02, seq=100)]
    when = 1001.0
    for index, interval in enumerate([60, 62, 58, 61, 59, 60, 63, 57,
                                      60, 61, 59, 60, 62, 58, 60]):
        frames.append(tcp(when, "10.0.0.5", "203.0.113.9", 40000, 6251,
                          seq=101 + index * 32, payload=b"x" * 32))
        when += interval
    result = analyze_botnet(frames)
    patterns = [finding.pattern for finding in result["findings"]]
    assert "c2_beacon" in patterns


def test_udp_beacon_periodic():
    frames = [udp(1000 + index * 55, "10.0.0.5", "203.0.113.9",
                  40000, 8399, b"\x01") for index in range(16)]
    result = analyze_botnet(frames)
    patterns = [finding.pattern for finding in result["findings"]]
    assert "c2_beacon" in patterns


def test_named_telemetry_on_known_port_is_not_c2():
    frames = [tcp(1000, "10.0.0.5", "203.0.113.9", 40000, 8883,
                  flags=0x02, seq=100)]
    frames += [tcp(1001 + index * 60, "10.0.0.5", "203.0.113.9",
                   40000, 8883, seq=101 + index * 16,
                   payload=b"y" * 16) for index in range(16)]
    result = analyze_botnet(frames, named_destinations={"203.0.113.9"})
    patterns = [finding.pattern for finding in result["findings"]]
    assert "periodic_beacon" in patterns
    assert "c2_beacon" not in patterns


def test_http_signature_outranks_irc_port():
    payload = (b"POST /?0123456789abcdef HTTP/1.1\r\n"
               b"Host: 203.0.113.9\r\nUser-Agent: Mozilla\r\n\r\n")
    frame = tcp(1000, "10.0.0.5", "203.0.113.9", 40000, 6667,
                payload=payload)
    info = classify(frame)
    assert info["proto"] == "HTTP"
    assert "6667" in info["detail"]


def test_irc_session_and_smtp_fanout_and_botnet_host():
    frames = []
    for index, line in enumerate([
            b"NICK bot123\r\n", b"USER bot 0 * :bot\r\n",
            b"JOIN #control\r\n", b"PRIVMSG #control :ready\r\n"]):
        frames.append(tcp(1000 + index, "10.0.0.5", "203.0.113.9",
                          40000, 6667, seq=index, payload=line))
    result = analyze_botnet(frames)
    assert "irc_c2" in [finding.pattern for finding in result["findings"]]
    frames = []
    for index in range(1000):
        dst = f"198.51.100.{index % 60 + 1}"
        frames.append(tcp(1000 + index * 0.01, "10.0.0.5", dst,
                          30000 + index, 25, flags=0x02, seq=index))
    for index in range(40):
        frames.append(tcp(2000 + index, "10.0.0.5",
                          f"203.0.113.{index + 1}", 31000 + index,
                          80, flags=0x02, seq=index))
    for dst, port in (("203.0.114.9", 6251), ("203.0.114.10", 5296)):
        frames.append(tcp(3000, "10.0.0.5", dst, 40000, port,
                          flags=0x02, seq=1))
        frames += [tcp(3001 + index * 60, "10.0.0.5", dst, 40000, port,
                       seq=2 + index * 8, payload=b"z" * 8)
                   for index in range(16)]
    result = analyze_botnet(frames)
    patterns = [finding.pattern for finding in result["findings"]]
    assert "smtp_spam_fanout" in patterns
    assert "botnet_host" in patterns


def test_release_name_is_exact():
    from ui.banner import RELEASE, VERSION
    assert VERSION == "4.0.0"
    assert RELEASE == "LookTheShark 4.0.0 Electricity"
