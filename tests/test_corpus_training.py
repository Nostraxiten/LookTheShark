"""Lessons from the public corpus (Wireshark sample captures):
real traffic the tool used to misread, kept as synthetic tests so
the corpus itself never enters git."""
import struct

from modules.frames import Frame, read_frames
from modules.protocol_story import classify
from modules.story import analyze_packets

MAC = "aa:bb:cc:dd:ee:01"


def frame(tcp=None, udp=None, payload=b"", when=1000.0,
          src="10.0.0.5", dst="10.0.0.9", sport=40000, mac=MAC):
    fr = Frame()
    fr.time = when
    fr.eth_src, fr.eth_dst, fr.eth_type = mac, "aa:bb:cc:dd:ee:02", 0x0800
    fr.ip_src, fr.ip_dst = src, dst
    fr.ip_proto = 6 if tcp else 17 if udp else -1
    if tcp:
        fr.tcp_sport, fr.tcp_dport = sport, tcp
        fr.tcp_flags = 0x18
    if udp:
        fr.udp_sport, fr.udp_dport = sport, udp
    fr.payload, fr.payload_len = payload, len(payload)
    return fr


def test_smb_magic_after_netbios_header_is_valid():
    payload = b"\x00\x00\x00\x9b\xffSMBr" + b"\x00" * 40
    info = classify(frame(tcp=445, payload=payload))
    assert info["valid"] is True and info["proto"] == "SMB2/3"


def test_smb3_encrypted_transform_is_valid():
    payload = b"\x00\x00\x01\x00\xfdSMB" + b"\x00" * 60
    info = classify(frame(tcp=445, payload=payload))
    assert info["valid"] is True
    assert "encrypted" in info["detail"]


def test_ssh_banner_on_ephemeral_port_is_ssh():
    info = classify(frame(tcp=41560, sport=29418,
                          payload=b"SSH-2.0-OpenSSH_9.6\r\n"))
    assert info["proto"] == "SSH/SFTP" and info["valid"] is True


def test_ssh_encrypted_segment_is_not_malformed():
    info = classify(frame(tcp=22, payload=bytes(range(64))))
    assert info["valid"] is True


def test_dtls_record_on_ephemeral_udp_is_dtls():
    payload = b"\x16\xfe\xfd" + b"\x00" * 10 + b"\x00\x05hello"
    info = classify(frame(udp=49191, sport=48809, payload=payload))
    assert info["proto"] == "DTLS" and info["status"] == "encrypted"


def test_irc_real_commands_are_valid():
    for payload in (b"ISON alice bob\r\n", b"WHO #channel\r\n",
                    b":server 303 me :alice\r\n"):
        info = classify(frame(tcp=6667, payload=payload))
        assert info["valid"] is True, payload


def test_mysql_tls_upgrade_is_valid():
    payload = b"\x16\x03\x03\x00\x40" + b"\x00" * 64
    info = classify(frame(tcp=3306, payload=payload))
    assert info["valid"] is True


def test_telnet_iac_negotiation_is_valid():
    payload = b"\xff\xfb\x01\xff\xfb\x03login: "
    info = classify(frame(tcp=23, payload=payload))
    assert info["valid"] is True


def test_continuation_of_confirmed_flow_is_not_malformed():
    good = frame(tcp=389, payload=b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03"
                 b"\x04\x00\x80\x00", when=1000.0)
    continuation = frame(tcp=389, payload=b"\x04\x82\x10\x00binary-result",
                         when=1001.0)
    text, *_ = analyze_packets([good, continuation])
    assert "LDAP (malformed)" not in text
    assert "continuation segment of a confirmed LDAP flow" in text


def test_arp_storm_is_an_attack():
    frames = []
    for i in range(150):
        fr = Frame()
        fr.time = 1000.0 + i * 0.1
        fr.eth_src, fr.eth_type = MAC, 0x0806
        fr.arp_op = 1
        fr.arp_hwsrc = MAC
        fr.arp_psrc = "10.0.0.5"
        fr.arp_pdst = f"10.0.1.{i % 100}"
        frames.append(fr)
    text, findings, _devices, _mails = analyze_packets(frames)
    assert "ARP storm" in text
    assert any(f.pattern == "arp_storm" for f in findings)


def test_slammer_shape_is_an_attack():
    payload = b"\x04" + b"\x01" * 375
    text, findings, _devices, _mails = analyze_packets(
        [frame(udp=1434, payload=payload)])
    assert "SQL Slammer" in text
    assert any(f.pattern == "slammer" for f in findings)


def test_isp_hostname_is_not_dns_exfiltration():
    frames = []
    for i in range(6):
        fr = frame(udp=53, payload=b"\x00" * 12, when=1000.0 + i)
        fr.dns_qname = f"host86-128-100-{i}.range86-128.btcentralplus.com"
        fr.dns_id = i
        frames.append(fr)
    text, findings, _devices, _mails = analyze_packets(frames)
    assert "exfiltrates data over DNS" not in text
    assert not any(f.pattern == "dns_exfiltration" for f in findings)


def test_encoded_dns_labels_still_exfiltration():
    frames = []
    for i in range(6):
        fr = frame(udp=53, payload=b"\x00" * 12, when=1000.0 + i)
        fr.dns_qname = ("aGVsbG8gd29ybGRoZWxsb3dvcmxk"[:24] +
                        f"{i:02x}.evil.example")
        fr.dns_id = i
        frames.append(fr)
    text, findings, _devices, _mails = analyze_packets(frames)
    assert any(f.pattern == "dns_exfiltration" for f in findings)


def test_netmon_cap_is_read(tmp_path):
    # Synthetic NetMon 2.0 file: 128-byte header, one Ethernet frame
    # record, frame table pointing at it.
    packet = (bytes.fromhex("aabbccddee02") + bytes.fromhex("aabbccddee01")
              + struct.pack(">H", 0x0800)
              + struct.pack(">BBHHHBBH", 0x45, 0, 28, 1, 0, 64, 17, 0)
              + bytes([10, 0, 0, 5]) + bytes([10, 0, 0, 9])
              + struct.pack(">HHHH", 40000, 123, 8, 0))
    record = struct.pack("<QII", 0, len(packet), len(packet)) + packet
    header = bytearray(128)
    header[0:4] = b"GMBU"
    header[4], header[5] = 0, 2
    struct.pack_into("<H", header, 6, 1)          # Ethernet
    struct.pack_into("<HHHHHHHH", header, 8,
                     2026, 12, 3, 16, 22, 0, 0, 0)
    table_off = 128 + len(record)
    struct.pack_into("<II", header, 24, table_off, 4)
    path = tmp_path / "synthetic.cap"
    path.write_bytes(bytes(header) + record + struct.pack("<I", 128))
    frames, buckets = read_frames(str(path))
    assert len(frames) == 1
    assert frames[0].ip_src == "10.0.0.5"
    assert frames[0].udp_dport == 123
    assert buckets["protocol"]["udp"] == 1


def test_vnc_banner_and_tftp_transfer_ports():
    info = classify(frame(tcp=55617, sport=5901, payload=b"RFB 003.008\n"))
    assert info["proto"] == "VNC"
    info = classify(frame(udp=50618, sport=3445,
                          payload=b"\x00\x03\x00\x01" + b"x" * 100))
    assert info["proto"] == "TFTP"


def test_lldp_and_stp_enter_coverage():
    lldp = Frame()
    lldp.time, lldp.eth_src, lldp.eth_dst = 1000.0, MAC, "01:80:c2:00:00:0e"
    lldp.eth_type = 0x88CC
    lldp.payload = b"\x02\x07\x04" + bytes.fromhex("aabbccddee01") + b"\x04\x04\x05eth0\x00\x00"
    lldp.payload_len = len(lldp.payload)
    text, *_ = analyze_packets([lldp])
    assert "LLDP: 1 packets" in text
    stp = Frame()
    stp.time, stp.eth_src, stp.eth_dst = 1000.0, MAC, "01:80:c2:00:00:00"
    stp.eth_type = 0x26
    stp.payload = b"\x42\x42\x03" + b"\x00" * 32
    stp.payload_len = len(stp.payload)
    text, *_ = analyze_packets([stp])
    assert "STP (spanning tree): 1 packets" in text


def test_overlapping_fragments_are_teardrop():
    frames = []
    for offset, more, size in ((0, True, 36), (24, False, 4)):
        fr = frame(udp=53, payload=b"", when=1000.0 + offset)
        fr.ip_id, fr.ip_frag_offset, fr.ip_frag_more = 7, offset, more
        fr.ip_payload = b"x" * size
        frames.append(fr)
    text, findings, _d, _m = analyze_packets(frames)
    assert "teardrop" in text
    assert any(f.pattern == "teardrop" for f in findings)
