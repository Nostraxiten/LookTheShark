"""Simplified is simple, but it monitors 100% of what is there:
every device, attack, credential, file and domain, with no
"+N more" cut in any table."""
import re

from modules.frames import Frame
from modules.story import analyze_packets
from ui.presentation import render_story

CUT = re.compile(r"(\+\d+ more|and \d+ more|more devices)")


def _frame(when, mac, src, dst="10.0.0.1"):
    fr = Frame()
    fr.time = when
    fr.eth_src, fr.eth_dst, fr.eth_type = mac, "aa:bb:cc:dd:ee:ff", 0x0800
    fr.ip_src, fr.ip_dst, fr.ip_proto = src, dst, 17
    return fr


def _simplified(packets):
    text, *_ = analyze_packets(packets)
    return "\n".join(render_story(text, "simplified"))


def test_simplified_lists_every_device_with_name_ip_mac():
    packets = []
    for i in range(60):
        mac = f"02:00:00:00:{i // 256:02x}:{i % 256:02x}"
        fr = _frame(1000 + i, mac, f"10.0.1.{i + 1}", "224.0.0.251")
        fr.udp_sport = fr.udp_dport = 5353
        fr.dns_qname = f"device-{i:02d}.local"
        packets.append(fr)
    shown = _simplified(packets)
    devices = shown.split("Devices:")[1].split(
        "Users and passwords")[0]
    for i in range(60):
        assert f"device-{i:02d}.local" in devices
        assert f"10.0.1.{i + 1}" in devices
        assert f"02:00:00:00:00:{i:02x}" in devices
    assert not CUT.search(shown)


def test_simplified_lists_every_credential():
    packets = []
    for i in range(30):
        fr = _frame(2000 + i, "02:00:00:00:00:01", "10.0.2.5",
                    "10.0.2.9")
        fr.ip_proto = 6
        fr.tcp_sport, fr.tcp_dport, fr.tcp_flags = 40000 + i, 21, 0x18
        fr.payload = (f"USER user{i:02d}\r\nPASS pass{i:02d}\r\n"
                      .encode())
        fr.payload_len = len(fr.payload)
        packets.append(fr)
    shown = _simplified(packets)
    for i in range(30):
        assert f"user{i:02d}" in shown
        assert f"pass{i:02d}" in shown
    assert not CUT.search(shown)


def test_simplified_lists_every_attack():
    # One spoofer claiming 15 different IPs, each also claimed by
    # its real owner: 15 distinct ARP spoofing rows, none cut.
    packets = []
    when = 3000
    for i in range(15):
        claimed = f"10.0.3.{i + 1}"
        owner_mac = f"02:00:00:00:01:{i:02x}"
        for _ in range(3):
            fr = _frame(when, owner_mac, claimed)
            fr.eth_type = 0x0806
            fr.arp_op = 2
            fr.arp_hwsrc, fr.arp_psrc = owner_mac, claimed
            fr.arp_hwdst, fr.arp_pdst = "aa:bb:cc:dd:ee:ff", "10.0.0.1"
            packets.append(fr)
            when += 1
        for _ in range(25):
            fr = _frame(when, "02:00:00:00:02:99", "10.0.3.250")
            fr.eth_type = 0x0806
            fr.arp_op = 2
            fr.arp_hwsrc, fr.arp_psrc = "02:00:00:00:02:99", claimed
            fr.arp_hwdst, fr.arp_pdst = "aa:bb:cc:dd:ee:ff", "10.0.0.1"
            packets.append(fr)
            when += 1
    # The spoofer also speaks IP, so it has an address of its own.
    packets.append(_frame(when, "02:00:00:00:02:99", "10.0.3.250"))
    shown = _simplified(packets)
    attacks = shown.split("Attacks on the network:")[1].split(
        "Devices:")[0]
    assert attacks.count("ARP spoofing") >= 15
    for i in range(15):
        assert f"10.0.3.{i + 1}" in attacks
    assert not CUT.search(shown)


def test_simplified_lists_every_file_and_sender():
    packets = []
    when = 4000
    # 13 senders; the first sends 15 files. Both old caps (10
    # senders, 10 names per sender) would cut this.
    plan = [(0, 15)] + [(s, 1) for s in range(1, 13)]
    for sender, count in plan:
        for j in range(count):
            name = f"file-{sender:02d}-{j:02d}.txt"
            body = f"content {sender} {j}".encode()
            fr = _frame(when, f"02:00:00:00:03:{sender:02x}",
                        f"10.0.4.{sender + 1}", "10.0.4.200")
            fr.ip_proto = 6
            fr.tcp_sport, fr.tcp_dport, fr.tcp_flags = 80, 41000 + j, 0x18
            fr.payload = (b"HTTP/1.1 200 OK\r\n"
                          b"Content-Type: text/plain\r\n"
                          + f'Content-Disposition: attachment; '
                            f'filename="{name}"\r\n'.encode()
                          + f"Content-Length: {len(body)}\r\n\r\n"
                            .encode() + body)
            fr.payload_len = len(fr.payload)
            packets.append(fr)
            when += 1
    shown = _simplified(packets)
    files = shown.split("Files sent in plain sight:")[1].split(
        "Where each device goes:")[0]
    for sender, count in plan:
        assert f"10.0.4.{sender + 1}" in files
        for j in range(count):
            assert f"file-{sender:02d}-{j:02d}.txt" in files
    assert not CUT.search(shown)
