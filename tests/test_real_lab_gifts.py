"""Real-lab stumbles: normal DNS story, empty FTP PASS, sequential
header fields, SYN-only probes. Synthetic frames, generic rules."""
from modules.covert import hunt
from modules.frames import Frame
from modules.story import analyze_packets

MAC = "aa:bb:cc:dd:ee:01"


def frame(tcp=None, udp=None, payload=b"", when=1000.0, flags=0x18,
          src="10.0.0.5", dst="10.0.0.9", dns_qname="", ip_id=-1, ttl=64):
    fr = Frame()
    fr.time = when
    fr.eth_src, fr.eth_dst, fr.eth_type = MAC, "aa:bb:cc:dd:ee:02", 0x0800
    fr.ip_src, fr.ip_dst, fr.ip_proto = src, dst, 6 if tcp else 17
    fr.ip_id, fr.ip_ttl = ip_id, ttl
    if tcp:
        fr.tcp_sport, fr.tcp_dport, fr.tcp_flags = 40000, tcp, flags
    if udp:
        fr.udp_sport, fr.udp_dport = 40000, udp
    fr.payload, fr.payload_len = payload, len(payload)
    fr.dns_qname = dns_qname
    return fr


def story_text(result):
    return result[0]


def test_normal_dns_is_story_not_silence():
    packets = [frame(udp=53, payload=b"\x00" * 30, when=1000 + i,
                     dns_qname="example.org") for i in range(3)]
    result = analyze_packets(packets)
    assert "asks DNS" in story_text(result)
    assert "example.org x3" in story_text(result)


def test_ftp_empty_pass_does_not_eat_quit():
    packets = [
        frame(tcp=21, payload=b"USER anonymous\r\n", when=1000),
        frame(tcp=21, payload=b"PASS\r\n", when=1001),
        frame(tcp=21, payload=b"QUIT\r\n", when=1002),
    ]
    text = story_text(analyze_packets(packets))
    assert "empty password" in text
    assert "cleartext password QUIT" not in text


def test_sequential_ip_ids_are_not_a_covert_channel():
    packets = [frame(tcp=443, payload=b"\x16\x03\x01" + b"x" * 40,
                     when=1000 + i * 0.01, ip_id=0x3000 + i * 7)
               for i in range(60)]
    titles = [f["title"] for f in hunt(packets)]
    assert not any("IP ID field carries" in t for t in titles)


def test_syn_only_probe_is_not_service_use():
    packets = [frame(tcp=3306, payload=b"", when=1000 + i, flags=0x02)
               for i in range(3)]
    text = story_text(analyze_packets(packets))
    assert "MySQL to" not in text


def test_arp_probe_zero_is_not_spoofing():
    packets = []
    for i in range(4):
        fr = frame(when=1000 + i)
        fr.ip_src = fr.ip_dst = ""
        fr.arp_op = 1
        fr.arp_hwsrc = MAC
        fr.arp_psrc = "0.0.0.0"
        fr.arp_pdst = "10.0.0.5"
        packets.append(fr)
    text = story_text(analyze_packets(packets))
    assert "announces 0.0.0.0" not in text
