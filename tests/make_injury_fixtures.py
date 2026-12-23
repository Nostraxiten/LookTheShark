import os
import random
import struct

from scapy.all import (ARP, DNS, DNSQR, DNSRR, Ether, ICMP, IP, IPv6, Raw,
                       TCP, UDP, wrpcap)
from scapy.layers.inet6 import ICMPv6ND_RA, ICMPv6NDOptPrefixInfo

OUT = os.path.join(os.path.dirname(__file__), "fixtures", "injury")
BASE = 1700000000.0
CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"
ATTACKER_MAC = "02:00:00:00:00:66"


def stamp(packets, start=BASE, step=0.1):
    for index, packet in enumerate(packets):
        packet.time = start + index * step
    return packets


def syn_flood():
    packets = []
    for index in range(3000):
        src = f"198.51.{index // 250}.{index % 250 + 1}"
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src=src, dst="192.0.2.10") /
                       TCP(sport=1024 + index % 60000, dport=80, flags="S",
                           seq=index))
    return stamp(packets, step=0.001)


def ssh_bruteforce():
    packets = []
    for index in range(60):
        sport = 40000 + index
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.10") /
                       TCP(sport=sport, dport=22, flags="S", seq=1000))
        packets.append(Ether(src=SERVER_MAC, dst=ATTACKER_MAC) /
                       IP(src="192.0.2.10", dst="192.0.2.66") /
                       TCP(sport=22, dport=sport, flags="SA", seq=2000,
                           ack=1001))
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.10") /
                       TCP(sport=sport, dport=22, flags="A", seq=1001,
                           ack=2001))
        packets.append(Ether(src=SERVER_MAC, dst=ATTACKER_MAC) /
                       IP(src="192.0.2.10", dst="192.0.2.66") /
                       TCP(sport=22, dport=sport, flags="PA", seq=2001,
                           ack=1001) / Raw(b"SSH-2.0-OpenSSH_9.6\r\n"))
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.10") /
                       TCP(sport=sport, dport=22, flags="R", seq=1001))
    return stamp(packets, step=0.05)


def icmp_tunnel():
    rng = random.Random(42)
    packets = []
    for index in range(200):
        payload = bytes(rng.randrange(256) for _ in range(900))
        packets.append(Ether(src=CLIENT_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.50", dst="198.51.100.9") /
                       ICMP(type=8, id=0x1234, seq=index) / Raw(payload))
    return stamp(packets, step=0.05)


def llmnr_nbns_poisoning():
    packets = []
    for index in range(20):
        name = f"fileserver{index}".encode()
        packets.append(Ether(src=CLIENT_MAC, dst="01:00:5e:00:00:fc") /
                       IP(src="192.0.2.50", dst="224.0.0.252") /
                       UDP(sport=50000 + index, dport=5355) /
                       DNS(id=1000 + index, rd=1,
                           qd=DNSQR(qname=name, qtype="A")))
        packets.append(Ether(src=ATTACKER_MAC, dst=CLIENT_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.50") /
                       UDP(sport=5355, dport=50000 + index) /
                       DNS(id=1000 + index, qr=1, aa=1,
                           qd=DNSQR(qname=name, qtype="A"),
                           an=DNSRR(rrname=name, type="A", ttl=30,
                                    rdata="192.0.2.66")))
        packets.append(Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff") /
                       IP(src="192.0.2.50", dst="192.0.2.255") /
                       UDP(sport=137, dport=137) /
                       Raw(struct.pack(">HHHHHH", 2000 + index, 0x0110,
                                       1, 0, 0, 0) +
                           bytes([32]) +
                           b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
                           b"\x00\x00\x20\x00\x01"))
        packets.append(Ether(src=ATTACKER_MAC, dst=CLIENT_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.50") /
                       UDP(sport=137, dport=137) /
                       Raw(struct.pack(">HHHHHH", 2000 + index, 0x8500,
                                       1, 1, 0, 0) +
                           bytes([32]) +
                           b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
                           b"\x00\x00\x20\x00\x01" +
                           b"\xc0\x0c\x00\x20\x00\x01\x00\x00\x00\x1e" +
                           b"\x00\x06\x60\x00" +
                           bytes([192, 0, 2, 66])))
    return stamp(packets, step=0.05)


def ipv6_portscan():
    packets = []
    for index, port in enumerate(range(1, 101)):
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IPv6(src="2001:db8::66", dst="2001:db8::10") /
                       TCP(sport=40000, dport=port, flags="S", seq=index))
    return stamp(packets, step=0.01)


def rogue_ra():
    packets = []
    for index in range(30):
        packets.append(
            Ether(src=ATTACKER_MAC, dst="33:33:00:00:00:01") /
            IPv6(src="fe80::66", dst="ff02::1", hlim=255) /
            ICMPv6ND_RA(routerlifetime=1800) /
            ICMPv6NDOptPrefixInfo(prefix="2001:db8:66::", prefixlen=64,
                                  validlifetime=3600,
                                  preferredlifetime=3600))
    return stamp(packets, step=0.5)


def sqli_sqlmap():
    packets = []
    for index in range(40):
        sport = 41000 + index
        request = (
            f"GET /item?id={index}%20UNION%20SELECT%20user,password"
            f"%20FROM%20users-- HTTP/1.1\r\nHost: 192.0.2.10\r\n"
            "User-Agent: sqlmap/1.8#stable (https://sqlmap.org)\r\n"
            "Connection: close\r\n\r\n").encode()
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.10") /
                       TCP(sport=sport, dport=80, flags="S", seq=1000))
        packets.append(Ether(src=SERVER_MAC, dst=ATTACKER_MAC) /
                       IP(src="192.0.2.10", dst="192.0.2.66") /
                       TCP(sport=80, dport=sport, flags="SA", seq=2000,
                           ack=1001))
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.10") /
                       TCP(sport=sport, dport=80, flags="PA", seq=1001,
                           ack=2001) / Raw(request))
        packets.append(Ether(src=SERVER_MAC, dst=ATTACKER_MAC) /
                       IP(src="192.0.2.10", dst="192.0.2.66") /
                       TCP(sport=80, dport=sport, flags="PA", seq=2001,
                           ack=1001 + len(request)) /
                       Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
    return stamp(packets, step=0.05)


def ssh_bruteforce_jitter():
    rng = random.Random(7)
    packets = []
    when = BASE
    for index in range(15):
        sport = 42000 + index
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.10") /
                       TCP(sport=sport, dport=22, flags="S", seq=1000))
        packets[-1].time = when
        packets.append(Ether(src=SERVER_MAC, dst=ATTACKER_MAC) /
                       IP(src="192.0.2.10", dst="192.0.2.66") /
                       TCP(sport=22, dport=sport, flags="SA", seq=2000,
                           ack=1001))
        packets[-1].time = when + 0.05
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.10") /
                       TCP(sport=sport, dport=22, flags="PA", seq=1001,
                           ack=2001) / Raw(bytes(range(32))))
        packets[-1].time = when + 0.1
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.10") /
                       TCP(sport=sport, dport=22, flags="R", seq=1033))
        packets[-1].time = when + 0.15
        when += rng.uniform(20, 140)
    return packets


def ssh_bruteforce_single():
    rng = random.Random(11)
    packets = [Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
               IP(src="192.0.2.66", dst="192.0.2.10") /
               TCP(sport=43000, dport=22, flags="S", seq=1000),
               Ether(src=SERVER_MAC, dst=ATTACKER_MAC) /
               IP(src="192.0.2.10", dst="192.0.2.66") /
               TCP(sport=22, dport=43000, flags="SA", seq=2000, ack=1001),
               Ether(src=SERVER_MAC, dst=ATTACKER_MAC) /
               IP(src="192.0.2.10", dst="192.0.2.66") /
               TCP(sport=22, dport=43000, flags="PA", seq=2001,
                   ack=1001) / Raw(b"SSH-2.0-OpenSSH_9.6\r\n")]
    when = BASE + 1
    seq = 1001
    ack = 2022
    for index in range(15):
        size = rng.choice([32, 40, 48])
        packet = (Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                  IP(src="192.0.2.66", dst="192.0.2.10") /
                  TCP(sport=43000, dport=22, flags="PA", seq=seq,
                      ack=ack) / Raw(bytes([index]) * size))
        packet.time = when
        packets.append(packet)
        seq += size
        reply = (Ether(src=SERVER_MAC, dst=ATTACKER_MAC) /
                 IP(src="192.0.2.10", dst="192.0.2.66") /
                 TCP(sport=22, dport=43000, flags="PA", seq=ack,
                     ack=seq) / Raw(bytes([200 + index]) * 48))
        reply.time = when + rng.uniform(0.5, 2.0)
        packets.append(reply)
        ack += 48
        when += rng.uniform(15, 90)
    for index, packet in enumerate(packets[:3]):
        packet.time = BASE + index * 0.05
    return packets


def stealth_fin_scan():
    packets = []
    for index, port in enumerate(range(1, 41)):
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.10") /
                       TCP(sport=44000, dport=port, flags="F",
                           seq=index, window=0))
    return stamp(packets, step=0.02)


def synflood_lowrate():
    packets = []
    for index in range(400):
        src = f"198.51.{index // 250}.{index % 250 + 1}"
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src=src, dst="192.0.2.10") /
                       TCP(sport=1024 + index, dport=80, flags="S",
                           seq=index))
    return stamp(packets, step=0.02)


def udp_icmp_lowflood():
    packets = []
    for index in range(400):
        src = f"198.51.{index // 250}.{index % 250 + 1}"
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src=src, dst="192.0.2.10") /
                       UDP(sport=1024 + index, dport=53) /
                       Raw(b"x" * 64))
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src=src, dst="192.0.2.11") /
                       ICMP(type=8, id=index, seq=index) /
                       Raw(b"y" * 64))
    return stamp(packets, step=0.01)


def sqli_cookie():
    packets = []
    for index in range(6):
        sport = 45000 + index
        request = (
            "GET /account HTTP/1.1\r\nHost: 192.0.2.10\r\n"
            "User-Agent: Mozilla/5.0\r\n"
            f"Cookie: session=abc{index}; id=1 UNION SELECT "
            "user,password FROM users--\r\n"
            "Connection: close\r\n\r\n").encode()
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.10") /
                       TCP(sport=sport, dport=80, flags="PA", seq=1001,
                           ack=2001) / Raw(request))
    return stamp(packets, step=1.0)


def icmp_tunnel_small():
    import base64
    rng = random.Random(23)
    packets = []
    for index in range(120):
        raw = bytes(rng.randrange(256) for _ in range(36 + index % 25))
        payload = base64.b64encode(raw)
        packets.append(Ether(src=CLIENT_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.50", dst="198.51.100.9") /
                       ICMP(type=8, id=0x4321, seq=index) / Raw(payload))
    return stamp(packets, step=0.1)


def llmnr_targeted():
    packets = []
    for index in range(5):
        packets.append(Ether(src=CLIENT_MAC, dst="01:00:5e:00:00:fc") /
                       IP(src="192.0.2.50", dst="224.0.0.252") /
                       UDP(sport=51000 + index, dport=5355) /
                       DNS(id=3000 + index, rd=1,
                           qd=DNSQR(qname="wpad", qtype="A")))
        packets.append(Ether(src=ATTACKER_MAC, dst=CLIENT_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.50") /
                       UDP(sport=5355, dport=51000 + index) /
                       DNS(id=3000 + index, qr=1, aa=1,
                           qd=DNSQR(qname="wpad", qtype="A"),
                           an=DNSRR(rrname="wpad", type="A", ttl=30,
                                    rdata="192.0.2.66")))
        packets.append(Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff") /
                       IP(src="192.0.2.50", dst="192.0.2.255") /
                       UDP(sport=137, dport=137) /
                       Raw(struct.pack(">HHHHHH", 4000 + index, 0x0110,
                                       1, 0, 0, 0) +
                           bytes([32]) +
                           b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
                           b"\x00\x00\x20\x00\x01"))
        packets.append(Ether(src=ATTACKER_MAC, dst=CLIENT_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.50") /
                       UDP(sport=137, dport=137) /
                       Raw(struct.pack(">HHHHHH", 4000 + index, 0x8500,
                                       1, 1, 0, 0) +
                           bytes([32]) +
                           b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
                           b"\x00\x00\x20\x00\x01" +
                           b"\xc0\x0c\x00\x20\x00\x01\x00\x00\x00\x1e" +
                           b"\x00\x06\x60\x00" +
                           bytes([192, 0, 2, 66])))
    return stamp(packets, step=0.2)


def ssh_periodic_brute():
    packets = []
    for index in range(19):
        sport = 46000 + index
        when = BASE + index * 60
        for offset, packet in enumerate([
                Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                IP(src="192.0.2.66", dst="192.0.2.10") /
                TCP(sport=sport, dport=22, flags="S", seq=1000),
                Ether(src=SERVER_MAC, dst=ATTACKER_MAC) /
                IP(src="192.0.2.10", dst="192.0.2.66") /
                TCP(sport=22, dport=sport, flags="SA", seq=2000,
                    ack=1001),
                Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                IP(src="192.0.2.66", dst="192.0.2.10") /
                TCP(sport=sport, dport=22, flags="PA", seq=1001,
                    ack=2001) / Raw(bytes(range(32))),
                Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                IP(src="192.0.2.66", dst="192.0.2.10") /
                TCP(sport=sport, dport=22, flags="R", seq=1033)]):
            packet.time = when + offset * 0.05
            packets.append(packet)
    return packets


FIXTURES = {
    "syn_flood.pcap": syn_flood,
    "ssh_bruteforce.pcap": ssh_bruteforce,
    "icmp_tunnel.pcap": icmp_tunnel,
    "llmnr_nbns_poisoning.pcap": llmnr_nbns_poisoning,
    "ipv6_portscan.pcap": ipv6_portscan,
    "rogue_ra.pcap": rogue_ra,
    "sqli_sqlmap.pcap": sqli_sqlmap,
    "ssh_bruteforce_jitter.pcap": ssh_bruteforce_jitter,
    "ssh_bruteforce_single.pcap": ssh_bruteforce_single,
    "stealth_fin_scan.pcap": stealth_fin_scan,
    "synflood_lowrate.pcap": synflood_lowrate,
    "udp_icmp_lowflood.pcap": udp_icmp_lowflood,
    "sqli_cookie.pcap": sqli_cookie,
    "icmp_tunnel_small.pcap": icmp_tunnel_small,
    "llmnr_targeted.pcap": llmnr_targeted,
    "ssh_periodic_brute.pcap": ssh_periodic_brute,
}


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, builder in FIXTURES.items():
        packets = builder()
        wrpcap(os.path.join(OUT, name), packets)
        print(name, len(packets))


if __name__ == "__main__":
    main()
