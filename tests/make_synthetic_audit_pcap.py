"""Generate a synthetic PCAP containing both benign FP-prone traffic and real attacks."""

import os
from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    Ether,
    ICMP,
    IP,
    Raw,
    TCP,
    UDP,
    wrpcap,
)


def build_synthetic_pcap(out_path: str) -> str:
    pkts = []
    t = 1700000000.0

    def add(pkt, dt=0.01):
        nonlocal t
        pkt.time = t
        pkts.append(pkt)
        t += dt

    # ── 1. Benign FP-prone traffic ───────────────────────────────────────────
    # 1a. Busy HTTPS server (10.0.0.50:443) replying to 20 clients' ephemeral ports
    #     in <1s. Previously triggered false-positive Port Scan in behavior_heuristics!
    for i in range(20):
        client_ip = f"10.0.0.{100 + i}"
        client_port = 50000 + i
        add(
            Ether(src="02:00:00:00:00:50", dst=f"02:00:00:00:01:{i:02x}")
            / IP(src="10.0.0.50", dst=client_ip)
            / TCP(sport=443, dport=client_port, flags="SA", seq=1000 + i, ack=1),
            dt=0.02,
        )

    # 1b. Benign DNS: reverse DNS (.in-addr.arpa), mDNS (.local), DKIM (_domainkey)
    add(
        Ether(src="02:00:00:00:00:11", dst="02:00:00:00:00:01")
        / IP(src="192.168.1.11", dst="8.8.8.8")
        / UDP(sport=41001, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="50.0.0.10.in-addr.arpa", qtype="PTR")),
        dt=0.05,
    )
    add(
        Ether(src="02:00:00:00:00:11", dst="01:00:5e:00:00:fb")
        / IP(src="192.168.1.11", dst="224.0.0.251")
        / UDP(sport=5353, dport=5353)
        / DNS(rd=1, qd=DNSQR(qname="my-printer-a1b2c3d4e5f6._ipp._tcp.local", qtype="PTR")),
        dt=0.05,
    )
    add(
        Ether(src="02:00:00:00:00:11", dst="02:00:00:00:00:01")
        / IP(src="192.168.1.11", dst="8.8.8.8")
        / UDP(sport=41002, dport=53)
        / DNS(
            rd=1,
            qd=DNSQR(
                qname="selector1-20260101-verylongdkimkeyidentifier1234567890abcdef._domainkey.example.org",
                qtype="TXT",
            ),
        ),
        dt=0.05,
    )

    # 1c. Multiple clients sending normal DNS queries to 8.8.8.8 (12 clients x 1 query in 2.1s = >5 QPS total)
    for i in range(12):
        add(
            Ether(src=f"02:00:00:00:02:{i:02x}", dst="02:00:00:00:00:01")
            / IP(src=f"192.168.1.{120 + i}", dst="8.8.8.8")
            / UDP(sport=42000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=f"cdn{i}.example.org", qtype="A")),
            dt=0.19,
        )

    # 1d. VRRP failover ARP (legitimate virtual router MAC 00:00:5e:00:01:0a + physical MAC)
    add(
        Ether(src="00:00:5e:00:01:0a", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=2, hwsrc="00:00:5e:00:01:0a", psrc="192.168.1.1", pdst="192.168.1.1"),
        dt=0.05,
    )
    add(
        Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=2, hwsrc="00:11:22:33:44:55", psrc="192.168.1.1", pdst="192.168.1.1"),
        dt=0.05,
    )

    # ── 2. Real Attack / Forensic Signals ────────────────────────────────────
    # 2a. Real SYN Port Scan: 192.168.1.99 -> 192.168.1.10 (30 ports in 0.6s)
    for port in range(20, 50):
        add(
            Ether(src="02:00:00:00:00:99", dst="02:00:00:00:00:10")
            / IP(src="192.168.1.99", dst="192.168.1.10")
            / TCP(sport=55000 + port, dport=port, flags="S", seq=12345 + port),
            dt=0.02,
        )

    # 2b. Cleartext HTTP POST credentials + SQL injection + Flag candidate
    add(
        Ether(src="02:00:00:00:00:77", dst="02:00:00:00:00:20")
        / IP(src="192.168.1.77", dst="192.168.1.20")
        / TCP(sport=49152, dport=80, flags="PA", seq=100, ack=1)
        / Raw(
            load=(
                b"POST /login HTTP/1.1\r\n"
                b"Host: intranet.local\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n"
                b"Content-Length: 37\r\n\r\n"
                b"username=alice&password=S3cr3tPass!"
            )
        ),
        dt=0.05,
    )
    add(
        Ether(src="02:00:00:00:00:77", dst="02:00:00:00:00:20")
        / IP(src="192.168.1.77", dst="192.168.1.20")
        / TCP(sport=49153, dport=80, flags="PA", seq=200, ack=1)
        / Raw(
            load=(
                b"GET /items.php?id=1%27%20UNION%20SELECT%201,2-- HTTP/1.1\r\n"
                b"Host: intranet.local\r\n"
                b"User-Agent: sqlmap/1.7\r\n\r\n"
            )
        ),
        dt=0.05,
    )

    # 2c. DNS Tunneling (long label) + DGA domain
    add(
        Ether(src="02:00:00:00:00:88", dst="02:00:00:00:00:01")
        / IP(src="192.168.1.88", dst="8.8.8.8")
        / UDP(sport=43001, dport=53)
        / DNS(
            rd=1,
            qd=DNSQR(
                qname="a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef.evil-tunnel.com",
                qtype="TXT",
            ),
        ),
        dt=0.05,
    )
    add(
        Ether(src="02:00:00:00:00:88", dst="02:00:00:00:00:01")
        / IP(src="192.168.1.88", dst="8.8.8.8")
        / UDP(sport=43002, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="xk9q2m7z4p1w8v3n.com", qtype="A")),
        dt=0.05,
    )

    # 2d. Real ARP Spoofing on 192.168.1.5
    add(
        Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=2, hwsrc="aa:bb:cc:dd:ee:01", psrc="192.168.1.5", pdst="192.168.1.5"),
        dt=0.05,
    )
    add(
        Ether(src="aa:bb:cc:dd:ee:02", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=2, hwsrc="aa:bb:cc:dd:ee:02", psrc="192.168.1.5", pdst="192.168.1.5"),
        dt=0.05,
    )

    # 2e. ICMP covert flag
    add(
        Ether(src="02:00:00:00:00:77", dst="02:00:00:00:00:10")
        / IP(src="192.168.1.77", dst="192.168.1.10")
        / ICMP(type=8, code=0)
        / Raw(load=b"FLAG{synthetic_shark_test_2026}"),
        dt=0.1,
    )

    # 2f. Periodic C2 Beacon: 192.168.1.66 -> 198.51.100.42:4444 (12 bursts every 5.0s)
    for i in range(12):
        add(
            Ether(src="02:00:00:00:00:66", dst="02:00:00:00:00:01")
            / IP(src="192.168.1.66", dst="198.51.100.42")
            / UDP(sport=44000 + i, dport=4444)
            / Raw(load=b"\xde\xad\xbe\xef" * 8),
            dt=5.0,
        )

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    wrpcap(out_path, pkts)
    return out_path


if __name__ == "__main__":
    target = os.path.join(
        os.path.dirname(__file__), "sample_pcaps", "synthetic_audit_test.pcap"
    )
    path = build_synthetic_pcap(target)
    print(f"Created synthetic PCAP: {path}")
