import os
import random
import struct

from scapy.all import (ARP, DNS, DNSQR, Dot11, Dot11Deauth, Ether, IP,
                       IPv6, RadioTap, Raw, TCP, UDP, wrpcap)
from scapy.layers.inet6 import ICMPv6ND_RA, ICMPv6NDOptPrefixInfo

OUT = os.path.join(os.path.dirname(__file__), "fixtures", "electricity")
BASE = 1700000000.0
CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"
ATTACKER_MAC = "02:00:00:00:00:66"
VICTIM_MAC = "02:00:00:00:00:77"
AP_MAC = "02:00:00:00:00:88"


def stamp(packets, step=0.1):
    for index, packet in enumerate(packets):
        packet.time = BASE + index * step
    return packets


def stp_single_root():
    packets = []
    root = struct.pack(">H", 0) + bytes.fromhex("020000000066")
    bridge = struct.pack(">H", 0) + bytes.fromhex("020000000066")
    body = (b"\x00\x00\x00\x00\x00" + root + struct.pack(">I", 0) +
            bridge + struct.pack(">H", 0x8001) +
            struct.pack(">HHHH", 0, 5120, 512, 3840))
    for _ in range(50):
        packets.append(Ether(src=ATTACKER_MAC,
                             dst="01:80:c2:00:00:00") /
                       Raw(b"\x42\x42\x03" + body))
    return stamp(packets, step=2.0)


def lateral_smb_encrypted():
    rng = random.Random(11)
    packets = []
    for index in range(40):
        payload = b"\xfdSMB" + bytes(rng.randrange(256)
                                     for _ in range(220))
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.66", dst="192.0.2.10") /
                       TCP(sport=44500, dport=445, flags="PA",
                           seq=1000 + index * 300) / Raw(payload))
        reply = b"\xfdSMB" + bytes(rng.randrange(256) for _ in range(80))
        packets.append(Ether(src=SERVER_MAC, dst=ATTACKER_MAC) /
                       IP(src="192.0.2.10", dst="192.0.2.66") /
                       TCP(sport=445, dport=44500, flags="PA",
                           seq=5000 + index * 100) / Raw(reply))
    return stamp(packets, step=0.05)


def rogue_ra_lowvolume():
    packets = []
    for _ in range(5):
        packets.append(
            Ether(src=ATTACKER_MAC, dst="33:33:00:00:00:01") /
            IPv6(src="fe80::66", dst="ff02::1", hlim=255) /
            ICMPv6ND_RA(routerlifetime=1800) /
            ICMPv6NDOptPrefixInfo(prefix="2001:db8:66::", prefixlen=64,
                                  validlifetime=3600,
                                  preferredlifetime=3600))
    return stamp(packets, step=2.0)


def wifi_deauth_targeted():
    packets = []
    for index in range(15):
        packets.append(RadioTap() /
                       Dot11(type=0, subtype=12, addr1=VICTIM_MAC,
                             addr2=AP_MAC, addr3=AP_MAC,
                             SC=index << 4) /
                       Dot11Deauth(reason=7))
    return stamp(packets, step=0.2)


def exfiltration_fanout():
    packets = []
    chunk = b"\x00" * 1400
    for dest in range(10):
        dst = f"198.51.100.{10 + dest}"
        for index in range(1500):
            packets.append(Ether(src=CLIENT_MAC, dst=SERVER_MAC) /
                           IP(src="192.0.2.50", dst=dst) /
                           TCP(sport=50000 + dest, dport=443, flags="PA",
                               seq=index * 1400) / Raw(chunk))
    return stamp(packets, step=0.001)


def kerberos_packets(tag, count, src, dst, prefix):
    packets = []
    for index in range(count):
        name = f"{prefix}{index}$".encode()
        body = bytes([tag]) + b"\x02\x01\x17" + name + b"\x00" * 40
        packets.append(Ether(src=ATTACKER_MAC, dst=SERVER_MAC) /
                       IP(src=src, dst=dst) /
                       UDP(sport=50000 + index, dport=88) / Raw(body))
    return packets


def kerberoasting_lowvolume():
    return stamp(kerberos_packets(0x6C, 4, "192.0.2.66",
                                  "192.0.2.10", "svc"), step=1.0)


def asrep_lowvolume():
    packets = []
    for index in range(4):
        body = b"\x6b\x02\x01\x17" + f"user{index}".encode() + b"\x00" * 40
        packets.append(Ether(src=SERVER_MAC, dst=ATTACKER_MAC) /
                       IP(src="192.0.2.10", dst="192.0.2.66") /
                       UDP(sport=88, dport=50000 + index) / Raw(body))
    return stamp(packets, step=1.0)


def kerberos_spray_lowvolume():
    rng = random.Random(3)
    packets = kerberos_packets(0x6A, 9, "192.0.2.66",
                               "192.0.2.10", "user")
    when = BASE
    for packet in packets:
        packet.time = when
        when += rng.uniform(2.0, 9.0)
    return packets


def dns_tunnel_short_slow():
    rng = random.Random(5)
    packets = []
    for index in range(60):
        label = "".join(rng.choice("0123456789abcdef")
                        for _ in range(16))
        packets.append(Ether(src=CLIENT_MAC, dst=SERVER_MAC) /
                       IP(src="192.0.2.50", dst="192.0.2.53") /
                       UDP(sport=40000 + index, dport=53) /
                       DNS(id=index, rd=1,
                           qd=DNSQR(qname=f"{label}.example.com",
                                    qtype="A")))
    return stamp(packets, step=0.6)


def arp_spoof_stealthy():
    packets = [
        Ether(src=SERVER_MAC, dst=CLIENT_MAC) /
        ARP(op=2, hwsrc=SERVER_MAC, psrc="192.0.2.1",
            hwdst=CLIENT_MAC, pdst="192.0.2.50"),
        Ether(src=ATTACKER_MAC, dst=CLIENT_MAC) /
        ARP(op=2, hwsrc=ATTACKER_MAC, psrc="192.0.2.1",
            hwdst=CLIENT_MAC, pdst="192.0.2.50"),
    ]
    return stamp(packets, step=1.0)


FIXTURES = {
    "stp_single_root.pcap": stp_single_root,
    "lateral_smb_encrypted.pcap": lateral_smb_encrypted,
    "rogue_ra_lowvolume.pcap": rogue_ra_lowvolume,
    "wifi_deauth_targeted.pcap": wifi_deauth_targeted,
    "exfiltration_fanout.pcap": exfiltration_fanout,
    "kerberoasting_lowvolume.pcap": kerberoasting_lowvolume,
    "asrep_lowvolume.pcap": asrep_lowvolume,
    "kerberos_spray_lowvolume.pcap": kerberos_spray_lowvolume,
    "dns_tunnel_short_slow.pcap": dns_tunnel_short_slow,
    "arp_spoof_stealthy.pcap": arp_spoof_stealthy,
}


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, builder in FIXTURES.items():
        packets = builder()
        wrpcap(os.path.join(OUT, name), packets)
        print(name, len(packets))


if __name__ == "__main__":
    main()
