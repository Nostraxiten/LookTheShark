"""Generate a synthetic cleartext HTTP chat capture.

Two users on different IPs talk through a plain-HTTP chat server:
POST /send form bodies carry user/to/msg/seq/ts, GET /poll answers
with a JSON list repeating earlier messages.  Capture order is
deliberately not conversation order (seq 3 arrives before seq 2),
one send is retransmitted byte-for-byte, and the poll repeats
seq 1-4 -- a correct transcript reader still prints seq 1..6 once
each, in order.

Usage: python tests/make_chat_pcap.py [out.pcap]
"""

import json
import sys
from urllib.parse import urlencode

from scapy.all import Ether, IP, Raw, TCP, wrpcap

BASE = 1700000000.0
NOX_IP, PAOLA_IP, SERVER_IP = "192.168.1.10", "192.168.1.11", "203.0.113.20"
MESSAGES = [
    (1, "nox", "paola", "hola, me lees?"),
    (2, "paola", "nox", "si, por HTTP sin cifrar"),
    (3, "nox", "paola", "esto lo lee cualquiera en la red"),
    (4, "paola", "nox", "pues no pongas passwords aqui"),
    (5, "nox", "paola", "vale, solo el plan: cafe a las 6"),
    (6, "paola", "nox", "hecho, nos vemos alli"),
]
IPS = {"nox": NOX_IP, "paola": PAOLA_IP}
MACS = {NOX_IP: "02:00:00:00:00:10", PAOLA_IP: "02:00:00:00:00:11",
        SERVER_IP: "02:00:00:00:00:20"}


def _packet(src, dst, sport, dport, seq, payload, when):
    pkt = (Ether(src=MACS[src], dst=MACS[dst]) / IP(src=src, dst=dst)
           / TCP(sport=sport, dport=dport, flags="PA", seq=seq)
           / Raw(payload))
    pkt.time = when
    return pkt


def _send(seq, sender, recipient, text):
    body = urlencode({"user": sender, "to": recipient, "msg": text,
                      "seq": seq, "ts": int(BASE) + seq * 10}).encode()
    return (b"POST /send HTTP/1.1\r\nHost: chat.example\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"Content-Length: " + str(len(body)).encode()
            + b"\r\n\r\n" + body)


def build_chat_pcap(out_path):
    packets = []
    tcp_seq = {}
    ports = {"nox": 41001, "paola": 41002}

    def emit(src, dst, sport, dport, payload, when, retransmit=False):
        key = (src, sport, dst, dport)
        seq = tcp_seq.get(key, 1000)
        packets.append(_packet(src, dst, sport, dport, seq, payload, when))
        if not retransmit:
            tcp_seq[key] = seq + len(payload)
        return seq

    # Capture order 1, 3, 2, 4, (retransmit 3), poll, 5, 6.
    order = [MESSAGES[0], MESSAGES[2], MESSAGES[1], MESSAGES[3]]
    when = BASE
    retransmit = None
    for seq, sender, recipient, text in order:
        when += 1
        payload = _send(seq, sender, recipient, text)
        tcp = emit(IPS[sender], SERVER_IP, ports[sender], 80, payload, when)
        if seq == 3:
            retransmit = (IPS[sender], ports[sender], payload, tcp)
    when += 1
    src, sport, payload, tcp = retransmit
    packets.append(_packet(src, SERVER_IP, sport, 80, tcp, payload, when))

    poll_body = json.dumps({"messages": [
        {"from": sender, "to": recipient, "message": text, "id": seq,
         "ts": int(BASE) + seq * 10}
        for seq, sender, recipient, text in MESSAGES[:4]]}).encode()
    when += 1
    emit(PAOLA_IP, SERVER_IP, ports["paola"], 80,
         b"GET /poll?user=paola HTTP/1.1\r\nHost: chat.example\r\n\r\n",
         when)
    when += 1
    emit(SERVER_IP, PAOLA_IP, 80, ports["paola"],
         b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
         b"Content-Length: " + str(len(poll_body)).encode()
         + b"\r\n\r\n" + poll_body, when)
    for seq, sender, recipient, text in MESSAGES[4:]:
        when += 1
        emit(IPS[sender], SERVER_IP, ports[sender], 80,
             _send(seq, sender, recipient, text), when)

    packets.sort(key=lambda p: float(p.time))
    wrpcap(out_path, packets)
    return out_path


if __name__ == "__main__":
    print(build_chat_pcap(sys.argv[1] if len(sys.argv) > 1
                          else "chat-http.pcap"))
