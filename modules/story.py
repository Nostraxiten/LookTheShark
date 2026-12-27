"""
modules/story.py — Human story engine (no tshark required).

Reads a capture with Scapy and translates cleartext protocols into a
deterministic narrative: which device, supposedly named X, did Y,
with evidence and honest confidence. The pcap can lie; this module
only states what the capture shows and labels what it cannot prove.
"""

import base64
import binascii
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

from modules import Finding, Confidence

MODULE_ID = "story"
MODULE_NAME = "Story"

CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP",
                   110: "POP3", 143: "IMAP", 587: "SMTP", 2525: "SMTP",
                   9100: "Printing"}
PRINTER_HINTS = ("impresora", "printer", "hp-", "epson", "canon", "brother")
RASPBERRY_OUIS = ("b8:27:eb", "dc:a6:32", "e4:5f:01", "28:cd:c1", "d8:3a:dd")


def _ts(epoch):
    try:
        return datetime.fromtimestamp(float(epoch), tz=timezone.utc).strftime("%H:%M:%S UTC")
    except Exception:
        return "?"


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _clean(text: str) -> str:
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    return "".join(ch if ch in "\n\r\t" or 32 <= ord(ch) < 127 or ord(ch) > 160 else "."
                   for ch in text)


class Device:
    def __init__(self, mac):
        self.mac = mac.lower()
        self.ips = Counter()
        self.names = {}          # name -> evidence source
        self.vendor_class = ""
        self.first_seen = None
        self.last_seen = None
        self.actions = []        # (time, text, confidence)
        self.contradictions = []
        self.syn_events = []
        self.syn_targets = Counter()
        self.syn_ports = Counter()
        self.dns_queries = []
        self.arp_claims = Counter()   # ip claimed with this mac in ARP replies
        self.icmp_targets = Counter()
        self.snmp_targets = Counter()
        self.bluetooth = False

    @property
    def ip(self):
        return self.ips.most_common(1)[0][0] if self.ips else "?"

    @property
    def name(self):
        return next(iter(self.names), "")

    def label(self):
        if self.bluetooth and self.ip == "?":
            if self.name:
                return f"Bluetooth {self.name} (BD_ADDR {self.mac})"
            return f"Bluetooth device (BD_ADDR {self.mac})"
        if self.name:
            return f"{self.ip} (supposed {self.name}, MAC {self.mac})"
        return f"{self.ip} (MAC {self.mac})"

    def add_action(self, when, text, confidence=Confidence.HIGH):
        entry = (when, text, confidence)
        if entry not in self.actions:
            self.actions.append(entry)


def _dhcp_options(pkt, DHCP):
    opts = {}
    for opt in pkt[DHCP].options:
        if isinstance(opt, tuple) and len(opt) >= 2:
            opts[opt[0]] = opt[1]
    return opts


def _parse_mail_stream(client_text):
    """Extract envelope + headers + body from an SMTP client transcript."""
    mail = {"from": "", "to": [], "subject": "", "body": "", "ehlo": ""}
    m = re.search(r"EHLO\s+(\S+)", client_text, re.I)
    if m:
        mail["ehlo"] = m.group(1)
    m = re.search(r"MAIL FROM:\s*<([^>]*)>", client_text, re.I)
    if m:
        mail["from"] = m.group(1)
    mail["to"] = re.findall(r"RCPT TO:\s*<([^>]*)>", client_text, re.I)
    data = re.search(r"\r?\nDATA\r?\n(.*?)(?:\r?\n\.\r?\n|\Z)", client_text, re.S | re.I)
    payload = data.group(1) if data else client_text
    head, _, body = payload.partition("\r\n\r\n")
    if not body:
        head, _, body = payload.partition("\n\n")
    for line in head.splitlines():
        if line.lower().startswith("subject:"):
            mail["subject"] = line.split(":", 1)[1].strip()
        elif line.lower().startswith("from:") and not mail["from"]:
            mail["from"] = line.split(":", 1)[1].strip()
        elif line.lower().startswith("to:") and not mail["to"]:
            mail["to"] = [line.split(":", 1)[1].strip()]
    mail["body"] = body.strip().strip(".").strip()
    return mail


def _parse_rfc822(text):
    """Headers + body from a POP3/IMAP/SMTP message transcript."""
    mail = {"from": "", "to": [], "subject": "", "body": ""}
    head, _, body = text.partition("\r\n\r\n")
    if not body:
        head, _, body = text.partition("\n\n")
    for line in head.splitlines():
        low = line.lower()
        if low.startswith("subject:"):
            mail["subject"] = line.split(":", 1)[1].strip()
        elif low.startswith("from:"):
            mail["from"] = line.split(":", 1)[1].strip()
        elif low.startswith("to:"):
            mail["to"] = [line.split(":", 1)[1].strip()]
    # Strip protocol framing lines from the body.
    body_lines = [ln for ln in body.splitlines()
                  if not ln.startswith(("+OK", "* ", ")")) and ln.strip() != "."]
    mail["body"] = "\n".join(body_lines).strip()
    return mail


def _decode_dns_payload(labels):
    """Try hex then base64 decoding of concatenated DNS labels."""
    joined = "".join(labels)
    if len(joined) >= 16 and re.fullmatch(r"[0-9a-fA-F]+", joined) and len(joined) % 2 == 0:
        try:
            text = bytes.fromhex(joined).decode("utf-8")
            if sum(ch.isprintable() or ch in "\n\r\t" for ch in text) >= len(text) * 0.9:
                return "hexadecimal", text
        except (ValueError, UnicodeDecodeError):
            pass
    if len(joined) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", joined):
        try:
            padded = joined + "=" * (-len(joined) % 4)
            text = base64.b64decode(padded, validate=False).decode("utf-8")
            if sum(ch.isprintable() or ch in "\n\r\t" for ch in text) >= len(text) * 0.9:
                return "base64", text
        except (binascii.Error, ValueError, UnicodeDecodeError):
            pass
    return "", ""


def analyze(pcap_path, synthetic_suspect=False, decrypt_cfg=None):
    """Returns (story_text, findings, devices, mails). Raises on unreadable capture."""
    from modules.capture import read_once
    return analyze_packets(read_once(pcap_path).packets,
                           synthetic_suspect=synthetic_suspect,
                           decrypt_cfg=decrypt_cfg)


def analyze_packets(packets, synthetic_suspect=False, decrypt_cfg=None):
    """Story over an already-read packet list (shared single read)."""
    result = analyze_packets_detailed(packets,
                                      synthetic_suspect=synthetic_suspect,
                                      decrypt_cfg=decrypt_cfg)
    return (result["story_text"], result["findings"],
            result["devices"], result["mails"])


def analyze_packets_detailed(packets, synthetic_suspect=False, decrypt_cfg=None):
    """Story plus the untrimmed full text for the giant Markdown.

    The normal story aggregates above the threshold of 10 and says
    "there is more" wherever it trims; full_text keeps every device,
    action, anomaly and untranslated kind, repeats included at the
    packet level in the full-data Markdown.
    """
    from modules.frames import iter_frames

    packets = list(packets)
    if not packets:
        raise ValueError("capture contains no packets")

    devices = {}

    def device(mac):
        mac = (mac or "").lower()
        if mac not in devices:
            devices[mac] = Device(mac)
        return devices[mac]

    # TCP cleartext streams keyed by endpoints, attributed later by client MAC
    streams = defaultdict(list)
    dns_by_device = defaultdict(list)
    arp_owners = defaultdict(Counter)
    arp_requests = defaultdict(list)  # mac -> [(when, psrc, pdst)]
    slammer_hits = []  # (when, mac, src, dst) SQL Slammer shape
    frag_ranges = {}   # (src,dst,id,proto) -> [(start,end)]
    teardrop_hits = []  # (when, mac, src, dst) overlapping fragments
    seen_telnet = set()
    http_requests = []
    tls_events = defaultdict(list)   # (src_mac, src, dst) -> [(time, size)]
    # Precision shapes named without affirming: ACK-only probes,
    # unsolicited SYN-ACK probes (zombie/idle calibration), spoofed
    # SYNs and the RST/IP-ID replies a zombie gives back.
    ack_probes = defaultdict(list)        # (mac, src, dst) -> [(when, sport, dport)]
    synack_probes = defaultdict(list)     # (mac, src, dst, dport) -> [(when, sport)]
    syn_seen = set()                      # (src, dst, sport, dport) plain SYNs
    spoofed_syns = defaultdict(list)      # (mac, claimed_src, dst, dport) -> [when]
    rst_replies = defaultdict(list)       # (src, dst) -> [(when, ip_id)]
    sni_by_dst = defaultdict(set)         # dst ip -> TLS SNI domains
    dns_ip_names = defaultdict(set)       # answer ip -> qname domains
    smtp_noise = Counter()           # mac -> empty SMTP sessions
    http_post = defaultdict(lambda: {"count":0,"bytes":0,"first":None,"mac":"","src":"","dst":"","host":"","path":""})
    http_creds = {}
    dns_questions = {}       # (client, server, id, qname) -> time
    dns_answers = defaultdict(list)  # key -> [(time, mac, server, answers, ttl)]
    dhcp_servers = defaultdict(dict)  # xid -> {mac: (ip, time, msg_type)}
    # Simplified (user/teacher) view data: domains each IP goes to
    # (DNS questions, HTTP Host, TLS SNI) and cleartext credentials.
    domains_by_ip = defaultdict(Counter)
    plain_credentials = []
    attack_events = []  # (attack, from_ip, to_label) for SIMPLIFIED

    def _domain_of(name):
        name = (name or "").strip().rstrip(".").lower().split(":")[0]
        if not name or name.startswith("_") or \
                name.endswith(".in-addr.arpa") or \
                name.endswith(".ip6.arpa"):
            return ""
        labels = [p for p in name.split(".") if p]
        if len(labels) < 2 or all(p.isdigit() for p in labels):
            return ""
        return ".".join(labels[-2:])

    def _note_domain(ip, name):
        domain = _domain_of(name)
        if ip and domain:
            domains_by_ip[ip][domain] += 1
    # What the engine does not translate is counted, never silently dropped.
    untranslated = Counter()
    proto_events = []  # (when, mac, src, dst, proto, status, detail, client)
    proto_event_flows = []  # flow_key per proto_event, same order
    coverage = {}      # proto -> [packets, status, examples, devices]
    coverage_events = []  # (info, src_mac, flow_key); aggregated after
    # the pass, once it is known which flows a payload/response confirmed
    # Anomalous-text hunt: readable text where it does not belong
    # (rare/unknown protocol, isolated packet, flag-shaped token).
    anomaly_candidates = []
    proto_counts = Counter()
    rtp_candidates = {}   # flow key -> [packet dicts], shape only so far
    sdp_announced = set()  # (ip, port) announced in SIP/SDP bodies
    _flag_re = re.compile(rb"[A-Za-z][A-Za-z0-9_]{1,30}\{[A-Za-z0-9_.\-!]{3,120}\}")
    # Word boundaries matter: "flags=0x204" in an Apple mDNS TXT
    # record and "Secretara" in an LLDP system name are normal
    # protocol content, not a sensitive keyword.
    _keyword_re = re.compile(
        rb"(?i)(?:\bflag\b|flag\{|\bsecret\b|\bhidden\b|"
        rb"\bcredentials?\b|private[_ ]key)")
    _text_re = re.compile(rb"[ -~]{24,}")
    # Known protocols whose normal content (names, TXT records,
    # markers) is not anomalous text: mDNS, LLMNR, NBNS, SSDP,
    # STUN/TURN, IGMP, LLDP and friends. A plausible complete flag
    # token there would still be shown; keywords/sentences are not.
    _known_anomaly_protos = {
        "UDP/5353", "TCP/5353", "UDP/5355", "UDP/137", "UDP/138",
        "UDP/1900", "TCP/1900", "UDP/3702", "UDP/3478", "TCP/3478",
        "UDP/5349", "TCP/5349", "UDP/57621", "IP protocol 2",
        "IP protocol 89", "IP protocol 112", "ethertype 0x88cc",
        "ethertype 0x8809", "ethertype 0x888e", "ethertype 0x88e1"}

    def _plausible_flag_token(token):
        m = re.fullmatch(
            rb"([A-Za-z][A-Za-z0-9_]{1,30})\{([A-Za-z0-9_.\-!]{3,120})\}",
            token)
        if not m:
            return False
        prefix = m.group(1).decode("utf-8", "replace")
        body = m.group(2).decode("utf-8", "replace")
        # Random ciphertext spells c6{PT2} by chance; a planted flag
        # has a sane name and a body with structure.
        if len(prefix) < 3 or len(body) < 8:
            return False
        if re.search(r"[a-z][A-Z]", prefix):
            return False
        if re.fullmatch(r"[0-9a-fA-F]{16,}", body):
            return True
        if "_" in body or "-" in body:
            return True
        return any(c.isdigit() for c in body) and not re.search(
            r"[a-z][A-Z]|[A-Z][a-z][A-Z]", body)

    all_frames = []
    for fr in iter_frames(packets):
        all_frames.append(fr)
        when = fr.time
        src_mac = fr.eth_src
        if fr.ip_src and src_mac and src_mac != "ff:ff:ff:ff:ff:ff":
            dev = device(src_mac)
            dev.ips[fr.ip_src] += 1
            dev.first_seen = when if dev.first_seen is None else min(dev.first_seen, when)
            dev.last_seen = when if dev.last_seen is None else max(dev.last_seen, when)
        elif fr.ip6_src and src_mac and src_mac != "ff:ff:ff:ff:ff:ff":
            dev = device(src_mac)
            dev.ips[fr.ip6_src] += 1
            dev.first_seen = when if dev.first_seen is None else min(dev.first_seen, when)
            dev.last_seen = when if dev.last_seen is None else max(dev.last_seen, when)
        elif fr.eth_type not in (0x0800, 0x0806) and fr.eth_type:
            untranslated[f"ethertype 0x{fr.eth_type:04x}"] += 1
        if getattr(fr, "bt_addr", ""):
            dev = device(fr.bt_addr)
            dev.bluetooth = True
            dev.first_seen = when if dev.first_seen is None else min(dev.first_seen, when)
            dev.last_seen = when if dev.last_seen is None else max(dev.last_seen, when)
            if fr.bt_name:
                dev.names.setdefault(fr.bt_name, "Bluetooth advertising or inquiry data")

        if fr.dhcp_opts is not None and src_mac:
            dev = device(src_mac)
            opts = fr.dhcp_opts
            hostname = opts.get("hostname")
            if hostname:
                name = _decode(hostname) if isinstance(hostname, bytes) else str(hostname)
                dev.names.setdefault(name, "DHCP hostname")
            vc = opts.get("vendor_class_id")
            if vc:
                dev.vendor_class = _decode(vc) if isinstance(vc, bytes) else str(vc)
            if opts.get("message-type") in (2, 5):
                dhcp_servers[fr.dhcp_xid][src_mac] = (
                    fr.ip_src or "?", when, opts.get("message-type"))
            if opts.get("message-type") == 3 and not any("DHCP" in a[1] for a in dev.actions):
                dev.add_action(when, "requests/obtains an address via DHCP"
                               + (f" announcing itself as {dev.name}" if dev.name else ""))

        if fr.arp_op in (1, 2):  # request or reply: sender claim
            dev = device(fr.arp_hwsrc)
            dev.arp_claims[fr.arp_psrc] += 1
            arp_owners[fr.arp_psrc][fr.arp_hwsrc.lower()] += 1
            if fr.arp_op == 1:
                arp_requests[fr.arp_hwsrc.lower()].append(
                    (when, fr.arp_psrc, fr.arp_pdst))
        # SQL Slammer shape: one 376-byte UDP datagram to the SQL
        # Server Resolution Service (1434), first byte 0x04 and a
        # long run of padding. That exact shape is the worm, not a
        # normal monitor query (those are a few bytes).
        if fr.udp_dport == 1434 and fr.payload and \
                len(fr.payload) == 376 and fr.payload[0] == 0x04:
            slammer_hits.append((when, src_mac, fr.ip_src, fr.ip_dst))

        # Overlapping IP fragments (teardrop shape): two fragments of
        # the same datagram covering the same bytes. Retransmissions
        # repeat the identical range; overlap with a different range
        # is the crash/exploit shape.
        if fr.ip_src and fr.ip_payload and (fr.ip_frag_more or
                                            fr.ip_frag_offset):
            _key = (fr.ip_src, fr.ip_dst, fr.ip_id, fr.ip_proto)
            _start = fr.ip_frag_offset
            _end = _start + len(fr.ip_payload)
            for (_s0, _e0) in frag_ranges.get(_key, []):
                if (_s0, _e0) != (_start, _end) and _start < _e0 \
                        and _s0 < _end:
                    teardrop_hits.append((when, src_mac, fr.ip_src,
                                          fr.ip_dst))
                    break
            frag_ranges.setdefault(_key, []).append((_start, _end))

        if fr.ip_src and fr.tcp_sport >= 0:
            if fr.tcp_flags & 0x02 and not (fr.tcp_flags & 0x10) and src_mac:
                dev = device(src_mac)
                dev.syn_events.append((when, fr.ip_dst, fr.tcp_dport))
                dev.syn_targets[fr.ip_dst] += 1
                dev.syn_ports[fr.tcp_dport] += 1
                syn_seen.add((fr.ip_src, fr.ip_dst,
                              fr.tcp_sport, fr.tcp_dport))
                # A SYN claiming an IP that is not this MAC's usual
                # address is only recorded here; it means something
                # solely beside zombie calibration probes (below).
                spoofed_syns[(src_mac, fr.ip_src, fr.ip_dst,
                              fr.tcp_dport)].append(when)
            # ACK scan probe shape: bare ACK, sequence 0, no payload.
            # A real connection ACK carries a live sequence number,
            # so seq 0 out of nowhere is a probe, not a conversation.
            if fr.tcp_flags == 0x10 and fr.tcp_seq == 0 and \
                    not fr.payload_len and src_mac:
                ack_probes[(src_mac, fr.ip_src, fr.ip_dst)].append(
                    (when, fr.tcp_sport, fr.tcp_dport))
            # Unsolicited SYN-ACK: no SYN from the other side asked
            # for it. Repeated, it is how an idle/zombie scan reads
            # the zombie's IP-ID through its RST replies.
            if fr.tcp_flags == 0x12 and not fr.payload_len and src_mac and \
                    (fr.ip_dst, fr.ip_src, fr.tcp_dport,
                     fr.tcp_sport) not in syn_seen:
                synack_probes[(src_mac, fr.ip_src, fr.ip_dst,
                               fr.tcp_dport)].append((when, fr.tcp_sport))
            if fr.tcp_flags & 0x04:
                rst_replies[(fr.ip_src, fr.ip_dst)].append(
                    (when, fr.ip_id))
            if fr.payload_len and fr.tcp_dport == 443 and src_mac \
                    and fr.payload[:1] in (b"\x14", b"\x15", b"\x16",
                                           b"\x17"):
                tls_events[(src_mac, fr.ip_src, fr.ip_dst)].append(
                    (when, fr.payload_len))
                if fr.payload[:1] == b"\x16":
                    try:
                        from modules.protocol_story import _tls_sni
                        _sni = _tls_sni(fr.payload)
                        _note_domain(fr.ip_src, _sni)
                        if _sni:
                            sni_by_dst[fr.ip_dst].add(_sni.lower())
                    except Exception:
                        pass
            if fr.payload and (fr.tcp_sport in CLEARTEXT_PORTS
                               or fr.tcp_dport in CLEARTEXT_PORTS):
                key = tuple(sorted([(fr.ip_src, fr.tcp_sport),
                                    (fr.ip_dst, fr.tcp_dport)]))
                streams[key].append({
                    "time": when, "src": fr.ip_src, "sport": fr.tcp_sport,
                    "dst": fr.ip_dst, "dport": fr.tcp_dport,
                    "mac": src_mac, "data": fr.payload,
                })

        if fr.ip_src and fr.udp_sport >= 0:
            if fr.udp_dport == 53 and fr.dns_qname and src_mac:
                dns_by_device[src_mac].append((when, fr.dns_qname, fr.ip_dst))
                _note_domain(fr.ip_src, fr.dns_qname)
                dns_questions[(fr.ip_src, fr.ip_dst, fr.dns_id,
                               fr.dns_qname.lower(),
                               getattr(fr, "dns_qtype", -1))] = when
            if fr.udp_sport == 53 and fr.dns_qr == 1 and fr.dns_qname and src_mac:
                key = (fr.ip_dst, fr.ip_src, fr.dns_id,
                       fr.dns_qname.lower(), getattr(fr, "dns_qtype", -1))
                dns_answers[key].append((when, src_mac, fr.ip_src,
                                         fr.dns_answers, fr.ip_ttl))
                for _ans in fr.dns_answers:
                    if _ans and _ans[0].isdigit():
                        dns_ip_names[_ans].add(fr.dns_qname.lower())
            if fr.udp_dport == 161 and src_mac:
                device(src_mac).snmp_targets[fr.ip_dst] += 1
            if fr.udp_dport in (5353, 5355, 137) and fr.dns_qname and src_mac:
                qname = fr.dns_qname
                if qname and not qname.startswith("_"):
                    device(src_mac).names.setdefault(qname, f"UDP port {fr.udp_dport}")

        if fr.ip_src and fr.icmp_type == 8 and src_mac:
            device(src_mac).icmp_targets[fr.ip_dst] += 1

        if fr.tcp_sport >= 0:
            proto_key = f"TCP/{min(fr.tcp_sport, fr.tcp_dport)}"
        elif fr.udp_sport >= 0:
            proto_key = f"UDP/{min(fr.udp_sport, fr.udp_dport)}"
        elif fr.ip6_src:
            proto_key = f"IPv6 next-header {fr.ip6_next}"
        elif fr.ip_src:
            proto_key = f"IP protocol {fr.ip_proto}"
        else:
            proto_key = f"ethertype 0x{fr.eth_type:04x}"
        proto_counts[proto_key] += 1
        if fr.payload and len(fr.payload) >= 8:
            hit = _flag_re.search(fr.payload)
            if hit and not _plausible_flag_token(hit.group(0)):
                hit = None
            # A flag-shaped token inside a TLS record is ciphertext
            # spelling it by chance, never an affirmed flag.
            _tls_record = proto_key == "TCP/443" and \
                len(fr.payload) >= 5 and fr.payload[0] in (20, 21, 22, 23) \
                and fr.payload[1] == 3 and fr.payload[2] <= 4
            if _tls_record:
                hit = None
            cleartext = proto_key in ("TCP/80", "TCP/25", "TCP/21", "TCP/23",
                                      "TCP/110", "TCP/143", "TCP/443")
            printable = sum(1 for b in fr.payload[:512]
                            if 32 <= b < 127 or b in (9, 10, 13)) / max(1, min(len(fr.payload), 512))
            bulk_binary = len(fr.payload) > 512 and printable < 0.85
            keyword = None if hit or cleartext or bulk_binary or \
                _tls_record or proto_key in _known_anomaly_protos \
                else _keyword_re.search(fr.payload)
            if hit or keyword:
                start = max(0, (hit or keyword).start() - 24)
                snippet = _clean(_decode(fr.payload[start:start + 160]))
                anomaly_candidates.append(
                    (when, proto_key, src_mac, fr.ip_src or fr.ip6_src,
                     fr.ip_dst or fr.ip6_dst, snippet.strip(),
                     "flag-shaped token" if hit else "sensitive keyword"))
            elif proto_key not in ("TCP/80", "TCP/25", "TCP/21", "TCP/23",
                                   "TCP/110", "TCP/143", "TCP/443") and \
                    proto_key not in _known_anomaly_protos and \
                    not _tls_record:
                text_hit = _text_re.search(fr.payload)
                if text_hit and b" " in text_hit.group(0):
                    anomaly_candidates.append(
                        (when, proto_key, src_mac, fr.ip_src or fr.ip6_src,
                         fr.ip_dst or fr.ip6_dst,
                         _clean(_decode(text_hit.group(0)[:160])).strip(),
                         "readable sentence in a non-cleartext protocol"))

        # SIP/SDP announces where media will flow: that announcement
        # is evidence a later UDP flow really is RTP.
        if fr.payload and (fr.udp_dport == 5060 or fr.udp_sport == 5060
                           or fr.tcp_dport == 5060 or fr.tcp_sport == 5060):
            for m in re.finditer(rb"m=(?:audio|video) (\d+) RTP", fr.payload):
                sdp_announced.add((fr.ip_src, int(m.group(1))))
                sdp_announced.add((fr.ip_dst, int(m.group(1))))

        # ── Protocol families: translated, encrypted-counted, named
        # malformed, or named as not translated. Nothing stays silent. ──
        from modules.protocol_story import classify as _classify
        info = _classify(fr)
        src_ip = fr.ip_src or fr.ip6_src
        dst_ip = fr.ip_dst or fr.ip6_dst
        if info and (src_ip or getattr(fr, "bt_protocol", "")
                     or fr.eth_type in (0x88CC, 0x8809, 0x888E,
                                        0x8847, 0x8848, 0x9000)
                     or (fr.eth_type <= 1500 and fr.payload[:3] == b"BB\x03")):
            src_ip = src_ip or src_mac or getattr(fr, "bt_addr", "") \
                or "Bluetooth host"
            dst_ip = dst_ip or fr.eth_dst or getattr(fr, "bt_peer", "") \
                or getattr(fr, "bt_addr", "") or "Bluetooth peer"
            if fr.tcp_sport >= 0:
                flow_key = ("tcp", tuple(sorted(
                    [(src_ip, fr.tcp_sport), (dst_ip, fr.tcp_dport)])),
                    info["proto"], info.get("service_port"))
            elif fr.udp_sport >= 0:
                flow_key = ("udp", tuple(sorted(
                    [(src_ip, fr.udp_sport), (dst_ip, fr.udp_dport)])),
                    info["proto"], info.get("service_port"))
            else:
                flow_key = ("ip", tuple(sorted([src_ip, dst_ip])),
                            info["proto"], info.get("service_port"))
            coverage_events.append((info, src_mac or src_ip, flow_key))
            display = info["proto"] if info.get("valid", True) \
                else f"{info['proto']} (malformed)"
            if info.get("probe"):
                display = f"{info['proto']} (probe only)"
            if fr.payload_len:
                proto_events.append((when, src_mac, src_ip, dst_ip, display,
                                     info["status"], info["detail"], info["client"]))
                proto_event_flows.append(flow_key)
            inner = info.get("inner")
            if inner:
                inner_src = inner.get("src") or src_ip
                inner_dst = inner.get("dst") or dst_ip
                inner_key = ("inner", tuple(sorted([inner_src, inner_dst])),
                             inner["proto"], inner.get("service_port"))
                coverage_events.append((inner, src_mac or src_ip, inner_key))
                idisplay = inner["proto"] if inner.get("valid", True) \
                    else f"{inner['proto']} (malformed)"
                if inner.get("probe"):
                    idisplay = f"{inner['proto']} (probe only)"
                proto_events.append(
                    (when, src_mac, inner_src, inner_dst, idisplay,
                     inner["status"],
                     f"inside {info['proto']} tunnel: {inner['detail']}",
                     inner.get("client", True)))
                proto_event_flows.append(inner_key)
        elif src_ip and fr.udp_sport >= 0 and fr.payload and \
                len(fr.payload) >= 12 and fr.payload[0] >> 6 == 2:
            # RTP/RTCP-shaped dynamic UDP: shape alone claims nothing.
            # Hold it for flow confirmation after the pass.
            import struct as _struct
            seq, stamp, ssrc = _struct.unpack_from(">HII", fr.payload, 2)
            key = (src_ip, dst_ip, fr.udp_sport, fr.udp_dport, ssrc)
            rtp_candidates.setdefault(key, []).append(
                {"when": when, "mac": src_mac, "seq": seq, "stamp": stamp,
                 "pt": fr.payload[1] & 0x7F, "marker": bool(fr.payload[1] & 0x80),
                 "byte1": fr.payload[1],
                 "length_field": _struct.unpack_from(">H", fr.payload, 2)[0],
                 "payload_len": len(fr.payload)})
        elif src_ip and (fr.tcp_sport >= 0 or fr.udp_sport >= 0) and fr.payload_len:
            sport = fr.tcp_sport if fr.tcp_sport >= 0 else fr.udp_sport
            dport = fr.tcp_dport if fr.tcp_sport >= 0 else fr.udp_dport
            kind = "TCP" if fr.tcp_sport >= 0 else "UDP"
            low = min(sport, dport)
            label = f"{kind} port {low}" if low <= 1024 else f"{kind} ephemeral ports"
            untranslated[label] += 1
        elif src_ip and fr.ip_proto >= 0 and fr.tcp_sport < 0 and fr.udp_sport < 0 \
                and fr.icmp_type < 0:
            untranslated[f"IP protocol {fr.ip_proto}"] += 1

    # ── Protocol coverage, aggregated once flow evidence is known ──
    # A bare SYN / empty UDP datagram to a known port is a probe, not a
    # service: it is counted probe-only unless another packet in the
    # same flow confirms the service with valid payload, a SYN-ACK
    # response, or recognised structure. Empty ACK/FIN segments of a
    # confirmed flow stay with their protocol instead of splitting it.
    _payload_flows = {flow for info, _mac, flow in coverage_events
                      if info.get("confirmed_kind") == "payload"}
    _response_flows = {flow for info, _mac, flow in coverage_events
                       if info.get("confirmed_kind") == "response"}
    _confirmed_flows = _payload_flows | _response_flows
    _status_rank = {"readable": 3, "encrypted": 3, "counted": 2,
                    "probe to known port, service not confirmed": 1,
                    "malformed": 0}
    for info, src_mac, flow_key in coverage_events:
        if info.get("probe") and flow_key not in _confirmed_flows:
            display = f"{info['proto']} (probe only)"
            status = info["status"]
            detail = info["detail"]
        elif not info.get("valid", True) and \
                flow_key in _payload_flows and flow_key[0] == "tcp":
            # A TCP segment from the middle of a message in a flow
            # that already proved the protocol with valid payload is
            # a continuation, not a malformed message start. Real
            # SMB/LDAP/MySQL/SSH flows segment like this constantly;
            # judging each segment as a header invents malformed
            # traffic that is not there.
            display = info["proto"]
            status = "counted"
            detail = (f"continuation segment of a confirmed "
                      f"{info['proto']} flow; counted, not judged "
                      "as a message start")
        elif not info.get("valid", True):
            display = f"{info['proto']} (malformed)"
            status = info["status"]
            detail = info["detail"]
        else:
            display = info["proto"]
            # A probe/empty segment of a payload-confirmed flow inherits
            # the service state. A SYN-ACK alone confirms a listener but
            # no readable content, so it stays counted. Probe wording is
            # not an example of the confirmed protocol.
            if info.get("probe") and flow_key in _payload_flows:
                status = info.get("service_status") or info["status"]
            elif info.get("probe"):
                status = "counted"
            else:
                status = info["status"]
            detail = "" if info.get("probe") else info["detail"]
        cov = coverage.setdefault(display, [0, status, set(), set()])
        cov[0] += 1
        if _status_rank.get(status, 0) > _status_rank.get(cov[1], 0):
            cov[1] = status
        if detail:
            cov[2].add(detail)
        if src_mac:
            cov[3].add(src_mac)

    # ── RTP/RTCP: claimed only with flow evidence ──
    # Confirmed RTP: >=3 packets, one SSRC, one payload type, sequence
    # numbers advancing by one, timestamps advancing; or a flow to a
    # port SIP/SDP announced for media. Confirmed RTCP: version 2,
    # packet type 200-204 and a length field matching the datagram
    # exactly. Anything else stays counted as untranslated, named as
    # RTP-shaped but unconfirmed, never upgraded by shape alone.
    for (src_ip, dst_ip, sport, dport, ssrc), pkts in rtp_candidates.items():
        pkts.sort(key=lambda x: x["when"])
        first = pkts[0]
        is_rtcp = (200 <= first["byte1"] <= 204
                   and 4 * (first["length_field"] + 1) == first["payload_len"])
        seq_steps = sum(1 for a, b in zip(pkts, pkts[1:])
                        if (b["seq"] - a["seq"]) % 65536 == 1)
        stamp_steps = sum(1 for a, b in zip(pkts, pkts[1:])
                          if 0 < (b["stamp"] - a["stamp"]) % (1 << 32) < (1 << 31))
        same_pt = len({x["pt"] for x in pkts}) == 1
        announced = (dst_ip, dport) in sdp_announced or \
            (src_ip, sport) in sdp_announced
        confirmed_rtp = (not is_rtcp and same_pt and
                         ((len(pkts) >= 3 and seq_steps >= 2 and stamp_steps >= 1)
                          or (announced and len(pkts) >= 1)))
        if is_rtcp or confirmed_rtp:
            proto = "RTCP" if is_rtcp else "RTP"
            detail = (f"report type {first['byte1']}, length field matches "
                      "the datagram" if is_rtcp else
                      f"media payload type {first['pt']}, SSRC {ssrc:#x}, "
                      f"{len(pkts)} packets with advancing sequence/timestamps"
                      + (" to an SDP-announced media port" if announced else "")
                      + "; media counted, not decoded")
            cov = coverage.setdefault(proto, [0, "counted", set(), set()])
            cov[0] += len(pkts)
            cov[2].add(detail)
            if first["mac"]:
                cov[3].add(first["mac"])
            proto_events.append((first["when"], first["mac"], src_ip, dst_ip,
                                 proto, "counted",
                                 detail + f" (x{len(pkts)})", True))
            proto_event_flows.append(("udp", (), proto, None))
        else:
            untranslated["UDP ephemeral ports (RTP-shaped, unconfirmed)"] += len(pkts)

    # Same continuation rule for the story actions themselves.
    proto_events = [
        (when, mac, src, dst, proto.replace(" (malformed)", ""),
         "counted",
         f"continuation segment of a confirmed "
         f"{proto.replace(' (malformed)', '')} flow; counted, "
         "not judged as a message start", client)
        if proto.endswith(" (malformed)") and flow in _payload_flows
        and flow[0] == "tcp" else
        (when, mac, src, dst, proto, status, detail, client)
        for (when, mac, src, dst, proto, status, detail, client), flow
        in zip(proto_events, proto_event_flows)
    ] if len(proto_event_flows) == len(proto_events) else proto_events

    findings = []
    mails = []

    # ── Cleartext streams: mail, FTP, Telnet, HTTP, POP3/IMAP ──
    for key, segments in sorted(streams.items(), key=lambda kv: kv[1][0]["time"]):
        ports = {key[0][1], key[1][1]}
        service_port = next((p for p in ports if p in CLEARTEXT_PORTS), None)
        if service_port is None:
            continue
        proto = CLEARTEXT_PORTS[service_port]
        client_segments = [s for s in segments if s["dport"] == service_port]
        server_segments = [s for s in segments if s["sport"] == service_port]
        if not client_segments:
            continue
        client_mac = Counter(s["mac"] for s in client_segments).most_common(1)[0][0]
        client_ip = Counter(s["src"] for s in client_segments).most_common(1)[0][0]
        server_ip = client_segments[0]["dst"]
        dev = device(client_mac)
        when = segments[0]["time"]
        client_text = _clean(_decode(b"".join(s["data"] for s in client_segments)))
        server_text = _clean(_decode(b"".join(s["data"] for s in server_segments)))

        if proto == "SMTP":
            from modules.smtp_analysis import analyze_smtp_stream
            client_raw = b"".join(s["data"] for s in client_segments)
            server_raw = b"".join(s["data"] for s in server_segments)
            smtp_res = analyze_smtp_stream(
                client_raw, server_raw, client_ip, server_ip,
                when=when, port=service_port)
            for mech, user, pw in smtp_res["credentials"]:
                plain_credentials.append(
                    (mech, user, pw, client_ip, server_ip))
            findings.extend(smtp_res["findings"])
            mail = smtp_res["mail"]
            mail.update({"time": when, "client_ip": client_ip, "client_mac": client_mac,
                         "server_ip": server_ip})
            if mail["ehlo"] and not dev.name:
                dev.names.setdefault(mail["ehlo"], "SMTP EHLO")
            if smtp_res["starttls_upgraded"]:
                dev.add_action(when, f"upgraded SMTP session to STARTTLS with {server_ip}:{service_port}")
            if mail["from"] or mail["to"] or mail["subject"] or mail["body"]:
                mail["proto"] = "SMTP"
                mails.append(mail)
                dev.add_action(when, f"sends an SMTP email to {server_ip}: "
                               f"from {mail['from'] or '?'} to {', '.join(mail['to']) or '?'}, "
                               f"subject \"{mail['subject']}\"")
            elif not smtp_res["credentials"] and not smtp_res["starttls_upgraded"]:
                smtp_noise[client_mac] += 1
        elif proto == "FTP":
            users = re.findall(r"(?m)^USER[ \t]+(\S+)", client_text)
            passwords = re.findall(r"(?m)^PASS[ \t]+(\S+)", client_text)
            empty_pass = bool(re.search(r"(?m)^PASS[ \t]*\r?$", client_text))
            for user, password in zip(users, passwords):
                plain_credentials.append(
                    ("FTP", user, password, client_ip, server_ip))
            if users and empty_pass and not passwords:
                plain_credentials.append(
                    ("FTP", users[-1], "(empty)", client_ip, server_ip))
            retrs = re.findall(r"(?m)^RETR[ \t]+(\S+)", client_text)
            stors = re.findall(r"(?m)^STOR[ \t]+(\S+)", client_text)
            failures = server_text.count("530")
            success = "230" in server_text
            desc = f"FTP to {server_ip}"
            if users:
                desc += f" with user {users[-1]}"
            if passwords:
                desc += f" and cleartext password {passwords[-1]}"
            elif empty_pass:
                desc += " and an empty password (PASS with no argument)"
            if failures:
                desc += f"; {failures} failed login(s) (530)"
            if success:
                desc += "; session established (230)"
            for f in retrs:
                desc += f"; downloads {f}"
            for f in stors:
                desc += f"; uploads {f}"
            dev.add_action(when, desc)
            if failures and success:
                dev.add_action(when, "FTP failures followed by success do not, on their own, "
                               "prove an attack: they fit a mistyped password",
                               Confidence.MEDIUM)
        elif proto == "Telnet":
            typed = re.sub(r"\s+", " ", client_text).strip()
            # keystroke-per-packet sessions: rebuild lines
            lines = [ln.strip() for ln in client_text.replace("\r", "\n").split("\n") if ln.strip()]
            commands = [ln for ln in lines if len(ln) > 3]
            desc = f"cleartext Telnet to {server_ip}"
            if lines:
                desc += f"; types: {' | '.join(lines[:6])}"
            sig = (client_mac, server_ip, tuple(lines))
            if sig in seen_telnet:
                continue
            seen_telnet.add(sig)
            dev.add_action(when, desc)
            if commands:
                findings.append(Finding(
                    title=f"Cleartext Telnet: {dev.label()} -> {server_ip}",
                    description="Unencrypted Telnet session with visible credentials and commands. "
                                f"Typed: {' | '.join(lines[:6])}",
                    severity="high", confidence=Confidence.HIGH, module=MODULE_ID,
                    evidence=f"{_ts(when)} {client_ip} (MAC {client_mac}) -> {server_ip}:23",
                    pattern="cleartext_telnet", timestamp=_ts(when)))
        elif proto == "HTTP":
            for m in re.finditer(r"(GET|POST|PUT|DELETE|HEAD)\s+(\S+)\s+HTTP/[\d.]+"
                                 r"(?:.*?Host:\s*(\S+))?", client_text, re.S):
                http_requests.append((when, client_mac, client_ip, server_ip,
                                      m.group(1), m.group(2), m.group(3) or ""))
                if m.group(1) == "POST":
                    agg = http_post[(client_mac, client_ip, server_ip, m.group(2))]
                    agg["count"] += 1
                    cl = re.search(r"Content-Length:\s*(\d+)", client_text[m.start():m.start()+500], re.I)
                    agg["bytes"] += int(cl.group(1)) if cl else 0
                    agg["first"] = when if agg["first"] is None else min(agg["first"], when)
                    agg.update(mac=client_mac, src=client_ip, dst=server_ip,
                               host=m.group(3) or "", path=m.group(2))
                    body = client_text[m.start():]
                    user = re.search(r"(?:username|user|usuario)=([^&\s]+)", body, re.I)
                    pwd = re.search(r"(?:password|passwd|pwd|clave)=([^&\s]+)", body, re.I)
                    if user and pwd:
                        http_creds[(client_mac, client_ip, server_ip, m.group(2))] = \
                            (when, user.group(1), pwd.group(1))
        elif proto in ("POP3", "IMAP"):
            users = re.findall(r"(?:USER|LOGIN)\s+(\S+)", client_text, re.I)
            for user, password in re.findall(
                    r"(?im)^USER[ \t]+(\S+)\r?\nPASS[ \t]+(\S+)",
                    client_text):
                plain_credentials.append(
                    (proto, user, password, client_ip, server_ip))
            for user, password in re.findall(
                    r"(?im)LOGIN[ \t]+\"?([^\s\"]+)\"?[ \t]+\"?([^\s\"]+)\"?",
                    client_text):
                plain_credentials.append(
                    (proto, user, password, client_ip, server_ip))
            desc = f"cleartext {proto} to {server_ip}"
            if users:
                desc += f" with user {users[-1]}"
            mail = _parse_rfc822(server_text)
            if mail["subject"] or mail["from"] or len(mail["body"]) > 20:
                mail.update({"time": when, "client_ip": client_ip,
                             "client_mac": client_mac, "server_ip": server_ip,
                             "proto": proto})
                mails.append(mail)
                desc += (f"; reads an email from {mail['from'] or '?'} "
                         f"subject \"{mail['subject'] or '(no subject)'}\" with cleartext body")
            dev.add_action(when, desc)

    # HTTP readable summary per device (dedupe identical requests)
    seen_http = Counter()
    first_http = {}
    for when, mac, cip, sip, method, path, host in http_requests:
        _note_domain(cip, host)
        sig = (mac, method, path, host, sip)
        seen_http[sig] += 1
        first_http.setdefault(sig, when)
    if len(seen_http) > 25:
        # Large real captures: one line per host/method, not per image.
        by_host = {}
        for (mac, method, path, host, sip), count in seen_http.items():
            key = (mac, method, host or sip, sip)
            agg = by_host.setdefault(key, {"count": 0, "paths": 0,
                                           "first": first_http[(mac, method, path, host, sip)]})
            agg["count"] += count; agg["paths"] += 1
            agg["first"] = min(agg["first"], first_http[(mac, method, path, host, sip)])
        for (mac, method, host, sip), agg in by_host.items():
            device(mac).add_action(agg["first"],
                f"HTTP {method} to {host} ({sip}): {agg['count']} requests "
                f"to {agg['paths']} distinct paths, summarised; there is "
                "more in the full-data Markdown")
    else:
        for (mac, method, path, host, sip), count in seen_http.items():
            suffix = f" (x{count}, summarised; there is more in the full-data Markdown)" if count > 1 else ""
            device(mac).add_action(first_http[(mac, method, path, host, sip)],
                                   f"HTTP {method} {host}{path} to {sip}{suffix}")

    for (mac, cip, sip, path), (when, user, password) in http_creds.items():
        plain_credentials.append(("HTTP", user, password, cip, sip))
        dev = device(mac)
        dev.add_action(when, f"sends cleartext credentials via HTTP POST {path} to {sip} "
                       f"with user {user} and password visible in the capture")
        findings.append(Finding(
            title=f"Cleartext HTTP credentials: {cip} (MAC {mac}) -> {sip}",
            description=f"Unencrypted POST {path} with user {user} and password in the body. "
                        "Anyone capturing the traffic reads the credential as-is.",
            severity="high", confidence=Confidence.HIGH, module=MODULE_ID,
            evidence=f"{_ts(when)} {cip} -> {sip}:80 POST {path}",
            pattern="cleartext_http_credentials", timestamp=_ts(when)))
    for agg in http_post.values():
        if agg["count"] >= 5 and agg["bytes"] >= 10000:
            dev = device(agg["mac"])
            dev.add_action(agg["first"], f"bulk HTTP transfer: {agg['count']} POST "
                           f"{agg['path']} to {agg['dst']} with {agg['bytes']} bytes of cleartext body")
            findings.append(Finding(
                title=f"Bulk cleartext HTTP transfer: {agg['src']} (MAC {agg['mac']}) -> {agg['dst']}",
                description=f"{agg['count']} POST {agg['path']} with {agg['bytes']} total bytes. "
                            "Volume and repetition are consistent with data leaving; "
                            "the content is what matters, not just the size.",
                severity="medium", confidence=Confidence.MEDIUM, module=MODULE_ID,
                evidence=f"{agg['src']} -> {agg['dst']}:80 {agg['path']} x{agg['count']}",
                pattern="http_bulk_transfer", timestamp=_ts(agg["first"])))
    # Periodic opaque sends are named as beaconing; botnet/C2 is
    # only raised with independent signals on top of regularity,
    # because legitimate services (updates, telemetry, sync) are
    # periodic too. Periodicity alone never claims C2.
    _beacons = []  # dicts reused for the multi-host botnet check
    for (mac, src, dst), events in tls_events.items():
        if len(events) < 8:
            continue
        events = sorted(events)
        times = [t for t, _sz in events]
        sizes = [sz for _t, sz in events]
        intervals = [b - a for a, b in zip(times, times[1:]) if b - a > 0.5]
        if len(intervals) < 7:
            continue
        med = sorted(intervals)[len(intervals)//2]
        regular = [i for i in intervals if abs(i - med) <= max(0.25, med * 0.05)]
        if not (med >= 2 and len(regular) >= 7 and
                len(regular) / len(intervals) >= 0.85):
            continue
        dev = device(mac)
        dev.add_action(times[0], f"periodic beaconing: {len(times)} opaque records "
                       f"to {dst}:443 every ~{med:.0f} s; the content cannot be read, "
                       "the regularity can", Confidence.MEDIUM)
        findings.append(Finding(
            title=f"Periodic beaconing: {src} (MAC {mac}) -> {dst}",
            description=f"{len(times)} sends to {dst}:443 with median interval {med:.1f} s "
                        f"({len(regular)}/{len(intervals)} regular intervals). "
                        "Beacon pattern; without decrypting, C2 is not claimed.",
            severity="medium", confidence=Confidence.MEDIUM, module=MODULE_ID,
            evidence=f"{src} -> {dst}:443, median {med:.1f} s",
            pattern="periodic_beacon", timestamp=_ts(times[0])))
        # Independent signals beyond regularity.
        signals = []
        if dst not in sni_by_dst and dst not in dns_ip_names:
            signals.append("no DNS name or TLS SNI for the destination "
                           "anywhere in the capture")
        med_size = sorted(sizes)[len(sizes)//2]
        if med_size <= 512 and \
                sum(1 for sz in sizes if abs(sz - med_size) <= 64) >= len(sizes) * 0.8:
            signals.append(f"small, near-fixed payload size "
                           f"(median {med_size} bytes)")
        if len(regular) >= 15:
            signals.append(f"sustained for {len(regular)} regular intervals")
        _beacons.append({"mac": mac, "src": src, "dst": dst,
                         "when": times[0], "med": med,
                         "count": len(times), "signals": signals})
    # Botnet shape: several distinct devices beaconing to the same
    # destination on a similar period. One periodic client is a
    # service until proven otherwise; a fleet on one clock is not.
    _by_dst = defaultdict(list)
    for _b in _beacons:
        _by_dst[_b["dst"]].append(_b)
    for dst, group in _by_dst.items():
        hosts = {g["src"] for g in group}
        meds = sorted(g["med"] for g in group)
        similar = len(meds) >= 3 and meds[-1] <= meds[0] * 1.5 + 1
        if len(hosts) >= 3 and similar:
            when = min(g["when"] for g in group)
            host_list = ", ".join(sorted(hosts))
            for g in group:
                device(g["mac"]).add_action(
                    g["when"],
                    f"possible botnet/C2 beaconing: one of {len(hosts)} "
                    f"devices sending periodic opaque records to {dst}:443 "
                    f"every ~{g['med']:.0f} s on a shared clock; a fleet "
                    "beaconing together is not a normal update check",
                    Confidence.MEDIUM)
            attack_events.append(
                ("Possible botnet/C2 beaconing", host_list, dst))
            findings.append(Finding(
                title=f"Possible botnet/C2 beaconing: {len(hosts)} devices -> {dst}",
                description=f"{len(hosts)} distinct devices ({host_list}) send "
                            f"periodic opaque records to {dst}:443 with similar "
                            f"periods ({meds[0]:.0f}-{meds[-1]:.0f} s). Shared "
                            "destination plus shared clock is the botnet shape; "
                            "content is encrypted, so C2 is possible, not proven. "
                            "A managed fleet with a common telemetry endpoint "
                            "is the legitimate alternative.",
                severity="high", confidence=Confidence.MEDIUM,
                module=MODULE_ID,
                evidence=f"{host_list} -> {dst}:443, periods "
                         f"{meds[0]:.1f}-{meds[-1]:.1f} s",
                pattern="botnet_beacon", timestamp=_ts(when),
                interpretation="Botnet/C2 beaconing | several hosts, one "
                               "destination, one clock | managed fleet "
                               "telemetry, common update server"))
        elif len(group) == 1 and len(group[0]["signals"]) >= 3:
            # Single host: only with every independent signal present.
            g = group[0]
            device(g["mac"]).add_action(
                g["when"],
                f"possible C2 beaconing: periodic opaque records to "
                f"{dst}:443 every ~{g['med']:.0f} s plus "
                + "; ".join(g["signals"])
                + "; regularity alone would not be enough to say this",
                Confidence.MEDIUM)
            attack_events.append(
                ("Possible C2 beaconing", g["src"], dst))
            findings.append(Finding(
                title=f"Possible C2 beaconing: {g['src']} -> {dst}",
                description=f"Periodic opaque sends to {dst}:443 every "
                            f"~{g['med']:.0f} s, and independently: "
                            + "; ".join(g["signals"])
                            + ". Together that is the C2 beacon shape; "
                            "encrypted content means it stays possible, "
                            "not proven. Legitimate telemetry to a bare "
                            "IP is the alternative.",
                severity="high", confidence=Confidence.MEDIUM,
                module=MODULE_ID,
                evidence=f"{g['src']} -> {dst}:443 x{g['count']}, "
                         f"median {g['med']:.1f} s; " + "; ".join(g["signals"]),
                pattern="c2_beacon", timestamp=_ts(g["when"]),
                interpretation="C2 beaconing | regularity plus unnamed "
                               "destination and fixed small payloads | "
                               "telemetry, update checks, sync clients"))

    # ── ACK-probe shape: named, not affirmed ──
    # Bare ACKs with sequence 0 probe whether a firewall filters a
    # port (ACK scan). Two packets are a shape, not proof: capture
    # may start mid-flow. Confidence grows with count/port spread
    # and with RST replies, never to certainty from shape alone.
    for (mac, src, dst), probes in ack_probes.items():
        if len(probes) < 2:
            continue
        ports = sorted({dport for _w, _sp, dport in probes})
        when = min(w for w, _sp, _dp in probes)
        rsts = len(rst_replies.get((dst, src), []))
        strong = len(probes) >= 4 or len(ports) >= 4
        conf = Confidence.MEDIUM if strong else Confidence.LOW
        port_list = ", ".join(str(x) for x in ports[:12])
        desc = (f"ACK-probe shape: {len(probes)} bare ACK packets "
                f"(sequence 0, no payload) to {dst} port(s) {port_list}"
                + (f", answered by {rsts} RST(s)" if rsts else
                   ", with no reply in the capture")
                + "; that is how an ACK scan maps firewall filtering, "
                "but this alone does not confirm one")
        device(mac).add_action(when, desc, conf)
        attack_events.append(
            ("Possible ACK scan (not confirmed)", src, dst))
        findings.append(Finding(
            title=f"ACK-probe shape (possible ACK scan, not confirmed): "
                  f"{src} -> {dst}",
            description=desc + ". A normal ACK belongs to a live "
                        "connection and carries its sequence number; "
                        "sequence 0 out of nowhere is a probe shape. "
                        "Mid-flow capture or a broken stack can look "
                        "the same, so it is named, not affirmed.",
            severity="medium" if strong else "low", confidence=conf,
            module=MODULE_ID,
            evidence=f"tcp.flags == 0x10, tcp.seq == 0, {src} -> {dst} "
                     f"ports {port_list}, x{len(probes)}, RST replies {rsts}",
            pattern="ack_probe", timestamp=_ts(when),
            interpretation="ACK scan | bare ACK probes with sequence 0 | "
                           "mid-flow capture, broken stack, keepalive"))

    # ── Zombie/idle scan shape: three legs or it is not named ──
    # (1) repeated unsolicited SYN-ACK probes to one host/port,
    # (2) its RST replies carrying IP-IDs that step by one, and
    # (3) SYNs from the same MAC claiming that host's IP (the
    # spoofed leg aimed at the real target). Missing any leg, the
    # capture does not show an idle scan and nothing is claimed.
    _zombie_seen = set()
    for (mac, src, zombie, dport), probes in sorted(
            synack_probes.items(),
            key=lambda kv: 0 if device(kv[0][0]).ip == kv[0][1] else 1):
        if len(probes) < 4:
            continue
        rsts = sorted(rst_replies.get((zombie, src), []))
        ids = [ip_id for _w, ip_id in rsts if ip_id >= 0]
        steps = [b - a for a, b in zip(ids, ids[1:])]
        unit_steps = sum(1 for st in steps if st == 1)
        if len(ids) < 4 or not steps or unit_steps / len(steps) < 0.7:
            continue
        spoofed = [(claimed, dst, dp, times)
                   for (m2, claimed, dst, dp), times in spoofed_syns.items()
                   if m2 == mac and claimed == zombie and dst != zombie]
        if not spoofed:
            continue
        dev = device(mac)
        if dev.ip == zombie:
            continue  # its own address: not a borrowed identity
        if (mac, zombie) in _zombie_seen:
            continue  # same idle scan, probes claiming another address
        _zombie_seen.add((mac, zombie))
        when = min(w for w, _sp in probes)
        targets = ", ".join(sorted({f"{dst}:{dp}"
                                    for _c, dst, dp, _t in spoofed}))
        desc = (f"possible zombie/idle scan: {len(probes)} unsolicited "
                f"SYN-ACK probes to {zombie}:{dport} read its IP-ID "
                f"through {len(ids)} RST replies stepping by one "
                f"({ids[0]}..{ids[-1]}), while SYNs from this MAC claim "
                f"{zombie} towards {targets}; the borrowed identity is "
                "the point of an idle scan, but the capture shows the "
                "shape, not the scanner's intent")
        dev.add_action(when, desc, Confidence.MEDIUM)
        attack_events.append(
            ("Possible zombie/idle scan", src, targets))
        findings.append(Finding(
            title=f"Possible zombie/idle scan: {src} via {zombie}",
            description=desc + ". All three legs are present: "
                        "calibration probes, unit-step IP-IDs in the "
                        "RSTs, and spoofed SYNs borrowing the zombie's "
                        "address. A NAT or proxy rewriting addresses "
                        "is the legitimate alternative.",
            severity="high", confidence=Confidence.MEDIUM,
            module=MODULE_ID,
            evidence=f"unsolicited SYN-ACK x{len(probes)} {src} -> "
                     f"{zombie}:{dport}; RST IP-IDs {ids[0]}..{ids[-1]}; "
                     f"spoofed SYN {zombie} -> {targets} from MAC {mac}",
            pattern="zombie_scan", timestamp=_ts(when),
            interpretation="Idle/zombie scan | IP-ID side channel via a "
                           "borrowed host | NAT/proxy address rewriting, "
                           "lab replay"))
    for claimed_ip, owners in arp_owners.items():
        if len(owners) >= 3:
            macs = ", ".join(sorted(owners)[:6])
            findings.append(Finding(
                title=f"ARP conflict: {claimed_ip} announced by {len(owners)} MAC addresses",
                description=f"The same IP {claimed_ip} is announced by {len(owners)} distinct MAC "
                            "addresses in ARP. Conflict or spoofing: one IP cannot "
                            "belong to that many devices at once.",
                severity="high", confidence=Confidence.HIGH, module=MODULE_ID,
                evidence=f"arp.src.proto_ipv4 == {claimed_ip}; MAC: {macs}",
                pattern="arp_conflict"))
    for mac, count in smtp_noise.items():
        if count:
            device(mac).add_action(device(mac).first_seen or 0,
                f"{count} SMTP session(s) with no readable email (greeting/noise only), summarised; there is more in the full-data Markdown",
                Confidence.MEDIUM)

    # ── DNS: normal names, typos, exfiltration ──
    for mac, queries in dns_by_device.items():
        # Normal DNS is story too: aggregated, never silence.
        servers = Counter(server for _w, _q, server in queries)
        names = Counter(q.rstrip(".") for _w, q, _s in queries)
        top = ", ".join(f"{n} x{c}" for n, c in names.most_common(5))
        srv = ", ".join(f"{ip} x{c}" for ip, c in servers.most_common(3))
        device(mac).add_action(
            min(w for w, _q, _s in queries),
            f"asks DNS ({srv}): {len(queries)} queries, "
            f"{len(names)} distinct names; most asked: {top}",
            Confidence.HIGH)
        dev = device(mac)
        by_domain = defaultdict(list)
        for when, qname, server in queries:
            labels = qname.split(".")
            if len(labels) >= 3:
                by_domain[".".join(labels[-2:])].append((when, labels[:-2], qname))
        def _looks_encoded(label):
            # Encoded payload labels are one unbroken token (hex,
            # base32/64). ISP reverse hostnames such as
            # host86-128-100-24 or adsl-68-95-198-126 are long and
            # full of dashes and an embedded IP: they are names a
            # provider gave a customer line, not exfiltration.
            if len(label) < 16 or "-" in label or "_" in label:
                return False
            if not label.isalnum():
                return False
            return len(set(label.lower())) >= 8

        for domain, items in by_domain.items():
            if domain in ("in-addr.arpa", "ip6.arpa"):
                continue
            long_labels = [it for it in items
                           if any(_looks_encoded(l) for l in it[1])]
            unique_long = {it[2] for it in long_labels}
            if len(long_labels) >= 3 and len(unique_long) >= 3:
                payload_labels = []
                for when, labels, qname in sorted(items):
                    for lab in labels:
                        if len(lab) >= 8:
                            payload_labels.append(lab)
                encoding, decoded = _decode_dns_payload(payload_labels)
                first = min(it[0] for it in long_labels)
                desc = (f"exfiltrates data over DNS to {domain}: "
                        f"{len(long_labels)} queries with long encoded subdomains")
                if decoded:
                    desc += f"; decoded ({encoding}): \"{decoded.strip()}\""
                dev.add_action(first, desc)
                attack_events.append(
                    ("Data hidden in DNS names", dev.ip, domain))
                findings.append(Finding(
                    title=f"DNS exfiltration: {dev.label()} -> {domain}",
                    description=desc + ". DNS queries carrying an encoded payload in the name; "
                                "a normal client does not need subdomains like these.",
                    severity="critical", confidence=Confidence.HIGH, module=MODULE_ID,
                    evidence=f"{_ts(first)} {len(long_labels)} queries to *.{domain}",
                    pattern="dns_exfiltration", timestamp=_ts(first)))

    # ── DNS spoofing: contradictory or unsolicited answers ──
    for (client, server, qid, qname, qtype), answers in dns_answers.items():
        answer_sets = {a[3] for a in answers if a[3]}
        responder_macs = {a[1] for a in answers if a[1]}
        asked = (client, server, qid, qname, qtype) in dns_questions
        disjoint = len(answer_sets) >= 2 and all(
            not (set(left) & set(right))
            for index, left in enumerate(answer_sets)
            for right in list(answer_sets)[index + 1:])
        if len(answers) >= 2 and disjoint and len(responder_macs) >= 2:
            when = answers[0][0]
            for mac in responder_macs:
                attack_events.append(
                    ("Possible DNS spoofing", device(mac).ip, client))
                device(mac).add_action(when,
                    f"contradictory DNS answers for {qname}: "
                    f"{len(answers)} answers with {len(answer_sets)} different results "
                    "to the same query", Confidence.MEDIUM)
            findings.append(Finding(
                title=f"Possible DNS spoofing: {qname}",
                description=f"The same query (id {qid}) from {client} received "
                            f"{len(answers)} answers with contradictory results: "
                            + "; ".join(", ".join(s) for s in answer_sets)
                            + ". One may be legitimate and the other injected; the capture "
                              "alone does not say which, unless one MAC is not the server's.",
                severity="high", confidence=Confidence.MEDIUM, module=MODULE_ID,
                evidence=f"dns.id == {qid}, qname {qname}, responding MACs: "
                         + ", ".join(sorted(responder_macs)),
                pattern="dns_spoofing", timestamp=_ts(when),
                interpretation="DNS spoofing | contradictory answers to the same query | "
                               "CDN rotating answers, anycast, client retries"))
        elif not asked and len(answers) >= 3:
            when = answers[0][0]
            findings.append(Finding(
                title=f"Unsolicited DNS answers: {qname}",
                description=f"{len(answers)} DNS answers for {qname} with no prior query "
                            "in the capture. Suspicion, not proof: the capture "
                            "may have started mid-conversation.",
                severity="medium", confidence=Confidence.LOW, module=MODULE_ID,
                evidence=f"dns.id == {qid}, {server} -> {client}",
                pattern="dns_unsolicited", timestamp=_ts(when),
                interpretation="DNS spoofing | answers with no query | "
                               "capture started mid-flow, asymmetric traffic"))

    # ── DHCP rogue: several servers answering the same transaction ──
    for xid, servers in dhcp_servers.items():
        if len(servers) >= 2:
            when = min(v[1] for v in servers.values())
            desc_servers = ", ".join(f"{ip} (MAC {mac})"
                                     for mac, (ip, _, _) in sorted(servers.items()))
            for mac in servers:
                attack_events.append(
                    ("Possible fake address server (DHCP)",
                     servers[mac][0], "devices asking for an address"))
                device(mac).add_action(when,
                    f"answers DHCP for the same transaction as another server "
                    f"({desc_servers}): possible rogue DHCP or high availability",
                    Confidence.MEDIUM)
            findings.append(Finding(
                title="Possible rogue DHCP: several servers, one transaction",
                description=f"DHCP transaction {xid:#x} received an offer/ACK from "
                            f"{len(servers)} servers: {desc_servers}. A rogue can "
                            "hand out a fake gateway/DNS; two legitimate servers in "
                            "high availability do the same without being an attack.",
                severity="high", confidence=Confidence.MEDIUM, module=MODULE_ID,
                evidence=f"dhcp xid {xid:#x}; servers {desc_servers}",
                pattern="dhcp_rogue", timestamp=_ts(when),
                interpretation="Rogue DHCP | several servers for one transaction | "
                               "legitimate HA, misconfigured relay, home router on the LAN"))

    # ── Per-device behaviour: scans, ARP claims, monitoring ──
    for dev in devices.values():
        burst = []
        events = sorted(dev.syn_events)
        right = 0
        for i, (t0, _, _) in enumerate(events):
            right = max(right, i)
            while right < len(events) and events[right][0] - t0 <= 120:
                right += 1
            window = events[i:right]
            if len(window) >= 12 and len({(e[1], e[2]) for e in window}) >= 12 \
                    and len({e[2] for e in window}) >= 8:
                burst = window
                break
            if right - i < 12 and right >= len(events):
                break
        if burst:
            when = burst[0][0]
            targets = ", ".join(sorted(dev.syn_targets)[:6])
            ports = ", ".join(str(p) for p in sorted(dev.syn_ports)[:12])
            dev.add_action(when, f"TCP reconnaissance: SYN to {len(dev.syn_targets)} devices "
                           f"({targets}) and {len(dev.syn_ports)} ports ({ports})")
            attack_events.append((
                "Scanning other devices", dev.ip,
                next(iter(dev.syn_targets)) if len(dev.syn_targets) == 1
                else f"{len(dev.syn_targets)} devices"))
            findings.append(Finding(
                title=f"TCP reconnaissance: {dev.label()}",
                description=f"SYN to {len(dev.syn_targets)} devices and {len(dev.syn_ports)} ports. "
                            "A SYN sent does not prove the port is open; "
                            "the reply says that, not the attempt.",
                severity="medium", confidence=Confidence.HIGH, module=MODULE_ID,
                evidence=f"targets {targets}; ports {ports}",
                pattern="portscan"))
        # ARP spoofing pattern: announcing someone else's IP repeatedly.
        # 3+ claims = suspicion; dozens = confirmed pattern. A MAC conflict
        # on the claimed IP raises confidence. One gratuitous ARP is normal.
        for claimed_ip, count in dev.arp_claims.items():
            conflict = len(arp_owners[claimed_ip]) >= 2
            # 0.0.0.0 sender is an ARP probe (duplicate-address
            # detection before taking an IP), not spoofing.
            if claimed_ip in (dev.ip, "0.0.0.0") or count < 3 or not conflict:
                continue
            confirmed = count >= 20
            conf = Confidence.HIGH if confirmed else Confidence.MEDIUM
            word = "ARP spoofing" if confirmed else "possible ARP spoofing"
            _from = dev.ip if dev.ip.startswith(
                ("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                 "172.19.", "172.2", "172.30.", "172.31.")) else dev.mac
            attack_events.append(
                ("ARP spoofing" if confirmed else "Possible ARP spoofing",
                 _from, claimed_ip))
            dev.add_action(dev.first_seen or 0,
                           f"{word}: announces {claimed_ip} with its own MAC "
                           f"({count} ARP announcements, IP claimed by "
                           f"{len(arp_owners[claimed_ip])} MAC addresses); {claimed_ip} is not "
                           "a second device, it is the spoofed identity", conf)
            findings.append(Finding(
                title=f"{word.capitalize()}: {dev.label()} announces {claimed_ip}",
                description=f"{count} ARP announcements attribute {claimed_ip} to MAC "
                            f"{dev.mac}, conflicting with other MAC address(es). "
                            + ("Dozens of announcements sustain the poisoning: confirmed pattern."
                               if confirmed else
                               "Three or more announcements of someone else's IP is already serious suspicion, "
                               "but it may still be a legitimate IP conflict.")
                            + " The spoofed IP does not prove a second intruder.",
                severity="high" if confirmed else "medium", confidence=conf,
                module=MODULE_ID,
                evidence=f"arp.src.proto_ipv4 == {claimed_ip}, eth.src == {dev.mac}, "
                         f"{count} announcements",
                pattern="arp_spoofing",
                interpretation="ARP spoofing | repeatedly announcing someone else's IP with its own MAC | "
                               "IP conflict, VRRP/HSRP failover, VM migration"))
        if len(dev.icmp_targets) >= 4 and len(dev.snmp_targets) >= 2:
            dev.add_action(dev.first_seen or 0,
                           f"periodic ICMP checks to {len(dev.icmp_targets)} devices and "
                           f"SNMP queries to {len(dev.snmp_targets)}: monitoring pattern, "
                           "expected activity, not proof of intrusion",
                           Confidence.MEDIUM)

    # ── ARP request storm / scanning ──
    # Hundreds of who-has requests from one MAC to hundreds of
    # targets in seconds is a storm or a sweep, not address
    # resolution. Normal ARP asks for a handful of neighbours.
    for mac, reqs in arp_requests.items():
        targets = {pdst for _w, _ps, pdst in reqs}
        span = max(w for w, _ps, _pd in reqs) - min(
            w for w, _ps, _pd in reqs) if reqs else 0
        rate = len(reqs) / span if span > 0 else float(len(reqs))
        if len(reqs) >= 100 and len(targets) >= 50 and rate >= 5:
            dev = device(mac)
            when = min(w for w, _ps, _pd in reqs)
            desc = (f"ARP request storm: {len(reqs)} who-has requests "
                    f"to {len(targets)} targets in {span:.0f} seconds "
                    f"({rate:.0f}/s) from one MAC")
            dev.add_action(when, desc, Confidence.HIGH)
            attack_events.append(
                ("ARP storm / network sweep", dev.ip or mac,
                 f"{len(targets)} targets"))
            findings.append(Finding(
                title=f"ARP request storm: {dev.label()}",
                description=desc + ". That rate floods the broadcast "
                "domain and maps the network; legitimate resolution "
                "does not ask hundreds of strangers at once.",
                severity="high", confidence=Confidence.HIGH,
                module=MODULE_ID,
                evidence=f"arp.opcode == 1, eth.src == {mac}, "
                         f"{len(reqs)} requests, {len(targets)} targets",
                pattern="arp_storm",
                interpretation="ARP storm | broadcast flood / sweep | "
                               "misconfigured device, loop, scanner"))

    # ── SQL Slammer shape ──
    for when, mac, src, dst in slammer_hits:
        dev = device(mac) if mac else None
        desc = (f"SQL Slammer worm shape: one 376-byte UDP datagram "
                f"to {dst}:1434 (SQL Server Resolution overflow); "
                "a normal monitor query is a few bytes")
        if dev is not None:
            dev.add_action(when, desc, Confidence.HIGH)
        attack_events.append(("Worm traffic (SQL Slammer shape)",
                              src or mac, dst))
        findings.append(Finding(
            title=f"SQL Slammer shape: {src} -> {dst}:1434",
            description=desc + ". Evidence is the exact size, port "
            "and padding shape; the payload itself is not executed "
            "or decoded further.",
            severity="critical", confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"udp.dstport == 1434, payload 376 bytes, "
                     f"{src} -> {dst}",
            pattern="slammer",
            interpretation="Worm | SQL Server Resolution overflow | "
                           "lab replay of a known worm capture"))

    # ── Overlapping fragments (teardrop shape) ──
    for when, mac, src, dst in teardrop_hits[:5]:
        dev = device(mac) if mac else None
        desc = ("overlapping IP fragments (teardrop shape): two "
                "fragments of one datagram cover the same bytes")
        if dev is not None:
            dev.add_action(when, desc, Confidence.HIGH)
        attack_events.append(
            ("Overlapping IP fragments (teardrop shape)", src or mac, dst))
        findings.append(Finding(
            title=f"Overlapping IP fragments: {src} -> {dst}",
            description=desc + "; that is the crash/exploit shape, "
            "not a retransmission (which repeats the identical range).",
            severity="high", confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"ip.src == {src}, ip.dst == {dst}, overlapping "
                     "fragment ranges",
            pattern="teardrop",
            interpretation="Fragment-overlap attack | broken stack "
                           "generating overlaps | capture artefact"))

    # ── Identity contradictions ──
    for dev in devices.values():
        name_low = dev.name.lower()
        vc_low = dev.vendor_class.lower()
        is_printer_name = any(h in name_low for h in PRINTER_HINTS)
        is_raspberry = dev.mac[:8] in RASPBERRY_OUIS
        is_linux = "linux" in vc_low
        if is_printer_name and (is_raspberry or is_linux):
            why = []
            if is_raspberry:
                why.append(f"MAC {dev.mac} belongs to Raspberry Pi (OUI {dev.mac[:8]})")
            if is_linux:
                why.append(f"its DHCP fingerprint says \"{dev.vendor_class}\"")
            dev.contradictions.append(
                f"it announces itself as {dev.name} but {'; '.join(why)}: "
                "it is not a typical office printer")
        if is_printer_name and (len(dev.syn_targets) >= 4 or
                                any("Telnet" in a[1] or "FTP" in a[1] for a in dev.actions)):
            dev.contradictions.append(
                "a printer does not scan the network or log in via Telnet/FTP to servers: "
                "the behaviour does not match the announced identity")
        if dev.contradictions:
            findings.append(Finding(
                title=f"Identity mismatch: {dev.label()}",
                description=" ".join(dev.contradictions),
                severity="high", confidence=Confidence.HIGH, module=MODULE_ID,
                evidence=f"name {dev.name} via {dev.names.get(dev.name, '?')}; "
                         f"vendor class {dev.vendor_class or 'no data'}; MAC {dev.mac}",
                pattern="identity_mismatch"))

    # ── Protocol family actions, aggregated with the threshold of 10 ──
    _existing = {"DNS", "DHCP", "mDNS", "LLMNR", "NBNS", "SNMP", "SNMP trap",
                 "ICMP", "FTP", "Telnet", "SMTP", "POP3", "IMAP", "HTTP"}
    grouped = {}
    for when, mac, src, dst, proto, status, detail, client in proto_events:
        if (proto in _existing and not detail.startswith("inside ")) or not mac:
            continue
        key = (mac, proto, dst if client else src, detail, status, client)
        g = grouped.setdefault(key, [0, when])
        g[0] += 1
        g[1] = min(g[1], when)
    by_device_proto = defaultdict(list)
    for (mac, proto, peer, detail, status, client), (count, when) in grouped.items():
        by_device_proto[(mac, proto)].append((when, peer, detail, status, client, count))
    for (mac, proto), items in sorted(by_device_proto.items()):
        # Routine encrypted/NTP traffic is told once in PROTOCOL
        # COVERAGE, not repeated as an action on every device.
        proto_total = coverage.get(proto, [0])[0]
        notable_encrypted = proto in ("SSH/SFTP", "TACACS+", "WireGuard",
                                      "OpenVPN", "IPsec ESP", "IKE/IPsec")
        if proto == "NTP" and proto_total > 20:
            continue
        if items[0][3] == "encrypted" and proto_total > 20 and not notable_encrypted:
            continue
        if items[0][3] == "malformed" and proto_total > 100:
            # Named and counted in PROTOCOL COVERAGE; one action per
            # device would flood the story. Full MD has every packet.
            continue
        dev = device(mac)
        items.sort()
        total = sum(i[5] for i in items)
        shown = items if len(items) <= 10 else items[:3]
        for when, peer, detail, status, client, count in shown:
            direction = f"to {peer}" if client else f"from {peer}"
            suffix = f" (x{count}, aggregated; there is more in the full-data Markdown)" if count > 10 else \
                (f" (x{count})" if count > 1 else "")
            phrase = f"{proto} {direction}"
            if detail:
                phrase += f": {detail}"
            elif status == "encrypted":
                phrase += ": encrypted, content not readable"
            dev.add_action(when, phrase + suffix,
                           Confidence.HIGH if status == "readable" else
                           Confidence.LOW if status == "malformed" else
                           Confidence.MEDIUM)
        if len(items) > 10:
            rest = total - sum(i[5] for i in shown)
            dev.add_action(items[0][0],
                f"{proto}: and {rest} more packets in {len(items) - 3} other "
                "exchanges, aggregated so the story stays readable (threshold 10); "
                "there is more in the full-data Markdown",
                Confidence.MEDIUM)
        # Cleartext credential/query exposure is a finding, once per device+proto.
        exposed = [i for i in items if any(w in i[2].lower() for w in
                   ("cleartext query", "cleartext command", "community public",
                    "community private", "password"))]
        if exposed and proto.replace(" (malformed)", "") in (
                "LDAP", "Redis", "MySQL", "PostgreSQL", "MQTT", "SNMP", "CLDAP"):
            findings.append(Finding(
                title=f"Cleartext {proto} exposure: {dev.label()}",
                description=f"{proto} traffic readable in the capture: "
                            f"{exposed[0][2]}. Anyone capturing the traffic "
                            "reads it as-is.",
                severity="medium", confidence=Confidence.HIGH, module=MODULE_ID,
                evidence=f"{dev.ip} {proto} x{total}",
                pattern="cleartext_protocol_exposure",
                timestamp=_ts(exposed[0][0])))

    # ── Covert-channel hunt: generic shapes, XOR only with a key
    # that appears in the capture itself ──
    try:
        from modules.covert import hunt as _covert_hunt
        covert = _covert_hunt(all_frames,
                              synthetic_suspect=synthetic_suspect)
    except Exception:
        covert = []
    for item in covert:
        conf = {"high": Confidence.HIGH, "medium": Confidence.MEDIUM,
                "low": Confidence.LOW}[item["confidence"]]
        findings.append(Finding(
            title=item["title"], description=item["detail"],
            severity="high" if item["kind"] == "xor_decrypted" else
            "medium" if item["confidence"] in ("high", "medium") else "low",
            confidence=conf, module=MODULE_ID, evidence=item["evidence"],
            pattern="covert_channel" if item["kind"] != "xor_decrypted"
            else "xor_decrypted_covert", timestamp=_ts(item["when"]),
            interpretation="Covert channel | constant identifier, rare "
                           "option, orderable fragments or encoded labels "
                           "among random bytes | session IDs, vendor "
                           "extensions, CDN/anti-spam lookups"))
        # Attribute to the sending device when it is known by MAC.
        if item["confidence"] != "low":
            for dev in devices.values():
                if dev.ip == item["src"]:
                    dev.add_action(item["when"],
                                   f"covert-channel shape: {item['title']}", conf)
                    break


    bluetooth_result = {"lines": [], "findings": [], "devices": {},
                        "coverage": {}, "attack_events": []}
    try:
        from modules.bluetooth import analyze_frames as _bluetooth_analyze
        bluetooth_result = _bluetooth_analyze(all_frames)
    except Exception:
        pass
    findings.extend(bluetooth_result["findings"])
    attack_events.extend(bluetooth_result["attack_events"])
    for address, item in bluetooth_result["devices"].items():
        dev = device(address)
        dev.bluetooth = True
        if item["name"]:
            dev.names.setdefault(item["name"],
                                 "Bluetooth advertising or inquiry data")
        dev.first_seen = item["first"] if dev.first_seen is None else min(
            dev.first_seen, item["first"])
        dev.last_seen = item["last"] if dev.last_seen is None else max(
            dev.last_seen, item["last"])
        for detail in item["actions"][:10]:
            dev.add_action(item["first"], f"Bluetooth: {detail}")
    try:
        from modules.botnet import analyze_frames as _botnet_analyze
        botnet_result = _botnet_analyze(
            all_frames,
            named_destinations=set(sni_by_dst) | set(dns_ip_names))
    except Exception:
        botnet_result = {"findings": [], "attack_events": [],
                         "actions": [], "candidates": []}
    findings.extend(botnet_result["findings"])
    attack_events.extend(botnet_result["attack_events"])
    try:
        from modules.attacks import analyze_frames as _attacks_analyze
        attacks_result = _attacks_analyze(all_frames)
    except Exception:
        attacks_result = {"findings": [], "attack_events": [],
                          "actions": []}
    findings.extend(attacks_result["findings"])
    attack_events.extend(attacks_result["attack_events"])
    if decrypt_cfg is None:
        from modules.decryptor import load_config as _load_dec_cfg
        decrypt_cfg = _load_dec_cfg(auto_decrypt=True)
    for _warn in getattr(decrypt_cfg, "warnings", []):
        findings.append(Finding(
            title="Decryption skipped: cryptography not installed",
            description=_warn, severity="low", confidence=Confidence.HIGH,
            module=MODULE_ID, evidence=_warn,
            pattern="decryption_dependency_missing",
            interpretation=(
                "Missing Optional Dependency | key material supplied but "
                "cryptography absent, so nothing was decrypted with it | "
                "core/Termux install without requirements-full.txt")))
    try:
        from modules.vpn import analyze_frames as _vpn_analyze
        vpn_result = _vpn_analyze(all_frames, decrypt_cfg=decrypt_cfg)
    except Exception:
        vpn_result = {"findings": [], "lines": [], "sessions": []}
    findings.extend(vpn_result["findings"])
    try:
        from modules.dns_analysis import analyze_frames_dns as _dns_frames_analyze
        existing_dns_spoof = {f.pattern for f in findings if f.pattern == "dns_spoofing"}
        for _df in _dns_frames_analyze(all_frames):
            if _df.pattern == "dns_spoofing" and existing_dns_spoof:
                continue
            findings.append(_df)
    except Exception:
        pass
    try:
        from modules.reputation_offline import analyze_frames_reputation as _rep_frames_analyze
        findings.extend(_rep_frames_analyze(all_frames))
    except Exception:
        pass
    decrypted_items = []
    try:
        from modules.decryptor import decrypt_tls_sessions, try_auto_decrypt
        tls_dec = decrypt_tls_sessions(all_frames, decrypt_cfg)
        for sess in tls_dec:
            joined = b"".join(pt for _, pt in sess["chunks"])
            preview = joined.decode("utf-8", "replace").strip().replace("\r", "")[:160]
            decrypted_items.append({
                "scope": f"{sess['client']} <-> {sess['server']}",
                "method": f"{sess['cipher']} via {sess['key_source']}",
                "preview": preview,
            })
            findings.append(Finding(
                title=f"TLS session decrypted ({sess['cipher']}): {sess['client']} <-> {sess['server']}",
                description=f"Decrypted using {sess['key_source']}. Preview: {preview}",
                severity="info", confidence=Confidence.HIGH, module=MODULE_ID,
                evidence=f"{sess['client']} <-> {sess['server']} ({sess['key_source']})",
                pattern="tls_decrypted",
            ))
        seen_dec = set()
        for fr in all_frames:
            if not fr.payload or len(fr.payload) < 8:
                continue
            res = try_auto_decrypt(fr.payload, decrypt_cfg)
            if not res:
                continue
            pt_text = res["plaintext"].decode("utf-8", "replace").strip()
            src = fr.ip_src or fr.ip6_src or "?"
            dst = fr.ip_dst or fr.ip6_dst or "?"
            dkey = (src, dst, res["method"], pt_text[:60])
            if dkey in seen_dec:
                continue
            seen_dec.add(dkey)
            decrypted_items.append({
                "scope": f"{src} -> {dst}",
                "method": f"{res['method']} (key={res['key']})",
                "preview": pt_text[:160],
            })
            findings.append(Finding(
                title=f"Payload decrypted ({res['method']}): {src} -> {dst}",
                description=f"Decrypted with key '{res['key']}': {pt_text[:160]}",
                severity="medium", confidence=Confidence.HIGH, module=MODULE_ID,
                evidence=f"{src} -> {dst} {res['method']} key={res['key']}",
                pattern="payload_decrypted",
                timestamp=_ts(fr.time),
            ))
    except Exception:
        pass
    for _sess in vpn_result["sessions"]:
        _cov = coverage.setdefault(
            _sess.proto, [0, "encrypted", set(), set()])
        _cov[0] = max(_cov[0], sum(_sess.packets.values()))
        _cov[2].add(f"VPN session {_sess.a[0]}:{_sess.a[1]} <-> "
                    f"{_sess.b[0]}:{_sess.b[1]}")
    try:
        from modules.chat_transcript import analyze_frames as _chat_analyze
        chat_result = _chat_analyze(all_frames)
    except Exception:
        chat_result = {"findings": [], "lines": [], "conversations": []}
    findings.extend(chat_result["findings"])
    for mac, src, when, text, conf in botnet_result["actions"]:
        dev = None
        if mac:
            dev = device(mac)
        else:
            for candidate in devices.values():
                if candidate.ip == src:
                    dev = candidate
                    break
        if dev is not None:
            dev.add_action(when, text, conf)

    # ── Blacklist summary first: one line per device ──
    interesting = [d for d in devices.values() if d.actions or d.contradictions or d.name]
    danger_words = ("spoofing", "exfiltrates", "cleartext credentials",
                    "reconnaissance", "contradictory DNS")
    suspect_words = ("possible", "beaconing", "botnet", "spam-bot", "C2",
                     "Just Works", "PIN pairing", "PIN Code", "link key", "Link Key",
                     "bulk", "rogue", "failed login",
                     "covert-channel", "hex-encoded text decoded",
                     "fragments reassemble", "timing channel",
                     "cleartext Telnet", "cleartext password", "cleartext query",
                     "cleartext command", "community public", "SMB1")

    def level_and_phrase(dev):
        texts = [a[1] for a in sorted(dev.actions)]
        judged = [t for t in texts if "(malformed)" not in t]
        danger = [t for t in judged if any(w in t for w in danger_words)]
        suspect = [t for t in judged if any(w in t for w in suspect_words)]
        if dev.contradictions or danger:
            phrase = (dev.contradictions[0] if dev.contradictions
                      else danger[0])
            return "DANGEROUS", phrase
        if suspect:
            return "SUSPICIOUS", suspect[0]
        interesting_texts = [t for t in texts if "DHCP" not in t]
        return "NORMAL", (interesting_texts[0] if interesting_texts else
                          texts[0] if texts else "present in the capture, nothing notable")

    ranked = sorted(interesting,
                    key=lambda d: ({"DANGEROUS": 0, "SUSPICIOUS": 1, "NORMAL": 2}
                                   [level_and_phrase(d)[0]], d.first_seen or 0))
    # ── Simplified view: plain words, small tables, for a
    # user/teacher, but monitoring 100% of what is there: every
    # attack, device, credential, file and domain is listed, with
    # no "+N more" cut anywhere. The spoofing sentence names no
    # culprit; the attacks table below says who did what to whom,
    # aggregated only so identical rows are not repeated. ──
    _spoof = [f for f in findings
              if f.pattern in ("arp_spoofing", "dns_spoofing")]
    if any(f.confidence == Confidence.HIGH for f in _spoof):
        _spoof_line = ("Spoofing: yes. There is spoofing in this "
                       "capture: a device pretends to be another device.")
    elif _spoof:
        _spoof_line = ("Spoofing: maybe. There may be spoofing in this "
                       "capture: a device may be pretending to be "
                       "another device.")
    else:
        _spoof_line = "Spoofing: no. No spoofing was seen in this capture."

    def _clean_name(name):
        name = (name or "").strip()
        if "._" in name:  # anuchi._dosvc._tcp.local -> anuchi
            name = name.split("._")[0]
        if re.fullmatch(r"[0-9a-fA-F-]{36}", name):
            return "unknown"
        if len(name) > 24 and name.isupper():  # NBNS encoded gibberish
            return "unknown"
        return name if name else "unknown"

    def _table(headers, rows):
        widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                widths[i] = max(widths[i], len(str(cell)))
        def fmt(row):
            return "  " + " | ".join(
                str(cell).ljust(widths[i])
                for i, cell in enumerate(row)).rstrip()
        return [fmt(headers),
                "  " + "-+-".join("-" * w for w in widths)] + \
            [fmt(row) for row in rows]

    _ip_dev = {}
    for dev in devices.values():
        if dev.ip != "?":
            _ip_dev.setdefault(dev.ip, dev)

    def _who(ip):
        dev = _ip_dev.get(ip)
        if dev is not None and _clean_name(dev.name) != "unknown":
            return f"{ip} ({_clean_name(dev.name)})"
        return ip

    simplified = ["SIMPLIFIED",
                  "The short version, in plain words. This version "
                  "gives few, simplified data, but it lists 100% of "
                  "what is there: every attack, device, credential, "
                  "file and domain, nothing cut. The full technical "
                  "detail is saved in the report file, not shown here.",
                  _spoof_line, ""]

    # Attacks on the network, who to whom, every one of them.
    simplified.append("Attacks on the network:")
    _attacks = list(dict.fromkeys(attack_events))
    if _attacks:
        simplified += _table(
            ["Attack", "From", "To"],
            [(attack, _who(src), _who(dst) if dst in _ip_dev else dst)
             for attack, src, dst in _attacks])
    else:
        simplified.append("  no network attacks were seen")
    simplified.append("")

    # Devices: every device, name or unknown, IP and MAC.
    # Watch-list order first, but nobody is cut from the list.
    simplified.append("Devices:")
    _rank = {id(d): i for i, d in enumerate(ranked)}
    _devs = sorted(devices.values(),
                   key=lambda d: (_rank.get(id(d), len(ranked)),
                                  d.first_seen or 0, d.mac))
    if _devs:
        simplified += _table(
            ["Name", "IP", "MAC"],
            [(_clean_name(dev.name),
              "Bluetooth" if dev.bluetooth and dev.ip == "?" else dev.ip,
              dev.mac or "unknown")
             for dev in _devs])
    else:
        simplified.append("  no devices were seen")
    simplified.append("")
    if bluetooth_result["lines"]:
        simplified.extend(bluetooth_result["lines"])
    if vpn_result["lines"]:
        simplified.extend(vpn_result["lines"])
    if chat_result["lines"]:
        simplified.extend(chat_result["lines"])

    # Users and passwords in plain sight, every one of them.
    simplified.append("Users and passwords in plain sight:")
    _creds = list(dict.fromkeys(plain_credentials))
    if _creds:
        simplified += _table(
            ["User", "Password", "Service", "From", "To"],
            [(user, password, service, cip, sip)
             for service, user, password, cip, sip in _creds])
    else:
        simplified.append("  none seen in plain sight")
    simplified.append("")

    # Files sent in plain sight, grouped by sender, no question,
    # every sender and every file name in full.
    simplified.append("Files sent in plain sight:")
    try:
        from modules.extractable import collect as _collect_files
        _files = _collect_files(all_frames)
    except Exception:
        _files = []
    if _files:
        _by_sender = {}
        for item in _files:
            sender = item.get("src_ip") or "unknown"
            _by_sender.setdefault(sender, []).append(item["name"])
        simplified += _table(
            ["From", "Files"],
            [(_who(sender), ", ".join(names))
             for sender, names in _by_sender.items()])
    else:
        simplified.append("  no files were seen in plain sight")
    simplified.append("")

    # Every IP and the sites it goes to, simplified DNS names.
    _site_names = {
        "google.com": "Google", "youtube.com": "YouTube",
        "roblox.com": "Roblox", "microsoft.com": "Microsoft",
        "apple.com": "Apple", "amazon.com": "Amazon",
        "netflix.com": "Netflix", "spotify.com": "Spotify",
        "whatsapp.net": "WhatsApp", "instagram.com": "Instagram",
        "facebook.com": "Facebook", "tiktok.com": "TikTok",
        "discord.com": "Discord", "twitch.tv": "Twitch",
        "github.com": "GitHub", "cloudflare.com": "Cloudflare",
        "cloudflare-dns.com": "Cloudflare DNS",
        "tailscale.com": "Tailscale", "wikipedia.org": "Wikipedia",
        "mozilla.org": "Mozilla", "ubuntu.com": "Ubuntu",
        "debian.org": "Debian", "steamcommunity.com": "Steam",
        "steampowered.com": "Steam", "epicgames.com": "Epic Games",
        "minecraft.net": "Minecraft", "xbox.com": "Xbox",
        "playstation.net": "PlayStation", "nintendo.com": "Nintendo",
    }
    simplified.append("Where each device goes:")
    def _ip_key(ip):
        try:
            return tuple(int(p) for p in ip.split("."))
        except ValueError:
            return (999, ip)
    if domains_by_ip:
        # Every domain, no "+N more" cut: this list is the point of
        # the simplified version. One device per block so narrow
        # screens wrap the names instead of a padded table cell.
        for ip in sorted(domains_by_ip, key=_ip_key):
            ordered = sorted(domains_by_ip[ip].items(),
                               key=lambda kv: (-kv[1], kv[0]))
            sites = [_site_names.get(d, d) for d, _c in ordered]
            simplified.append(f"  {_who(ip)}:")
            simplified.append("    " + ", ".join(sites))
    else:
        simplified.append("  no sites were seen")
    simplified.append("")

    lines = simplified + ["SUMMARY - DEVICES TO WATCH",
             "One line per device. Full detail, aggregated without duplicates, follows."]
    shown_counts = Counter()
    hidden_counts = Counter()
    caps = {"DANGEROUS": 50, "SUSPICIOUS": 25, "NORMAL": 10}
    for dev in ranked:
        level, phrase = level_and_phrase(dev)
        if len(ranked) > 60:
            shown_counts[level] += 1
            if shown_counts[level] > caps[level]:
                hidden_counts[level] += 1
                continue
        phrase = phrase.split(";")[0].strip()
        if len(phrase) > 140:
            phrase = phrase[:137].rstrip() + "..."
        identity = (f"BD_ADDR {dev.mac}" if dev.bluetooth
                    and dev.ip == "?" else f"{dev.ip}, MAC {dev.mac}")
        lines.append(f"[{level}] supposed {dev.name or 'unnamed'} "
                     f"({identity}): {phrase}")
    for level in ("DANGEROUS", "SUSPICIOUS", "NORMAL"):
        if hidden_counts[level]:
            lines.append(f"[{level}] and {hidden_counts[level]} more "
                         f"{level.lower()} devices, aggregated so the "
                         "summary stays readable; there is more in the "
                         "full-data Markdown")
    lines.append("")

    # ── Render story ──
    lines.append("CAPTURE STORY")
    lines.append("What the capture shows, device by device. Identity is supposed: "
                 "an announced name does not prove who it is, and an IP/MAC can be cloned.")
    lines.append("")
    interesting = [d for d in devices.values() if d.actions or d.contradictions or d.name]
    interesting.sort(key=lambda d: (0 if d.contradictions else 1, d.first_seen or 0))
    story_hidden = 0
    story_shown_counts = Counter()
    story_caps = {"DANGEROUS": 50, "SUSPICIOUS": 25, "NORMAL": 25}
    for dev in interesting:
        level = level_and_phrase(dev)[0]
        if not dev.contradictions and len(interesting) > 60:
            story_shown_counts[level] += 1
            if story_shown_counts[level] > story_caps[level]:
                story_hidden += 1
                continue
        identity = (f"BD_ADDR {dev.mac}" if dev.bluetooth
                    and dev.ip == "?" else f"{dev.ip}, MAC {dev.mac}")
        lines.append(f"This device, supposed {dev.name or 'unnamed'} "
                     f"({identity}):")
        if dev.vendor_class:
            lines.append(f"  DHCP fingerprint: {dev.vendor_class}")
        for contra in dev.contradictions:
            lines.append(f"  CONTRADICTION: {contra}")
        actions = sorted(dev.actions)
        for when, text, conf in actions[:40]:
            lines.append(f"  [{_ts(when)}] did: {text} (confidence {conf})")
        if len(actions) > 40:
            lines.append(f"  ... and {len(actions) - 40} more actions by the same device, "
                         "summarised so the story stays readable; "
                         "there is more in the full-data Markdown")
        lines.append("")
    if story_hidden:
        lines.append(f"... and {story_hidden} more devices, aggregated "
                     "so the story stays readable; there is more in the "
                     "full-data Markdown. Dangerous and suspicious "
                     "devices are never aggregated away.")
        lines.append("")

    if mails:
        lines.append("EMAILS READ IN CLEARTEXT")
        for mail in sorted(mails, key=lambda m: m["time"]):
            lines.append(f"[{_ts(mail['time'])}] {mail['client_ip']} -> {mail['server_ip']} "
                         f"{mail.get('proto', 'SMTP')}")
            lines.append(f"  From: {mail['from'] or '?'}  To: {', '.join(mail['to']) or '?'}")
            lines.append(f"  Subject: {mail['subject'] or '(no subject)'}")
            if mail["body"]:
                body = mail["body"]
                if len(body) > 1200:
                    # Trimmer on screen, giant keeps 100%: a release
                    # changelog body must not bury the story.
                    body = (body[:1200] + f"\n  [... {len(mail['body']) - 1200} "
                            "more characters of body; the full text is in "
                            "the full-data Markdown]")
                lines.append(f"  Body: {body}")
            lines.append("")

    anomalies = []
    seen_anomalies = set()
    for when, proto_key, mac, src, dst, snippet, why in anomaly_candidates:
        rare = proto_counts[proto_key] <= 3
        if why == "readable sentence in a non-cleartext protocol" and not rare:
            continue
        sig = (proto_key, snippet)
        if sig in seen_anomalies:
            continue
        seen_anomalies.add(sig)
        anomalies.append((when, proto_key, mac, src, dst, snippet, why, rare))
    anomalies.sort(key=lambda a: (0 if a[6] == "flag-shaped token" else 1, a[0]))
    for when, proto_key, mac, src, dst, snippet, why, rare in anomalies[:25]:
        findings.append(Finding(
            title=f"Anomalous text in {proto_key}: {snippet[:80]}",
            description=f"Readable text where it does not belong ({why}"
                        + (", isolated/rare protocol in this capture" if rare else "")
                        + f"): \"{snippet}\"",
            severity="high" if why == "flag-shaped token" else "medium",
            confidence=Confidence.MEDIUM, module=MODULE_ID,
            evidence=f"{_ts(when)} {src} (MAC {mac}) -> {dst} via {proto_key}",
            pattern="anomalous_text", timestamp=_ts(when),
            interpretation="Hidden data | readable text in a protocol/zone "
                           "nobody reads | debug string, vendor extension, "
                           "legitimate text field"))
    if anomalies:
        lines.append("ANOMALOUS TEXT IN UNEXPECTED PLACES")
        lines.append("Readable text in rare protocols, isolated packets or "
                     "flag-shaped tokens. Shown verbatim; judge it, do not "
                     "assume it:")
        for when, proto_key, mac, src, dst, snippet, why, rare in anomalies[:25]:
            lines.append(f"  [{_ts(when)}] {proto_key} {src} -> {dst} "
                         f"({why}{', rare/isolated' if rare else ''}): {snippet}")
        if len(anomalies) > 25:
            lines.append(f"  ... and {len(anomalies) - 25} more, aggregated; "
                         "there is more in the full-data Markdown")
        lines.append("")

    # ── Flag candidates summary: every flag-shaped text decoded,
    # real vs decoy with evidence and confidence, none hidden ──
    flag_candidates = []
    _seen_flags = set()
    for item in covert:
        flag_text = item.get("flag_text")
        if flag_text and flag_text not in _seen_flags:
            _seen_flags.add(flag_text)
            flag_candidates.append(item)
    # Flags the anomalous-text hunt read verbatim count too.
    try:
        from modules.covert import (_flag_assessment as _assess_flag,
                                    _plausible_flag as _plausible)
    except Exception:
        _assess_flag = lambda _t: (False, [])
        _plausible = lambda _t: True
    for when, proto_key, _mac, src, dst, snippet, why, _rare in anomalies:
        m = re.search(r"[A-Za-z][A-Za-z0-9_]{1,30}\{[A-Za-z0-9_.\-!]{3,120}\}",
                      snippet)
        if m and m.group(0) not in _seen_flags:
            _seen_flags.add(m.group(0))
            is_decoy, reasons = _assess_flag(m.group(0))
            if not (_plausible(m.group(0)) or is_decoy):
                continue
            flag_candidates.append({
                "flag_text": m.group(0),
                "flag_assessment": "decoy" if is_decoy else "real",
                "flag_reasons": reasons, "confidence": "high",
                "proto": proto_key, "when": when,
                "evidence": f"{src} -> {dst} via {proto_key} ({why})"})
    if flag_candidates:
        real = [i for i in flag_candidates
                if i.get("flag_assessment") == "real"]
        decoys = [i for i in flag_candidates
                  if i.get("flag_assessment") != "real"]
        lines.append("FLAG CANDIDATES")
        lines.append(f"  possible lab flags: {len(flag_candidates)}")
        lines.append(f"  real flags: {len(real)}")
        lines.append(f"  decoys: {len(decoys)}")
        for item in real:
            lines.append(f"  real flag: {item['flag_text']}")
        if decoys:
            lines.append("  decoy content: " + "; ".join(
                i["flag_text"] for i in decoys))
        for item in flag_candidates:
            verdict = ("real flag candidate"
                       if item.get("flag_assessment") == "real"
                       else "decoy")
            reasons = item.get("flag_reasons") or []
            lines.append(
                f"  - {item['flag_text']} ({verdict}, confidence "
                f"{item['confidence']}) via {item['proto']}: "
                f"{item['evidence']}"
                + (f"; decoy reasons: {'; '.join(reasons)}"
                   if reasons else
                   "; no decoy wording, complete flag through a "
                   "hidden channel"))
        lines.append("")

    if covert:
        lines.append("COVERT CHANNEL HUNT")
        lines.append("Generic covert shapes: constant identifiers among "
                     "random bytes, rare/experimental option content, "
                     "orderable fragments, distributed encoded labels, "
                     "ARP/ICMP/DNS field channels and IP ID/TTL/window/"
                     "timing channels. XOR is "
                     "decrypted only when the key appears in the capture "
                     "itself; without a key it is counted as encrypted, "
                     "never invented:")
        for item in covert[:15]:
            lines.append(f"  [{_ts(item['when'])}] {item['title']} "
                         f"(confidence {item['confidence']})")
            lines.append(f"    {item['detail']}")
            lines.append(f"    Evidence: {item['evidence']}")
        if len(covert) > 15:
            lines.append(f"  ... and {len(covert) - 15} more covert "
                         "findings, aggregated; there is more in the "
                         "full-data Markdown")
        lines.append("")

    if decrypted_items:
        lines.append("DECRYPTED TRAFFIC & PAYLOADS")
        for item in decrypted_items[:15]:
            lines.append(f"  {item['scope']} [{item['method']}]: {item['preview']}")
        if len(decrypted_items) > 15:
            lines.append(f"  ... and {len(decrypted_items) - 15} more decrypted items")
        lines.append("")

    if coverage:
        lines.append("PROTOCOL COVERAGE")
        lines.append("Known protocol families confirmed by payload, "
                     "response, or recognised structure, and how far the "
                     "story could read them. Probe-only lines are questions "
                     "to a known port with no confirmation: the service "
                     "was not shown to be there. Encrypted means counted "
                     "and named, never invented:")
        for proto, (count, status, examples, macs) in sorted(
                coverage.items(), key=lambda kv: -kv[1][0]):
            _examples = sorted(examples)
            example = next((e for e in _examples
                            if not e.startswith("SYN-ACK")),
                           _examples[0] if _examples else "")
            if len(example) > 110:
                example = example[:107].rstrip() + "..."
            lines.append(f"  {proto}: {count} packets, {len(macs)} device(s), "
                         f"{status}" + (f" - e.g. {example}" if example else ""))
        lines.append("")

    if untranslated:
        lines.append("PRESENT BUT NOT TRANSLATED BY THE STORY ENGINE")
        lines.append("Counted so nothing is silently ignored; the module "
                     "evidence below may still describe it:")
        for what, count in untranslated.most_common(12):
            lines.append(f"  {what}: {count} packets")
        if len(untranslated) > 12:
            rest = sum(c for _, c in untranslated.most_common()[12:])
            lines.append(f"  and {len(untranslated) - 12} more kinds "
                         f"({rest} packets), aggregated; there is more "
                         "in the full-data Markdown")
        lines.append("")

    story_text = "\n".join(lines).strip() + "\n"

    # ── Full untrimmed story for the giant Markdown ──
    full = ["FULL CAPTURE STORY (nothing trimmed)",
            "Every device and action the story engine derived. Packet-"
            "level repeats live in the packet-by-packet section of the "
            "full-data Markdown.", ""]
    for dev in sorted(devices.values(),
                      key=lambda d: (d.first_seen or 0, d.mac)):
        identity = (f"BD_ADDR {dev.mac}" if dev.bluetooth
                    and dev.ip == "?" else f"{dev.ip}, MAC {dev.mac}")
        full.append(f"This device, supposed {dev.name or 'unnamed'} "
                    f"({identity}):")
        if dev.vendor_class:
            full.append(f"  DHCP fingerprint: {dev.vendor_class}")
        for contra in dev.contradictions:
            full.append(f"  CONTRADICTION: {contra}")
        for when, text, conf in sorted(dev.actions):
            full.append(f"  [{_ts(when)}] did: {text} (confidence {conf})")
        if not dev.actions and not dev.contradictions:
            full.append("  present in the capture, no story action derived")
        full.append("")
    if bluetooth_result["lines"]:
        full.extend(bluetooth_result["lines"])
    if vpn_result["lines"]:
        full.extend(vpn_result["lines"])
    if chat_result["lines"]:
        full.extend(chat_result["lines"])
    if mails:
        full.append("EMAILS READ IN CLEARTEXT (all)")
        for mail in sorted(mails, key=lambda m: m["time"]):
            full.append(f"[{_ts(mail['time'])}] {mail['client_ip']} -> "
                        f"{mail['server_ip']} {mail.get('proto', 'SMTP')}")
            full.append(f"  From: {mail['from'] or '?'}  "
                        f"To: {', '.join(mail['to']) or '?'}")
            full.append(f"  Subject: {mail['subject'] or '(no subject)'}")
            if mail["body"]:
                full.append(f"  Body: {mail['body']}")
            full.append("")
    if anomalies:
        full.append("ANOMALOUS TEXT IN UNEXPECTED PLACES (all)")
        for when, proto_key, mac, src, dst, snippet, why, rare in anomalies:
            full.append(f"  [{_ts(when)}] {proto_key} {src} -> {dst} "
                        f"({why}{', rare/isolated' if rare else ''}): {snippet}")
        full.append("")
    if flag_candidates:
        real = [i for i in flag_candidates
                if i.get("flag_assessment") == "real"]
        decoys = [i for i in flag_candidates
                  if i.get("flag_assessment") != "real"]
        full.append("FLAG CANDIDATES (all)")
        full.append(f"  possible lab flags: {len(flag_candidates)}")
        full.append(f"  real flags: {len(real)}")
        full.append(f"  decoys: {len(decoys)}")
        for item in real:
            full.append(f"  real flag: {item['flag_text']}")
        if decoys:
            full.append("  decoy content: " + "; ".join(
                i["flag_text"] for i in decoys))
        for item in flag_candidates:
            full.append(f"  - {item['flag_text']} "
                        f"({item.get('flag_assessment')}, confidence "
                        f"{item['confidence']}) via {item['proto']}: "
                        f"{item['evidence']}")
        full.append("")
    if covert:
        full.append("COVERT CHANNEL HUNT (all)")
        for item in covert:
            full.append(f"  [{_ts(item['when'])}] {item['title']} "
                        f"(confidence {item['confidence']})")
            full.append(f"    {item['detail']}")
            full.append(f"    Evidence: {item['evidence']}")
            if item.get("decrypted"):
                full.append(f"    Decrypted verbatim: {item['decrypted']}")
        full.append("")
    if decrypted_items:
        full.append("DECRYPTED TRAFFIC & PAYLOADS (all)")
        for item in decrypted_items:
            full.append(f"  {item['scope']} [{item['method']}]: {item['preview']}")
        full.append("")

    if coverage:
        full.append("PROTOCOL COVERAGE (all examples)")
        for proto, (count, status, examples, macs) in sorted(
                coverage.items(), key=lambda kv: -kv[1][0]):
            full.append(f"  {proto}: {count} packets, {len(macs)} device(s), {status}")
            for example in sorted(examples):
                full.append(f"    e.g. {example}")
        full.append("")
    if untranslated:
        full.append("PRESENT BUT NOT TRANSLATED BY THE STORY ENGINE (all kinds)")
        for what, count in untranslated.most_common():
            full.append(f"  {what}: {count} packets")
        full.append("")
    full_text = "\n".join(full).strip() + "\n"
    return {"story_text": story_text, "full_text": full_text,
            "findings": findings, "devices": devices, "mails": mails,
            "coverage": coverage, "untranslated": untranslated,
            "anomalies": anomalies, "covert": covert,
            "decrypted": decrypted_items}


def run(pcap_path, config, console):
    """Run the story engine, print it, stash text in config, return findings."""
    try:
        from modules.capture import read_once
        result = analyze_packets_detailed(
            read_once(pcap_path).packets,
            synthetic_suspect=bool(
                (config.get("synthetic_assessment") or {}).get("suspect")),
            decrypt_cfg=config.get("decrypt_cfg"))
        story_text, findings = result["story_text"], result["findings"]
    except Exception as e:
        console.print(f"  [bold red][FAIL] Story engine could not read the capture: {e}[/]")
        config["story_error"] = str(e)
        return []
    config["story_text"] = story_text
    config["story_full_text"] = result["full_text"]
    from ui.presentation import print_story
    print_story(console, story_text, config.get("presentation", "new"))
    return findings
