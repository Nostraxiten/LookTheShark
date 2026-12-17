"""Lightweight packet frames and a native pcap/pcapng reader.

Scapy dissection costs ~3.4k packets/second in this VM: a 500k capture
spends minutes being dissected before any analysis starts. This reader
parses only the headers the story/synthetic/extractable engines read
(Ethernet, IPv4/IPv6, TCP, UDP, ARP, ICMP, DNS names, DHCP options) with
struct, keeps payload bytes only for cleartext/file ports, and counts
everything else instead of pretending it is not there. Unknown protocols
are tallied (ethertype / IP protocol / ports) so the story can say what
it does not understand instead of staying silent.

Exotic link types raise UnsupportedCapture and the caller falls back to
Scapy, so nothing that worked before stops working.
"""

import ipaddress
import os
import struct
import time
from collections import Counter

# TCP payload bytes are kept only where an engine reads them: cleartext
# story streams, FTP data and mail/HTTP file extraction.
_PAYLOAD_PORTS = {20, 21, 23, 25, 80, 110, 143, 9100}
_DNS_PORTS = {53, 5353, 5355, 137}
_DHCP_PORTS = {67, 68}


class UnsupportedCapture(Exception):
    pass


class Frame:
    __slots__ = (
        "time", "length", "eth_src", "eth_dst", "eth_type",
        "ip_src", "ip_dst", "ip_proto", "ip_ttl", "ip_chksum", "ip_header", "ip_id",
        "ip6_src", "ip6_dst", "ip6_next",
        "tcp_sport", "tcp_dport", "tcp_seq", "tcp_window", "tcp_flags",
        "payload", "payload_len",
        "udp_sport", "udp_dport",
        "arp_op", "arp_hwsrc", "arp_psrc", "arp_hwdst", "arp_pdst",
        "icmp_type", "icmp_id", "icmp_seq", "option_values", "dhcp_opts", "dhcp_xid",
        "dns_id", "dns_qr", "dns_qname", "dns_answers", "options",
        "ip_frag_offset", "ip_frag_more", "ip_payload",
    )

    def __init__(self):
        self.time = 0.0
        self.length = 0
        self.eth_src = self.eth_dst = ""
        self.eth_type = 0
        self.ip_src = self.ip_dst = ""
        self.ip_proto = -1
        self.ip_ttl = 0
        self.ip_chksum = 0
        self.ip_id = -1
        self.ip_header = b""
        self.ip6_src = self.ip6_dst = ""
        self.ip6_next = -1
        self.tcp_sport = self.tcp_dport = -1
        self.tcp_seq = self.tcp_window = self.tcp_flags = 0
        self.payload = b""
        self.payload_len = 0
        self.udp_sport = self.udp_dport = -1
        self.arp_op = -1
        self.arp_hwsrc = self.arp_psrc = ""
        self.arp_hwdst = self.arp_pdst = ""
        self.icmp_type = -1
        self.icmp_id = self.icmp_seq = -1
        self.option_values = ()  # (kind, value, raw bytes) rare-option content
        self.dhcp_opts = None
        self.dhcp_xid = 0
        self.dns_id = -1
        self.dns_qr = -1
        self.dns_qname = ""
        self.dns_answers = ()
        self.options = ()  # (kind, value) rare-option evidence for covert hunt
        self.ip_frag_offset = 0   # byte offset when IP-fragmented
        self.ip_frag_more = False  # MF flag / more fragments follow
        self.ip_payload = b""     # raw IP payload, fragmented packets only


def _mac(raw):
    return ":".join(f"{b:02x}" for b in raw)


def _dns_name(data, offset):
    labels = []
    jumped = False
    end = offset
    seen = 0
    while offset < len(data) and seen < 128:
        seen += 1
        length = data[offset]
        if length == 0:
            if not jumped:
                end = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            offset = pointer
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), end


def _parse_dns(frame, data):
    if len(data) < 12:
        return
    frame.dns_id, flags, qdcount, ancount = struct.unpack_from(">HHHH", data, 0)
    frame.dns_qr = 1 if flags & 0x8000 else 0
    offset = 12
    qname = ""
    for _ in range(qdcount):
        qname, offset = _dns_name(data, offset)
        offset += 4
        if offset > len(data):
            break
    frame.dns_qname = qname
    answers = []
    for _ in range(ancount):
        if offset >= len(data):
            break
        _name, offset = _dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack_from(">HHIH", data, offset)
        offset += 10
        rdata = data[offset:offset + rdlen]
        if rtype == 1 and rdlen == 4:
            answers.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == 28 and rdlen == 16:
            answers.append(str(ipaddress.IPv6Address(rdata)))
        elif rtype in (2, 5, 12):
            answers.append(_dns_name(data, offset)[0])
        elif rdata:
            answers.append(rdata.hex())
        offset += rdlen
    frame.dns_answers = tuple(sorted(answers))


def _parse_dhcp(frame, data):
    # BOOTP fixed part is 236 bytes + 4 magic cookie, then options.
    if len(data) < 240 or data[236:240] != b"\x63\x82\x53\x63":
        return
    frame.dhcp_xid = struct.unpack_from(">I", data, 4)[0]
    opts = {}
    codes = []
    offset = 240
    while offset < len(data):
        code = data[offset]
        offset += 1
        if code == 0:
            continue
        if code == 255 or offset >= len(data):
            break
        length = data[offset]
        offset += 1
        value = data[offset:offset + length]
        offset += length
        codes.append(("dhcp", code))
        if code >= 224:
            frame.option_values = frame.option_values + (
                ("dhcp", code, bytes(value)),)
        if code == 53 and value:
            opts["message-type"] = value[0]
        elif code == 12:
            opts["hostname"] = value
        elif code == 60:
            opts["vendor_class_id"] = value
    frame.dhcp_opts = opts
    frame.options = tuple(codes)


def _parse_tcp(frame, data):
    if len(data) < 20:
        return
    frame.tcp_sport, frame.tcp_dport, frame.tcp_seq = struct.unpack_from(">HHI", data, 0)
    offset = (data[12] >> 4) * 4
    frame.tcp_flags = data[13]
    frame.tcp_window = struct.unpack_from(">H", data, 14)[0]
    if offset > 20:
        opts = []
        p = 20
        while p < min(offset, len(data)):
            kind = data[p]
            if kind == 0:
                break
            if kind == 1:
                p += 1
                continue
            if p + 1 >= len(data) or data[p + 1] < 2:
                break
            opts.append(("tcp", kind))
            if kind in (253, 254):
                frame.option_values = frame.option_values + (
                    ("tcp", kind, bytes(data[p + 2:p + data[p + 1]])),)
            p += data[p + 1]
        frame.options = tuple(opts)
    payload = data[offset:] if 20 <= offset <= len(data) else b""
    frame.payload_len = len(payload)
    # Keep payload (capped) for every port: anomalous text hides in
    # protocols nobody reads, not only in cleartext ones.
    frame.payload = payload[:8192]


def _parse_udp(frame, data):
    if len(data) < 8:
        return
    frame.udp_sport, frame.udp_dport = struct.unpack_from(">HH", data, 0)
    payload = data[8:]
    frame.payload_len = len(payload)
    frame.payload = payload[:8192]
    if frame.udp_sport in _DNS_PORTS or frame.udp_dport in _DNS_PORTS:
        _parse_dns(frame, payload)
    if frame.udp_sport in _DHCP_PORTS or frame.udp_dport in _DHCP_PORTS:
        _parse_dhcp(frame, payload)
    if ((frame.udp_dport == 123 and frame.udp_sport > 1024) or
            (frame.udp_sport == 123 and frame.udp_dport > 1024)) \
            and len(payload) > 52:
        ext_type, ext_len = struct.unpack_from(">HH", payload, 48)
        frame.options = frame.options + (("ntpext", ext_type),)
        frame.option_values = frame.option_values + (
            ("ntpext", ext_type, bytes(payload[52:48 + ext_len])),)


def _parse_l4(frame, proto, data):
    if proto == 6:
        _parse_tcp(frame, data)
    elif proto == 17:
        _parse_udp(frame, data)
    elif proto in (1, 58) and data:
        frame.icmp_type = data[0]
        if len(data) >= 8:
            frame.icmp_id, frame.icmp_seq = struct.unpack_from(">HH", data, 4)
        frame.payload = data[8:8192] if len(data) > 8 else b""
        frame.payload_len = max(0, len(data) - 8)
    else:
        # Unknown/experimental protocol: keep the bytes so anomalous
        # text inside is visible instead of silently dropped.
        frame.payload = data[:8192]
        frame.payload_len = len(data)


def _parse_ip(frame, data):
    if not data:
        return
    version = data[0] >> 4
    if version == 4 and len(data) >= 20:
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or ihl > len(data):
            return
        frame.ip_header = data[:ihl]
        frame.ip_id = struct.unpack_from(">H", data, 4)[0]
        frame.ip_ttl = data[8]
        frame.ip_proto = data[9]
        frame.ip_chksum = struct.unpack_from(">H", data, 10)[0]
        frame.ip_src = str(ipaddress.IPv4Address(data[12:16]))
        frame.ip_dst = str(ipaddress.IPv4Address(data[16:20]))
        if ihl > 20:
            opts = []
            p = 20
            while p < ihl:
                kind = data[p]
                if kind == 0:
                    break
                if kind == 1:
                    p += 1
                    continue
                if p + 1 >= ihl or data[p + 1] < 2:
                    break
                opts.append(("ipv4opt", kind))
                frame.option_values = frame.option_values + (
                    ("ipv4opt", kind, bytes(data[p + 2:p + data[p + 1]])),)
                p += data[p + 1]
            frame.options = tuple(opts)
        frag = struct.unpack_from(">H", data, 6)[0]
        total = struct.unpack_from(">H", data, 2)[0]
        end = total if ihl <= total <= len(data) else len(data)
        if frag & 0x3FFF:  # fragmented: keep raw bytes for reassembly
            frame.ip_frag_offset = (frag & 0x1FFF) * 8
            frame.ip_frag_more = bool(frag & 0x2000)
            frame.ip_payload = bytes(data[ihl:end])
        if frag & 0x1FFF:  # non-first fragment: no L4 header to trust
            frame.payload = bytes(data[ihl:end][:8192])
            frame.payload_len = max(0, end - ihl)
            return
        _parse_l4(frame, frame.ip_proto, data[ihl:end])
    elif version == 6 and len(data) >= 40:
        frame.ip6_next = data[6]
        frame.ip_ttl = data[7]
        frame.ip6_src = str(ipaddress.IPv6Address(data[8:24]))
        frame.ip6_dst = str(ipaddress.IPv6Address(data[24:40]))
        proto = frame.ip6_next
        offset = 40
        # Walk common extension headers so TCP/UDP behind them still counts.
        while proto in (0, 43, 60) and offset + 2 <= len(data):
            nxt, hdrlen = data[offset], (data[offset + 1] + 1) * 8
            if proto in (0, 60):  # Hop-by-Hop / Destination options TLVs
                p = offset + 2
                end = min(offset + hdrlen, len(data))
                opts = list(frame.options)
                while p + 2 <= end:
                    otype, olen = data[p], data[p + 1]
                    if otype == 0:  # Pad1
                        p += 1
                        continue
                    # Experimental option types end in 11110 (RFC 4727)
                    if otype & 0x1F == 0x1E:
                        opts.append(("ipv6opt", otype))
                        frame.option_values = frame.option_values + (
                            ("ipv6opt", otype,
                             bytes(data[p + 2:p + 2 + olen])),)
                    p += 2 + olen
                frame.options = tuple(opts)
            proto, offset = nxt, offset + hdrlen
        if proto == 44:  # fragment header
            if offset + 8 <= len(data):
                frag = struct.unpack_from(">H", data, offset + 2)[0]
                proto = data[offset]
                frame.ip_frag_offset = (frag >> 3) * 8
                frame.ip_frag_more = bool(frag & 0x1)
                frame.ip_id = struct.unpack_from(">I", data,
                                                  offset + 4)[0] & 0xFFFF
                frame.ip_payload = bytes(data[offset + 8:])
                if frag >> 3:
                    frame.payload = bytes(data[offset + 8:][:8192])
                    frame.payload_len = max(0, len(data) - offset - 8)
                    return
                offset += 8
            else:
                return
        _parse_l4(frame, proto, data[offset:])


def parse_frame(raw, linktype, when):
    frame = Frame()
    frame.time = when
    frame.length = len(raw)
    if linktype == 1:  # Ethernet
        if len(raw) < 14:
            return frame
        frame.eth_dst = _mac(raw[0:6])
        frame.eth_src = _mac(raw[6:12])
        eth_type = struct.unpack_from(">H", raw, 12)[0]
        offset = 14
        while eth_type in (0x8100, 0x88A8, 0x9100) and offset + 4 <= len(raw):
            eth_type = struct.unpack_from(">H", raw, offset + 2)[0]
            offset += 4
        frame.eth_type = eth_type
        body = raw[offset:]
        if eth_type == 0x0806 and len(body) >= 28:  # ARP
            frame.arp_op = struct.unpack_from(">H", body, 6)[0]
            frame.arp_hwsrc = _mac(body[8:14])
            frame.arp_psrc = str(ipaddress.IPv4Address(body[14:18]))
            frame.arp_hwdst = _mac(body[18:24])
            frame.arp_pdst = str(ipaddress.IPv4Address(body[24:28]))
            if len(body) > 28:  # padding/trailing bytes can carry data
                frame.payload = body[28:8192]
                frame.payload_len = len(body) - 28
        elif eth_type in (0x0800, 0x86DD):
            _parse_ip(frame, body)
        else:
            frame.payload = body[:8192]
            frame.payload_len = len(body)
    elif linktype in (101, 12):  # raw IP
        frame.eth_type = 0x0800 if raw and raw[0] >> 4 == 4 else 0x86DD
        _parse_ip(frame, raw)
    elif linktype == 113:  # Linux cooked v1
        if len(raw) < 16:
            return frame
        frame.eth_type = struct.unpack_from(">H", raw, 14)[0]
        frame.eth_src = _mac(raw[6:12])
        if frame.eth_type in (0x0800, 0x86DD):
            _parse_ip(frame, raw[16:])
    elif linktype == 276:  # Linux cooked v2
        if len(raw) < 20:
            return frame
        frame.eth_type = struct.unpack_from(">H", raw, 0)[0]
        frame.eth_src = _mac(raw[12:18])
        if frame.eth_type in (0x0800, 0x86DD):
            _parse_ip(frame, raw[20:])
    elif linktype == 0:  # BSD loopback
        if len(raw) < 4:
            return frame
        frame.eth_type = 0x0800 if len(raw) > 4 and raw[4] >> 4 == 4 else 0x86DD
        _parse_ip(frame, raw[4:])
    else:
        raise UnsupportedCapture(f"linktype {linktype}")
    return frame


def _iter_pcap(data):
    magic = data[:4]
    formats = {
        b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
        b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9),
    }
    if magic not in formats or len(data) < 24:
        raise UnsupportedCapture("not a classic pcap")
    endian, divisor = formats[magic]
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    offset = 24
    header = struct.Struct(endian + "IIII")
    while offset + 16 <= len(data):
        ts_sec, ts_frac, incl, _orig = header.unpack_from(data, offset)
        offset += 16
        if incl > len(data) - offset:
            break  # truncated tail: count what exists, do not invent
        yield data[offset:offset + incl], linktype, ts_sec + ts_frac / divisor, offset + incl
        offset += incl


def _iter_pcapng(data):
    offset = 0
    endian = "<"
    interfaces = []  # (linktype, ts_resolution divisor)
    while offset + 12 <= len(data):
        block_type_le = struct.unpack_from("<I", data, offset)[0]
        if block_type_le == 0x0A0D0D0A:  # section header
            bom = data[offset + 8:offset + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        block_type, block_len = struct.unpack_from(endian + "II", data, offset)
        if block_len < 12 or offset + block_len > len(data):
            break
        body = data[offset + 8:offset + block_len - 4]
        if block_type == 0x00000001 and len(body) >= 8:  # interface description
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            divisor = 1e6
            opt = 8
            while opt + 4 <= len(body):
                code, length = struct.unpack_from(endian + "HH", body, opt)
                opt += 4
                if code == 0:
                    break
                if code == 9 and length >= 1 and opt < len(body):
                    value = body[opt]
                    divisor = float(2 ** (value & 0x7F)) if value & 0x80 \
                        else float(10 ** value)
                opt += (length + 3) & ~3
            interfaces.append((linktype, divisor))
        elif block_type == 0x00000006 and len(body) >= 20:  # enhanced packet
            iface, ts_high, ts_low, cap_len = struct.unpack_from(endian + "IIII", body, 0)
            if iface < len(interfaces):
                linktype, divisor = interfaces[iface]
                raw = body[20:20 + cap_len]
                when = ((ts_high << 32) | ts_low) / divisor
                yield raw, linktype, when, offset + block_len
        elif block_type == 0x00000003 and len(body) >= 4:  # simple packet
            if interfaces:
                linktype, _divisor = interfaces[0]
                orig_len = struct.unpack_from(endian + "I", body, 0)[0]
                yield body[4:4 + orig_len], linktype, 0.0, offset + block_len
        offset += block_len


def _iter_netmon(data):
    """Microsoft Network Monitor 1.x/2.x (.cap, GMBU/RTSS).

    Header padded to 128 bytes, then a frame index table of file
    offsets. 2.x record: u64 usec delta, u32 orig len, u32 incl
    len, packet bytes, trailer. 1.x record: u32 msec delta, u16
    orig, u16 incl. Ethernet and raw-IP network types only; other
    encapsulations raise UnsupportedCapture instead of guessing.
    """
    import calendar
    if len(data) < 128:
        raise UnsupportedCapture("netmon header truncated")
    ver_minor, ver_major = data[4], data[5]
    network = struct.unpack_from("<H", data, 6)[0]
    linktype = {0: 1, 1: 1, 7: 101, 8: 101, 9: 101}.get(network)
    if linktype is None:
        raise UnsupportedCapture(f"netmon network type {network}")
    year, month, _dow, day, hour, minute, sec, msec = \
        struct.unpack_from("<HHHHHHHH", data, 8)
    try:
        start = calendar.timegm((year, month, day, hour, minute, sec,
                                 0, 0, 0)) + msec / 1000.0
    except Exception:
        start = 0.0
    table_off, table_len = struct.unpack_from("<II", data, 24)
    if table_off + table_len > len(data) or table_len % 4:
        raise UnsupportedCapture("netmon frame table does not fit")
    for i in range(table_len // 4):
        off = struct.unpack_from("<I", data, table_off + i * 4)[0]
        if ver_major >= 2:
            if off + 16 > len(data):
                break
            delta, _orig, incl = struct.unpack_from("<QII", data, off)
            when = start + delta / 1e6
            raw = data[off + 16:off + 16 + incl]
            done = off + 16 + incl
        else:
            if off + 8 > len(data):
                break
            delta, _orig, incl = struct.unpack_from("<IHH", data, off)
            when = start + delta / 1000.0
            raw = data[off + 8:off + 8 + incl]
            done = off + 8 + incl
        if len(raw) < incl:
            break  # truncated tail: count what exists
        yield raw, linktype, when, min(done, len(data))


def read_frames(path, progress_cb=None):
    """Read a capture into Frames + buckets. Raises UnsupportedCapture
    for formats/linktypes the native reader does not cover."""
    with open(path, "rb") as fh:
        data = fh.read()
    total_bytes = len(data)
    if data[:4] in (b"GMBU", b"RTSS"):
        records = _iter_netmon(data)
    elif data[:4] == b"\x0a\x0d\x0d\x0a":
        records = _iter_pcapng(data)
    else:
        records = _iter_pcap(data)
    frames = []
    buckets = {"protocol": Counter(), "device": Counter(),
               "tcp_port": Counter(), "udp_port": Counter(),
               "ethertype": Counter(), "ip_proto": Counter()}
    started = time.perf_counter()
    for raw, linktype, when, done in records:
        frame = parse_frame(raw, linktype, when)
        frames.append(frame)
        if frame.eth_src:
            buckets["device"][frame.eth_src] += 1
        buckets["ethertype"][frame.eth_type] += 1
        if frame.arp_op >= 0:
            buckets["protocol"]["arp"] += 1
        elif frame.ip_src:
            buckets["ip_proto"][frame.ip_proto] += 1
            if frame.tcp_sport >= 0:
                buckets["protocol"]["tcp"] += 1
                buckets["tcp_port"][frame.tcp_dport] += 1
            elif frame.udp_sport >= 0:
                buckets["protocol"]["udp"] += 1
                buckets["udp_port"][frame.udp_dport] += 1
            elif frame.icmp_type >= 0:
                buckets["protocol"]["icmp"] += 1
            else:
                buckets["protocol"][f"ip-{frame.ip_proto}"] += 1
        elif frame.ip6_src:
            buckets["protocol"]["ipv6"] += 1
            buckets["ip_proto"][frame.ip6_next] += 1
            if frame.tcp_sport >= 0:
                buckets["tcp_port"][frame.tcp_dport] += 1
            elif frame.udp_sport >= 0:
                buckets["udp_port"][frame.udp_dport] += 1
        else:
            buckets["protocol"]["other"] += 1
        if progress_cb and len(frames) % 2000 == 0:
            progress_cb(len(frames), min(done, total_bytes), total_bytes,
                        time.perf_counter() - started)
    if not frames:
        raise ValueError("capture contains no packets")
    return frames, buckets


def frame_from_scapy(pkt):
    """Convert a Scapy packet (tests, exotic linktypes) into a Frame."""
    if isinstance(pkt, Frame):
        return pkt
    from scapy.all import Ether, IP, IPv6, TCP, UDP, ARP, Raw, DHCP, BOOTP, DNS, ICMP
    frame = Frame()
    frame.time = float(pkt.time)
    try:
        frame.length = len(bytes(pkt))
    except Exception:
        frame.length = 0
    if Ether in pkt:
        frame.eth_src = (pkt[Ether].src or "").lower()
        frame.eth_dst = (pkt[Ether].dst or "").lower()
        frame.eth_type = pkt[Ether].type
    if ARP in pkt:
        frame.arp_op = pkt[ARP].op
        frame.arp_hwsrc = (pkt[ARP].hwsrc or "").lower()
        frame.arp_psrc = pkt[ARP].psrc
        frame.arp_hwdst = (pkt[ARP].hwdst or "").lower()
        frame.arp_pdst = pkt[ARP].pdst
    if IP in pkt:
        ip = pkt[IP]
        frame.ip_src, frame.ip_dst = ip.src, ip.dst
        frame.ip_proto, frame.ip_ttl = ip.proto, ip.ttl
        frame.ip_id = ip.id if ip.id is not None else -1
        frame.ip_chksum = ip.chksum or 0
        if ip.frag or "MF" in str(ip.flags):
            frame.ip_frag_offset = int(ip.frag or 0) * 8
            frame.ip_frag_more = "MF" in str(ip.flags)
            try:
                frame.ip_payload = bytes(ip.payload)
            except Exception:
                frame.ip_payload = b""
        try:
            probe = ip.copy()
            probe.payload = b""
            frame.ip_header = bytes(probe)
        except Exception:
            frame.ip_header = b""
    if IPv6 in pkt:
        frame.ip6_src, frame.ip6_dst = pkt[IPv6].src, pkt[IPv6].dst
        frame.ip6_next = pkt[IPv6].nh
        frame.ip_ttl = pkt[IPv6].hlim
    if TCP in pkt:
        tcp = pkt[TCP]
        frame.tcp_sport, frame.tcp_dport = tcp.sport, tcp.dport
        frame.tcp_seq, frame.tcp_window = tcp.seq, tcp.window
        frame.tcp_flags = int(tcp.flags)
        if Raw in pkt:
            frame.payload = bytes(pkt[Raw].load)
            frame.payload_len = len(frame.payload)
    if UDP in pkt:
        frame.udp_sport, frame.udp_dport = pkt[UDP].sport, pkt[UDP].dport
        if Raw in pkt:
            frame.payload = bytes(pkt[Raw].load)
            frame.payload_len = len(frame.payload)
    if frame.tcp_sport < 0 and frame.udp_sport < 0 and Raw in pkt:
        frame.payload = bytes(pkt[Raw].load)
        frame.payload_len = len(frame.payload)
    if ICMP in pkt:
        frame.icmp_type = pkt[ICMP].type
        frame.icmp_id = getattr(pkt[ICMP], "id", -1) or -1
        frame.icmp_seq = getattr(pkt[ICMP], "seq", -1)
        if frame.icmp_seq is None:
            frame.icmp_seq = -1
    if DHCP in pkt:
        opts = {}
        for opt in pkt[DHCP].options:
            if isinstance(opt, tuple) and len(opt) >= 2:
                opts[opt[0]] = opt[1]
        frame.dhcp_opts = opts
        if BOOTP in pkt:
            frame.dhcp_xid = pkt[BOOTP].xid
    if DNS in pkt:
        dns = pkt[DNS]
        frame.dns_id, frame.dns_qr = dns.id, dns.qr
        try:
            if dns.qd is not None:
                qd = dns.qd[0] if isinstance(dns.qd, (list, tuple)) else dns.qd
                frame.dns_qname = qd.qname.decode("utf-8", "replace").rstrip(".")
        except Exception:
            pass
        try:
            answers = []
            an = dns.an
            records = an if isinstance(an, (list, tuple)) else [an]
            for rr in records:
                if rr is not None and hasattr(rr, "rdata"):
                    answers.append(str(rr.rdata).rstrip("."))
            frame.dns_answers = tuple(sorted(answers))
        except Exception:
            pass
    return frame


def iter_frames(packets):
    for pkt in packets:
        yield pkt if isinstance(pkt, Frame) else frame_from_scapy(pkt)
