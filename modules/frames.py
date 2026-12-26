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
        "dns_id", "dns_qr", "dns_qname", "dns_qtype", "dns_answers",
        "dns_rcode", "dns_aa", "dns_tc", "dns_ttls", "options",
        "ip_frag_offset", "ip_frag_more", "ip_payload",
        "bt_protocol", "bt_detail", "bt_addr", "bt_peer", "bt_name",
        "bt_handle", "bt_cid", "bt_psm", "bt_opcode", "bt_event",
        "bt_direction", "bt_malformed", "bt_uuids", "bt_att_opcode",
        "bt_smp_code", "bt_l2cap_code", "bt_encryption",
        "bt_pairing_io", "bt_pin_length", "bt_link_key_type",
        "bt_adv_type", "bt_rssi", "bt_channel",
        "link_protocol", "link_detail",
        "wifi_type", "wifi_subtype", "wifi_ssid", "wifi_bssid",
        "wifi_channel", "wifi_reason", "wifi_security", "wifi_eapol",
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
        self.dns_qtype = -1
        self.dns_answers = ()
        self.dns_rcode = -1
        self.dns_aa = False
        self.dns_tc = False
        self.dns_ttls = ()
        self.options = ()  # (kind, value) rare-option evidence for covert hunt
        self.ip_frag_offset = 0   # byte offset when IP-fragmented
        self.ip_frag_more = False  # MF flag / more fragments follow
        self.ip_payload = b""     # raw IP payload, fragmented packets only
        self.bt_protocol = ""
        self.bt_detail = ""
        self.bt_addr = ""
        self.bt_peer = ""
        self.bt_name = ""
        self.bt_handle = -1
        self.bt_cid = -1
        self.bt_psm = -1
        self.bt_opcode = -1
        self.bt_event = -1
        self.bt_direction = ""
        self.bt_malformed = ""
        self.bt_uuids = ()
        self.bt_att_opcode = -1
        self.bt_smp_code = -1
        self.bt_l2cap_code = -1
        self.bt_encryption = -1
        self.bt_pairing_io = -1
        self.bt_pin_length = -1
        self.bt_link_key_type = -1
        self.bt_adv_type = -1
        self.bt_rssi = None
        self.bt_channel = -1
        self.link_protocol = ""
        self.link_detail = ""
        self.wifi_type = -1
        self.wifi_subtype = -1
        self.wifi_ssid = ""
        self.wifi_bssid = ""
        self.wifi_channel = -1
        self.wifi_reason = -1
        self.wifi_security = ""
        self.wifi_eapol = -1


def _mac(raw):
    return ":".join(f"{b:02x}" for b in raw)


def _dns_name(data, offset):
    labels = []
    jumped = False
    end = offset
    visited = set()
    data_len = len(data)
    while 0 <= offset < data_len and offset not in visited and len(visited) < 128:
        visited.add(offset)
        length = data[offset]
        if length == 0:
            if not jumped:
                end = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= data_len:
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            if pointer >= data_len:
                break
            offset = pointer
            continue
        offset += 1
        if offset + length > data_len:
            break
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), end


def _dns_txt(rdata):
    """Decode DNS TXT character-strings (length-prefixed chunks)."""
    out = []
    pos = 0
    while pos < len(rdata):
        slen = rdata[pos]
        pos += 1
        if pos + slen > len(rdata):
            break
        out.append(rdata[pos:pos + slen].decode("utf-8", "replace"))
        pos += slen
    return "".join(out)


def _parse_dns(frame, data):
    if len(data) < 12:
        return
    frame.dns_id, flags, qdcount, ancount = struct.unpack_from(">HHHH", data, 0)
    frame.dns_qr = 1 if flags & 0x8000 else 0
    frame.dns_aa = bool(flags & 0x0400)
    frame.dns_tc = bool(flags & 0x0200)
    frame.dns_rcode = flags & 0x000F
    offset = 12
    qname = ""
    for _ in range(qdcount):
        qname, offset = _dns_name(data, offset)
        if offset + 4 <= len(data):
            frame.dns_qtype = struct.unpack_from(">H", data, offset)[0]
        offset += 4
        if offset > len(data):
            break
    frame.dns_qname = qname
    answers = []
    ttls = []
    for _ in range(ancount):
        if offset >= len(data):
            break
        _name, offset = _dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, ttl, rdlen = struct.unpack_from(">HHIH", data, offset)
        offset += 10
        if offset + rdlen > len(data):
            break
        rdata = data[offset:offset + rdlen]
        ttls.append(ttl)
        if rtype == 1 and rdlen == 4:
            answers.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == 28 and rdlen == 16:
            answers.append(str(ipaddress.IPv6Address(rdata)))
        elif rtype in (2, 5, 12):
            answers.append(_dns_name(data, offset)[0])
        elif rtype == 15 and rdlen > 2:  # MX
            answers.append(_dns_name(data, offset + 2)[0])
        elif rtype == 16 and rdata:  # TXT
            txt = _dns_txt(rdata)
            if txt:
                answers.append(txt)
        elif rdata:
            answers.append(rdata.hex())
        offset += rdlen
    frame.dns_answers = tuple(sorted(answers))
    frame.dns_ttls = tuple(ttls)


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


def _apply_bluetooth(frame, info):
    frame.bt_protocol = info.get("protocol", "Bluetooth")
    frame.bt_detail = info.get("detail", "")
    frame.bt_addr = info.get("addr", "")
    frame.bt_peer = info.get("peer", "")
    frame.bt_name = info.get("name", "")
    frame.bt_handle = info.get("handle", -1)
    frame.bt_cid = info.get("cid", -1)
    frame.bt_psm = info.get("psm", -1)
    frame.bt_opcode = info.get("opcode", -1)
    frame.bt_event = info.get("event", -1)
    frame.bt_direction = info.get("direction", "")
    frame.bt_malformed = info.get("malformed", "")
    frame.bt_uuids = tuple(info.get("uuids", ()))
    frame.bt_att_opcode = info.get("att_opcode", -1)
    frame.bt_smp_code = info.get("smp_code", -1)
    frame.bt_l2cap_code = info.get("l2cap_code", -1)
    frame.bt_encryption = info.get("encryption", -1)
    frame.bt_pairing_io = info.get("pairing_io", -1)
    frame.bt_pin_length = info.get("pin_length", -1)
    frame.bt_link_key_type = info.get("link_key_type", -1)
    frame.bt_adv_type = info.get("adv_type", -1)
    frame.bt_rssi = info.get("rssi")
    frame.bt_channel = info.get("channel", -1)
    frame.payload = bytes(info.get("payload", b""))[:8192]
    frame.payload_len = len(info.get("payload", b""))
    if info.get("eth_src"):
        frame.eth_src = info["eth_src"]
    if info.get("eth_dst"):
        frame.eth_dst = info["eth_dst"]
    if info.get("ip_payload"):
        frame.eth_type = 0x0800 if info["ip_payload"][0] >> 4 == 4 else 0x86DD
        _parse_ip(frame, info["ip_payload"])
    return info


_MPACKET_SMD = {
    0xD5: "SMD-E express",
    0xE6: "SMD-S0 initial fragment",
    0x4C: "SMD-S1 initial fragment",
    0x7F: "SMD-S2 initial fragment",
    0xB3: "SMD-S3 initial fragment",
    0x61: "SMD-C0 continuation fragment",
    0x52: "SMD-C1 continuation fragment",
    0x9E: "SMD-C2 continuation fragment",
    0x2A: "SMD-C3 continuation fragment",
    0x07: "SMD-V verify",
    0x19: "SMD-R respond",
}
_MPACKET_FRAG_COUNT = {0xE6: 0, 0x4C: 1, 0x7F: 2, 0xB3: 3}


def _parse_mpacket(raw, when):
    frame = Frame()
    frame.time = when
    frame.length = len(raw)
    frame.link_protocol = "IEEE 802.3br mPacket"
    if len(raw) < 12:
        frame.link_detail = "mPacket truncated before mData and CRC"
        frame.payload = raw[:8192]
        frame.payload_len = len(raw)
        return frame
    smd = None
    header_len = 8
    frag_count = None
    preamble = 0
    while preamble < len(raw) and preamble < 8 and raw[preamble] == 0x55:
        preamble += 1
    if 4 <= preamble <= 7 and preamble < len(raw) \
            and raw[preamble] in _MPACKET_SMD:
        smd = raw[preamble]
        header_len = preamble + 1
        if smd in (0x61, 0x52, 0x9E, 0x2A):
            if header_len >= len(raw):
                smd = None
            else:
                frag_count = _MPACKET_FRAG_COUNT.get(raw[header_len])
                header_len += 1
    if smd is None:
        frame.link_detail = "mPacket malformed preamble or unknown SMD"
        frame.payload = raw[8:-4][:8192]
        frame.payload_len = max(0, len(raw) - 12)
        return frame
    mdata = raw[header_len:-4]
    name = _MPACKET_SMD[smd]
    if smd in (0x61, 0x52, 0x9E, 0x2A):
        count = f" #{frag_count}" if frag_count is not None \
            else f" frag_count 0x{raw[header_len - 1]:02x}"
        frame.link_detail = f"{name}{count}, {len(mdata)} bytes mData"
        frame.payload = mdata[:8192]
        frame.payload_len = len(mdata)
        return frame
    if smd in (0x07, 0x19):
        frame.link_detail = f"{name}, {len(mdata)} bytes mData"
        frame.payload = mdata[:8192]
        frame.payload_len = len(mdata)
        return frame
    if len(mdata) < 14:
        frame.link_detail = f"{name} without complete Ethernet header"
        frame.payload = mdata[:8192]
        frame.payload_len = len(mdata)
        return frame
    inner = parse_frame(mdata, 1, when)
    inner.length = len(raw)
    inner.link_protocol = frame.link_protocol
    inner.link_detail = name
    return inner



def _parse_dot11(frame, raw):
    frame.link_protocol = "IEEE 802.11"
    if len(raw) < 10:
        frame.link_detail = "802.11 truncated"
        frame.payload = raw[:8192]
        frame.payload_len = len(raw)
        return
    fc = struct.unpack_from("<H", raw, 0)[0]
    frame.wifi_type = (fc >> 2) & 0x3
    frame.wifi_subtype = (fc >> 4) & 0xF
    to_ds = bool(fc & 0x0100)
    from_ds = bool(fc & 0x0200)
    protected = bool(fc & 0x4000)
    addr1 = _mac(raw[4:10]) if len(raw) >= 10 else ""
    addr2 = _mac(raw[10:16]) if len(raw) >= 16 else ""
    addr3 = _mac(raw[16:22]) if len(raw) >= 22 else ""
    frame.eth_dst = addr1
    frame.eth_src = addr2
    frame.wifi_bssid = addr3 if not from_ds else addr2
    names = {(0, 8): "beacon", (0, 5): "probe response",
             (0, 4): "probe request", (0, 12): "deauthentication",
             (0, 10): "disassociation", (0, 11): "authentication",
             (0, 0): "association request", (0, 1): "association response",
             (2, 0): "data", (2, 8): "QoS data"}
    frame.link_detail = names.get(
        (frame.wifi_type, frame.wifi_subtype),
        f"type {frame.wifi_type} subtype {frame.wifi_subtype}")
    header = 24
    if to_ds and from_ds:
        header = 30
    if frame.wifi_type == 2 and frame.wifi_subtype & 0x8:
        header += 2
    if fc & 0x8000:
        header += 4
    body = raw[header:] if len(raw) > header else b""
    if frame.wifi_type == 0 and frame.wifi_subtype in (8, 5):
        fixed = 12
        tags = body[fixed:] if len(body) > fixed else b""
        if len(body) >= 10:
            capability = struct.unpack_from("<H", body, 10)[0]
            frame.wifi_security = "WEP/privacy" if capability & 0x10 \
                else "open"
        offset = 0
        while offset + 2 <= len(tags):
            tag, size = tags[offset], tags[offset + 1]
            value = tags[offset + 2:offset + 2 + size]
            if tag == 0:
                frame.wifi_ssid = value.decode("utf-8", "replace")
            elif tag == 3 and value:
                frame.wifi_channel = value[0]
            elif tag == 48:
                frame.wifi_security = "WPA2/WPA3 RSN"
            elif tag == 221 and value[:4] == bytes(
                    [0x00, 0x50, 0xF2, 0x01]):
                frame.wifi_security = "WPA"
            offset += 2 + size
    elif frame.wifi_type == 0 and frame.wifi_subtype in (12, 10):
        if len(body) >= 2:
            frame.wifi_reason = struct.unpack_from("<H", body, 0)[0]
    elif frame.wifi_type == 2:
        if body[:8] == bytes([0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]):
            eapol = body[8:]
            if len(eapol) >= 4 and eapol[1] == 3:
                frame.wifi_eapol = 1
                frame.link_detail = "EAPOL key"
                if len(eapol) >= 7:
                    key_info = struct.unpack_from(">H", eapol, 5)[0]
                    ack = bool(key_info & 0x0080)
                    mic = bool(key_info & 0x0100)
                    secure = bool(key_info & 0x0200)
                    install = bool(key_info & 0x0040)
                    if ack and not mic:
                        frame.wifi_eapol = 1
                    elif mic and not secure and not ack:
                        frame.wifi_eapol = 2
                    elif ack and mic and install:
                        frame.wifi_eapol = 3
                    elif mic and secure:
                        frame.wifi_eapol = 4
        elif body[:6] == bytes([0xAA, 0xAA, 0x03, 0, 0, 0]) and \
                not protected and len(body) > 8:
            eth_type = struct.unpack_from(">H", body, 6)[0]
            frame.eth_type = eth_type
            if eth_type in (0x0800, 0x86DD):
                _parse_ip(frame, body[8:])
                return
    frame.payload = body[:8192]
    frame.payload_len = len(body)


def _parse_ppp(frame, raw, hdlc=False):
    frame.link_protocol = "PPP HDLC" if hdlc else "PPP"
    data = raw
    if data[:2] == b"\xff\x03":
        data = data[2:]
    if len(data) < 2:
        frame.payload = raw[:8192]
        frame.payload_len = len(raw)
        return
    protocol = struct.unpack_from(">H", data, 0)[0]
    if protocol & 0x0100:
        protocol = data[0]
        data = data[1:]
    else:
        data = data[2:]
    frame.link_detail = f"PPP protocol 0x{protocol:04x}"
    if protocol in (0x0021, 0x0057):
        frame.eth_type = 0x0800 if protocol == 0x0021 else 0x86DD
        _parse_ip(frame, data)
    else:
        frame.payload = data[:8192]
        frame.payload_len = len(data)


def _parse_nflog(frame, raw):
    frame.link_protocol = "Linux NFLOG"
    offset = 20
    while offset + 4 <= len(raw):
        attr_len, attr_type = struct.unpack_from("<HH", raw, offset)
        if attr_len < 4 or offset + attr_len > len(raw) + 4:
            break
        value = raw[offset + 4:offset + attr_len]
        if attr_type == 9 and value and value[0] >> 4 in (4, 6):
            frame.eth_type = 0x0800 if value[0] >> 4 == 4 else 0x86DD
            _parse_ip(frame, value)
            return
        offset += (attr_len + 3) & ~3
    frame.payload = raw[:8192]
    frame.payload_len = len(raw)


def _parse_802154(frame, raw):
    frame.link_protocol = "IEEE 802.15.4"
    if len(raw) >= 3:
        fcf = struct.unpack_from("<H", raw, 0)[0]
        frame.link_detail = f"frame type {fcf & 0x7}, seq {raw[2]}"
    frame.payload = raw[:8192]
    frame.payload_len = len(raw)


def parse_frame(raw, linktype, when, direction=""):
    if linktype == 274:
        return _parse_mpacket(raw, when)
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
    elif linktype == 105:
        _parse_dot11(frame, raw)
    elif linktype == 127:
        if len(raw) >= 4:
            header_len = struct.unpack_from("<H", raw, 2)[0]
            frame.link_protocol = "IEEE 802.11 radiotap"
            if 0 < header_len <= len(raw):
                _parse_dot11(frame, raw[header_len:])
                frame.link_protocol = "IEEE 802.11 radiotap"
            else:
                frame.link_detail = "radiotap header truncated"
                frame.payload = raw[:8192]
                frame.payload_len = len(raw)
    elif linktype == 9:
        _parse_ppp(frame, raw)
    elif linktype == 50:
        _parse_ppp(frame, raw, hdlc=True)
    elif linktype in (228, 229):
        frame.eth_type = 0x0800 if linktype == 228 else 0x86DD
        _parse_ip(frame, raw)
    elif linktype == 239:
        _parse_nflog(frame, raw)
    elif linktype == 220:
        frame.link_protocol = "USB Linux mmapped"
        frame.payload = raw[64:8256] if len(raw) > 64 else b""
        frame.payload_len = max(0, len(raw) - 64)
        frame.link_detail = "usbmon header 64 bytes"
    elif linktype == 195:
        _parse_802154(frame, raw)
    elif linktype in (187, 201, 251, 254, 256):
        from modules.bluetooth import parse_bluetooth
        _apply_bluetooth(frame, parse_bluetooth(raw, linktype, direction))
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


def _looks_like_hcidump(data):
    offset = 0
    count = 0
    while offset + 12 <= len(data) and count < 8:
        length, incoming = struct.unpack_from("<HB", data, offset)
        ts_sec, ts_usec = struct.unpack_from("<II", data, offset + 4)
        if length == 0 or length > 4096 or incoming not in (0, 1):
            return False
        if ts_usec >= 1000000 or not 946684800 <= ts_sec <= 4102444800:
            return False
        if offset + 12 + length > len(data):
            return False
        if data[offset + 12] not in (1, 2, 3, 4, 5):
            return False
        offset += 12 + length
        count += 1
    return count >= 2 and offset <= len(data)


def _iter_hcidump(data):
    offset = 0
    while offset + 12 <= len(data):
        length, incoming = struct.unpack_from("<HB", data, offset)
        ts_sec, ts_usec = struct.unpack_from("<II", data, offset + 4)
        offset += 12
        if length > len(data) - offset:
            break
        raw = data[offset:offset + length]
        direction = "controller to host" if incoming else "host to controller"
        yield raw, 187, ts_sec + ts_usec / 1e6, offset + length, direction
        offset += length


def _iter_btsnoop(data):
    if len(data) < 16 or data[:8] != b"btsnoop\x00":
        raise UnsupportedCapture("not a btsnoop capture")
    version, datalink = struct.unpack_from(">II", data, 8)
    if version != 1:
        raise UnsupportedCapture(f"btsnoop version {version}")
    offset = 16
    while offset + 24 <= len(data):
        orig_len, incl_len, flags, _drops, ts_usec = struct.unpack_from(
            ">IIIIq", data, offset)
        offset += 24
        if incl_len > len(data) - offset:
            break
        raw = data[offset:offset + incl_len]
        when = (ts_usec - 0x00DCDDB30F2F8000) / 1e6
        direction = "controller to host" if flags & 1 else "host to controller"
        if datalink == 1002:
            yield raw, 187, when, offset + incl_len, direction
        elif datalink == 1001:
            packet_type = 0x04 if flags & 2 and flags & 1 else \
                0x01 if flags & 2 else 0x02
            yield bytes([packet_type]) + raw, 187, when, offset + incl_len, direction
        elif datalink == 2001:
            adapter_id = flags >> 16
            opcode = flags & 0xFFFF
            monitor = struct.pack(">HH", adapter_id, opcode) + raw
            yield monitor, 254, when, offset + incl_len, direction
        else:
            raise UnsupportedCapture(f"btsnoop datalink {datalink}")
        offset += incl_len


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
    if data[:8] == b"btsnoop\x00":
        records = _iter_btsnoop(data)
    elif data[:4] in (b"GMBU", b"RTSS"):
        records = _iter_netmon(data)
    elif data[:4] == b"\x0a\x0d\x0d\x0a":
        records = _iter_pcapng(data)
    elif _looks_like_hcidump(data):
        records = _iter_hcidump(data)
    else:
        records = _iter_pcap(data)
    frames = []
    buckets = {"protocol": Counter(), "device": Counter(),
               "tcp_port": Counter(), "udp_port": Counter(),
               "ethertype": Counter(), "ip_proto": Counter()}
    started = time.perf_counter()
    bluetooth_channels = {}
    bluetooth_fragments = {}
    for record in records:
        raw, linktype, when, done = record[:4]
        direction = record[4] if len(record) > 4 else ""
        frame = parse_frame(raw, linktype, when, direction)
        if frame.bt_protocol:
            from modules.bluetooth import parse_bluetooth, parse_l2cap_payload
            info = parse_bluetooth(raw, linktype, direction)
            if info.get("psm", -1) >= 0 and info.get("l2cap_code") == 2 \
                    and info.get("scid", -1) >= 0:
                bluetooth_channels[(frame.bt_handle, info["scid"])] = info["psm"]
            if info.get("l2cap_code") == 3:
                known_psm = bluetooth_channels.get(
                    (frame.bt_handle, info.get("scid", -1)), -1)
                if known_psm >= 0:
                    for cid in (info.get("scid", -1), info.get("dcid", -1)):
                        if cid >= 0:
                            bluetooth_channels[(frame.bt_handle, cid)] = known_psm
            known_psm = bluetooth_channels.get(
                (frame.bt_handle, frame.bt_cid), -1)
            if known_psm >= 0 and frame.bt_protocol == "Bluetooth L2CAP" \
                    and frame.bt_l2cap_code < 0:
                _apply_bluetooth(frame, parse_l2cap_payload(
                    bytes(frame.payload), known_psm, info))
            from modules.bluetooth import acl_parts, parse_l2cap
            parts = acl_parts(raw, linktype)
            if parts:
                acl_handle, packet_boundary, acl_payload = parts
                if packet_boundary in (0, 2) and len(acl_payload) >= 4:
                    declared = struct.unpack_from("<H", acl_payload, 0)[0]
                    if declared > len(acl_payload) - 4:
                        bluetooth_fragments[acl_handle] = [
                            frame, bytearray(acl_payload), declared + 4,
                            known_psm]
                        if "length exceeds" in frame.bt_malformed:
                            frame.bt_malformed = ""
                            frame.bt_detail = frame.bt_detail.split(
                                "; malformed:")[0]
                        frame.bt_detail += "; L2CAP fragment"
                elif packet_boundary == 1 and acl_handle in bluetooth_fragments:
                    pending = bluetooth_fragments[acl_handle]
                    pending[1].extend(acl_payload)
                    frame.bt_detail = (
                        "HCI ACL continuation completing an L2CAP PDU "
                        f"on handle 0x{acl_handle:03x}")
                    if len(pending[1]) >= pending[2]:
                        first_frame = pending[0]
                        complete = bytes(pending[1][:pending[2]])
                        complete_info = parse_bluetooth(
                            bytes([0x02]) + struct.pack(
                                "<HH", acl_handle, len(complete)) + complete,
                            187, first_frame.bt_direction)
                        if pending[3] >= 0 and \
                                complete_info.get("protocol") == "Bluetooth L2CAP" \
                                and complete_info.get("l2cap_code", -1) < 0:
                            complete_info = parse_l2cap_payload(
                                complete[4:], pending[3], complete_info)
                        _apply_bluetooth(first_frame, complete_info)
                        first_frame.bt_detail += " (reassembled from ACL fragments)"
                        del bluetooth_fragments[acl_handle]
        frames.append(frame)
        if frame.eth_src:
            buckets["device"][frame.eth_src] += 1
        elif frame.bt_addr:
            buckets["device"][frame.bt_addr] += 1
        buckets["ethertype"][frame.eth_type] += 1
        if frame.bt_protocol:
            buckets["protocol"]["bluetooth"] += 1
        elif frame.arp_op >= 0:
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
        elif frame.link_protocol:
            buckets["protocol"]["mpacket"] += 1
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
                frame.dns_qtype = int(qd.qtype)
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
