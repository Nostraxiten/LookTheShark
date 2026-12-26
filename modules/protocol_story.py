"""Protocol translators for the story engine.

Every protocol family Nox listed gets a translator: who talks to whom,
what is asked, what is answered, cleartext credentials visible, and
encrypted traffic counted as encrypted without inventing content.
Structure is validated before a protocol is claimed: a malformed
fixture on a known port is named malformed, with the readable evidence
it carries, never upgraded into a claim the bytes do not support.
A bare SYN or empty UDP datagram to a known port is only a probe: the
port number alone does not prove the service is there, so it is named
probe-only until payload, a response, or recognised structure confirms
it. RTP is never claimed from packet shape alone (see story flow
checks), and tunnel interiors (GRE/VXLAN/Geneve) are re-narrated when
legible.
"""

import re
import struct

# status: readable | encrypted | counted | malformed |
#         probe to known port, service not confirmed
PROBE_STATUS = "probe to known port, service not confirmed"
TCP_SERVICES = {
    21: ("FTP", "readable"), 22: ("SSH/SFTP", "encrypted"),
    23: ("Telnet", "readable"), 25: ("SMTP", "readable"),
    49: ("TACACS+", "encrypted"), 80: ("HTTP", "readable"),
    110: ("POP3", "readable"), 143: ("IMAP", "readable"),
    88: ("Kerberos", "readable"), 389: ("LDAP", "readable"),
    443: ("TLS/HTTPS", "encrypted"), 445: ("SMB2/3", "readable"),
    465: ("SMTPS", "encrypted"), 502: ("Modbus TCP", "readable"),
    554: ("RTSP", "readable"), 587: ("SMTP submission", "readable"),
    631: ("IPP", "readable"), 636: ("LDAPS", "encrypted"),
    853: ("DNS-over-TLS", "encrypted"), 993: ("IMAPS", "encrypted"),
    995: ("POP3S", "encrypted"), 1194: ("OpenVPN", "encrypted"),
    1883: ("MQTT", "readable"), 2049: ("NFS/RPC", "readable"),
    3306: ("MySQL", "readable"), 3389: ("RDP", "encrypted"),
    4840: ("OPC UA", "readable"), 50051: ("gRPC", "readable"),
    5060: ("SIP", "readable"), 5432: ("PostgreSQL", "readable"),
    5672: ("AMQP", "readable"), 5671: ("AMQPS", "encrypted"), 6379: ("Redis", "readable"),
    2525: ("SMTP", "readable"),
    6667: ("IRC", "readable"), 8883: ("MQTTS", "encrypted"),
    9200: ("Elasticsearch", "readable"), 102: ("S7comm", "readable"),
    179: ("BGP", "readable"), 20000: ("DNP3", "readable"),
    27017: ("MongoDB", "readable"),
    5900: ("VNC", "counted"), 5901: ("VNC", "counted"),
    5902: ("VNC", "counted"), 8080: ("HTTP", "readable"),
    8000: ("HTTP", "readable"), 8888: ("HTTP", "readable"),
    3128: ("HTTP proxy", "readable"), 646: ("LDP", "counted"),
}
UDP_SERVICES = {
    53: ("DNS", "readable"), 67: ("DHCP", "readable"),
    68: ("DHCP", "readable"), 69: ("TFTP", "readable"),
    88: ("Kerberos", "readable"), 123: ("NTP", "readable"),
    137: ("NBNS", "readable"), 161: ("SNMP", "readable"),
    162: ("SNMP trap", "readable"), 389: ("CLDAP", "readable"),
    443: ("QUIC/HTTP/3", "encrypted"), 500: ("IKE/IPsec", "encrypted"),
    514: ("Syslog", "readable"), 1194: ("OpenVPN", "encrypted"),
    1812: ("RADIUS", "readable"), 1813: ("RADIUS accounting", "readable"),
    1900: ("SSDP", "readable"), 2055: ("NetFlow", "counted"),
    2152: ("GTP-U", "counted"), 3478: ("STUN/TURN", "readable"),
    4500: ("IPsec NAT-T", "encrypted"), 4739: ("IPFIX", "counted"),
    4789: ("VXLAN", "counted"), 5060: ("SIP", "readable"),
    5353: ("mDNS", "readable"), 5355: ("LLMNR", "readable"),
    5683: ("CoAP", "readable"), 6081: ("Geneve", "counted"),
    51820: ("WireGuard", "encrypted"), 47808: ("BACnet/IP", "readable"),
    1434: ("MSSQL monitor", "counted"), 5349: ("STUN/TURN", "readable"),
    4433: ("DTLS", "encrypted"), 1985: ("HSRP", "readable"),
    5678: ("MNDP (MikroTik discovery)", "readable"),
    646: ("LDP", "counted"),
}
IP_PROTOCOLS = {
    1: ("ICMP", "counted"), 47: ("GRE", "counted"),
    50: ("IPsec ESP", "encrypted"), 51: ("IPsec AH", "counted"),
    58: ("ICMPv6", "counted"), 89: ("OSPF", "readable"),
    112: ("VRRP", "readable"), 132: ("SCTP", "counted"),
    2: ("IGMP", "counted"), 46: ("RSVP", "counted"),
    88: ("EIGRP", "counted"), 103: ("PIM", "counted"),
    41: ("IPv6-in-IPv4 tunnel", "counted"),
}
ETHERTYPES = {0x88CC: ("LLDP", "readable"), 0x8809: ("LACP", "counted"),
              0x88E1: ("HomePlug", "counted"), 0x888E: ("802.1X/EAPOL", "readable"),
              0x8847: ("MPLS", "counted"), 0x8848: ("MPLS multicast", "counted"),
              0x9000: ("Ethernet loopback test", "counted")}

_STR_RE = re.compile(rb"[ -~]{4,}")


def _strings(data, limit=6, minlen=4):
    out = []
    for m in _STR_RE.finditer(data or b""):
        s = m.group(0).decode("utf-8", "replace").strip()
        # Random synthetic payloads produce symbol soup; only keep
        # strings that look like words/identifiers, not noise.
        letters = sum(ch.isalnum() or ch in " .,_-/:=@\\" for ch in s)
        if len(s) >= minlen and s not in out and letters >= len(s) * 0.8 \
                and any(ch.isalpha() for ch in s):
            out.append(s[:90])
        if len(out) >= limit:
            break
    return out


def _text(data):
    return (data or b"").decode("utf-8", "replace")


def _tls_sni(data):
    """ClientHello SNI, best-effort; '' when not parseable."""
    try:
        if len(data) < 43 or data[0] != 0x16 or data[5] != 0x01:
            return ""
        p = 43
        sid = data[p]; p += 1 + sid
        cs = struct.unpack_from(">H", data, p)[0]; p += 2 + cs
        comp = data[p]; p += 1 + comp
        ext_total = struct.unpack_from(">H", data, p)[0]; p += 2
        end = min(len(data), p + ext_total)
        while p + 4 <= end:
            etype, elen = struct.unpack_from(">HH", data, p); p += 4
            if etype == 0 and p + 5 <= end:
                nlen = struct.unpack_from(">H", data, p + 3)[0]
                return data[p + 5:p + 5 + nlen].decode("utf-8", "replace")
            p += elen
    except Exception:
        pass
    return ""


def _detail(proto, data, client):
    """One honest phrase from the payload; '' when nothing readable."""
    if not data:
        return ""
    s = _strings(data)
    t = _text(data)
    try:
        if proto.startswith("SSH"):
            banner = t.splitlines()[0][:60] if t.startswith("SSH-") else ""
            return f"banner {banner}" if banner else "encrypted session (content not readable)"
        if proto in ("TLS/HTTPS", "SMTPS", "IMAPS", "POP3S", "LDAPS",
                     "MQTTS", "DNS-over-TLS", "RDP"):
            if data[:1] in (b"\x14", b"\x15", b"\x16", b"\x17") and len(data) > 2:
                ver = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2/1.3-record",
                       0x0304: "TLS 1.3"}.get(struct.unpack_from(">H", data, 1)[0], "TLS")
                kind = {0x16: "handshake", 0x17: "application data",
                        0x15: "alert", 0x14: "change cipher"}.get(data[0], "record")
                sni = _tls_sni(data)
                return f"{ver} {kind}" + (f" for {sni}" if sni else "") + \
                    "; content encrypted, not invented"
            return "encrypted traffic; content not readable"
        if proto == "QUIC/HTTP/3":
            if data[0] & 0x80 and len(data) >= 5:
                ver = struct.unpack_from(">I", data, 1)[0]
                return f"QUIC long header version 0x{ver:08x}; HTTP/3 content encrypted"
            return "QUIC short header; content encrypted"
        if proto == "Kerberos":
            return "ticket exchange" + (f" mentioning {', '.join(s[:4])}" if s else "")
        if proto in ("LDAP", "CLDAP"):
            interesting = [x for x in s if any(k in x.lower() for k in
                           ("dc=", "cn=", "ou=", "uid=", "objectclass", "password"))]
            return ("directory traffic mentioning " + ", ".join((interesting or s)[:4])) if s else ""
        if proto.startswith("RADIUS"):
            codes = {1: "Access-Request", 2: "Access-Accept", 3: "Access-Reject",
                     4: "Accounting-Request", 5: "Accounting-Response",
                     11: "Access-Challenge"}
            code = codes.get(data[0], f"code {data[0]}")
            user = ""
            p = 20
            while p + 2 <= len(data):
                atype, alen = data[p], data[p + 1]
                if alen < 2 or p + alen > len(data):
                    break
                if atype == 1:
                    user = _text(data[p + 2:p + alen])
                p += alen
            return code + (f" for user {user}" if user else "") + \
                " (password attribute is obfuscated, not cleartext)"
        if proto == "TACACS+":
            kinds = {1: "authentication", 2: "authorization", 3: "accounting"}
            return f"{kinds.get(data[1], 'session')} packet; body encrypted/obfuscated"
        if proto == "SMB2/3":
            if b"\xfeSMB" in data:
                off = data.index(b"\xfeSMB")
                cmd = struct.unpack_from("<H", data, off + 12)[0] if off + 14 <= len(data) else -1
                names = [x for x in s if "\\" in x or "." in x]
                return f"SMB2 command {cmd}" + (f" mentioning {', '.join(names[:3])}" if names else "")
            if b"\xfdSMB" in data:
                return "SMB3 encrypted transform; content encrypted, not invented"
            if b"\xffSMB" in data:
                return "SMB1 dialect present (legacy, worth flagging)"
            return "file-sharing traffic" + (f" mentioning {', '.join(s[:3])}" if s else "")
        if proto == "NFS/RPC":
            if len(data) >= 28:
                xid, _mt, _rpc, prog, vers, proc = struct.unpack_from(">IIIIII", data, 4) \
                    if data[:1] in b"\x80\x00" else struct.unpack_from(">IIIIII", data, 0)
                progs = {100003: "NFS", 100005: "MOUNT", 100000: "portmapper"}
                return f"RPC {progs.get(prog, prog)} v{vers} procedure {proc} (xid {xid:#x})"
            return "RPC traffic"
        if proto == "MySQL":
            q = re.search(rb"(?i)\b(SELECT|INSERT|UPDATE|DELETE|SHOW|USE)\b[ -~]{0,80}", data)
            if q:
                return f"cleartext query: {q.group(0).decode('utf-8', 'replace')}"
            return "database session" + (f" mentioning {', '.join(s[:3])}" if s else "")
        if proto == "PostgreSQL":
            if data[:1] == b"Q" and len(data) > 5:
                q = _text(data[5:]).strip("\x00").strip()
                if q and sum(ch.isprintable() for ch in q) >= len(q) * 0.95:
                    return f"cleartext query: {q[:90]}"
                return "database session (query not readable as text)"
            user = re.search(rb"user\x00([^\x00]+)", data)
            db = re.search(rb"database\x00([^\x00]+)", data)
            if user or db:
                return "startup" + (f" user {user.group(1).decode()}" if user else "") + \
                    (f" database {db.group(1).decode()}" if db else "")
            return "database session" + (f" mentioning {', '.join(s[:3])}" if s else "")
        if proto == "Redis":
            cmds = re.findall(r"\$?\d*\r?\n?([A-Z]{3,12})\r?\n", t)
            inline = t.strip().splitlines()[0][:80] if t.strip() else ""
            return f"cleartext command {cmds[0] if cmds else inline}" if (cmds or inline) else ""
        if proto == "MongoDB":
            names = [x for x in s if "." in x and " " not in x]
            return "database traffic" + (f" mentioning {', '.join((names or s)[:3])}" if s else "")
        if proto == "NTP":
            mode = data[0] & 0x07
            modes = {3: "client request", 4: "server reply", 5: "broadcast"}
            return f"{modes.get(mode, f'mode {mode}')}, stratum {data[1] if len(data) > 1 else '?'}"
        if proto.startswith("SNMP"):
            comm = [x for x in s if x.lower() in ("public", "private") or len(x) <= 20]
            return "management query" + (f" community {comm[0]} (cleartext)" if comm else "")
        if proto == "Syslog":
            line = t.strip().splitlines()[0][:110] if t.strip() else ""
            if line and sum(ch.isprintable() for ch in line) >= len(line) * 0.95:
                return f"log line: {line}"
            return "log traffic (line not readable as text)"
        if proto == "MQTT":
            kinds = {1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 8: "SUBSCRIBE",
                     12: "PINGREQ", 14: "DISCONNECT"}
            kind = kinds.get(data[0] >> 4, f"type {data[0] >> 4}")
            topic = ""
            if (data[0] >> 4) == 3 and len(data) > 4:
                p = 1
                while p < len(data) and data[p] & 0x80:
                    p += 1
                p += 1
                if p + 2 <= len(data):
                    tlen = struct.unpack_from(">H", data, p)[0]
                    topic = _text(data[p + 2:p + 2 + tlen])
            extra = f" topic {topic}" if topic else \
                (f" mentioning {', '.join(s[:3])}" if s else "")
            return f"{kind}{extra}"
        if proto == "CoAP":
            codes = {1: "GET", 2: "POST", 3: "PUT", 4: "DELETE"}
            code = data[1] if len(data) > 1 else 0
            paths = [x for x in s if "/" in x or x.isalpha()]
            return f"{codes.get(code, f'code {code >> 5}.{code & 31:02d}')}" + \
                (f" /{'/'.join(paths[:3])}" if paths else "")
        if proto == "AMQP":
            if data.startswith(b"AMQP"):
                return f"protocol header AMQP {data[5]}.{data[6]}.{data[7]}"
            return "messaging traffic" + (f" mentioning {', '.join(s[:3])}" if s else "")
        if proto == "Modbus TCP":
            if len(data) >= 8:
                unit, func = data[6], data[7]
                funcs = {1: "read coils", 2: "read discrete inputs",
                         3: "read holding registers", 4: "read input registers",
                         5: "write single coil", 6: "write single register",
                         16: "write multiple registers"}
                return f"{funcs.get(func, f'function {func}')} unit {unit}"
            return "industrial control traffic"
        if proto == "DNP3":
            if data[:2] == b"\x05\x64" and len(data) >= 8:
                src, dst = struct.unpack_from("<HH", data, 4)
                return f"frame {src} -> {dst}"
            return "industrial control traffic"
        if proto == "OPC UA":
            kind = t[:3]
            url = re.search(r"opc\.tcp://\S+", t)
            return f"{kind} message" + (f" endpoint {url.group(0)[:70]}" if url else "")
        if proto == "BACnet/IP":
            funcs = {0x0a: "original-unicast", 0x0b: "original-broadcast",
                     0x04: "forwarded"}
            return f"BVLC {funcs.get(data[1], f'function {data[1]}') if len(data) > 1 else ''} building automation"
        if proto == "BGP":
            if len(data) >= 19 and data[:16] == b"\xff" * 16:
                kinds = {1: "OPEN", 2: "UPDATE", 3: "NOTIFICATION", 4: "KEEPALIVE"}
                return f"{kinds.get(data[18], f'type {data[18]}')} routing message"
            return "routing session" + (f" mentioning {', '.join(s[:2])}" if s else "")
        if proto == "OSPF":
            kinds = {1: "Hello", 2: "Database Description", 3: "Link State Request",
                     4: "Link State Update", 5: "Link State Ack"}
            if len(data) >= 24:
                rid = ".".join(str(b) for b in data[4:8])
                area = ".".join(str(b) for b in data[8:12])
                return f"{kinds.get(data[1], f'type {data[1]}')} router {rid} area {area}"
            return "routing traffic"
        if proto == "VRRP":
            if len(data) >= 8:
                return f"advertisement VRID {data[1]} priority {data[2]}"
            return "gateway redundancy traffic"
        if proto == "SIP":
            first = t.strip().splitlines()[0][:80] if t.strip() else ""
            return first
        if proto == "STUN/TURN":
            if len(data) >= 20 and data[4:8] == b"\x21\x12\xa4\x42":
                kinds = {0x0001: "Binding Request", 0x0101: "Binding Success",
                         0x0003: "Allocate Request"}
                mtype = struct.unpack_from(">H", data, 0)[0]
                return kinds.get(mtype, f"message type 0x{mtype:04x}")
            return "NAT traversal traffic"
        if proto == "VXLAN":
            if len(data) >= 8:
                vni = int.from_bytes(data[4:7], "big")
                return f"tunnel VNI {vni}"
            return "tunnel traffic"
        if proto == "Geneve":
            if len(data) >= 8:
                vni = int.from_bytes(data[4:7], "big")
                return f"tunnel VNI {vni}"
            return "tunnel traffic"
        if proto == "GRE":
            if len(data) >= 4:
                inner = struct.unpack_from(">H", data, 2)[0]
                return f"tunnel carrying ethertype 0x{inner:04x}"
            return "tunnel traffic"
        if proto == "WireGuard":
            kinds = {1: "handshake initiation", 2: "handshake response",
                     3: "cookie reply", 4: "transport data"}
            return f"{kinds.get(data[0], f'message {data[0]}')}; content encrypted"
        if proto == "OpenVPN":
            return f"opcode {data[0] >> 3}; content encrypted/obfuscated"
        if proto in ("IPsec ESP", "IPsec NAT-T", "IKE/IPsec"):
            if len(data) >= 4:
                spi = struct.unpack_from(">I", data, 0)[0]
                return f"security association SPI {spi:#x}; content encrypted"
            return "encrypted tunnel traffic"
        if proto == "IPsec AH":
            return "authenticated header; payload not encrypted by AH itself"
        if proto == "gRPC":
            if data.startswith(b"PRI * HTTP/2"):
                return "HTTP/2 client preface (gRPC rides HTTP/2)"
            paths = [x for x in s if x.startswith("/")]
            return "RPC traffic" + (f" method {paths[0]}" if paths else
                                    (f" mentioning {', '.join(s[:2])}" if s else ""))
        if proto == "DTLS":
            return "DTLS record; content encrypted, not invented"
        if proto == "MSSQL monitor":
            return (f"SQL Server Resolution datagram, {len(data)} bytes"
                    + (" (Slammer size)" if len(data) == 376 else ""))
        if proto == "TFTP":
            kinds = {1: "read request", 2: "write request", 3: "data", 4: "ack", 5: "error"}
            op = struct.unpack_from(">H", data, 0)[0] if len(data) >= 2 else 0
            name = _text(data[2:]).split("\x00")[0][:60] if op in (1, 2) else ""
            return kinds.get(op, f"opcode {op}") + (f" {name}" if name else "")
        if proto in ("SSDP", "RTSP", "IRC", "IPP", "Elasticsearch", "S7comm"):
            first = t.strip().splitlines()[0][:90] if t.strip() else ""
            if first and sum(ch.isprintable() for ch in first) < len(first) * 0.95:
                first = ""
            return first or (f"mentioning {', '.join(s[:3])}" if s else "")
        if proto in ("SMTP", "SMTP submission"):
            from modules.smtp_analysis import is_tls_record
            if is_tls_record(data):
                sni = _tls_sni(data)
                return "STARTTLS encrypted record" + (f" for {sni}" if sni else "")
        if proto in ("FTP", "Telnet", "SMTP", "POP3", "IMAP", "HTTP",
                     "SMTP submission"):
            first = t.strip().splitlines()[0][:90] if t.strip() else ""
            return first
    except Exception:
        pass
    return f"mentioning {', '.join(s[:3])}" if s else ""


# ── Structural validation ────────────────────────────────────────────
# A known port is a hint, not proof. Each family checks the structure
# its specification requires (magic, version, length fields, opcode
# ranges). Stream protocols may be segmented across TCP packets, so a
# declared length longer than this segment is fine; a datagram protocol
# whose declared length exceeds the datagram is malformed.

_TLS_FAMILY = ("TLS/HTTPS", "SMTPS", "IMAPS", "POP3S", "LDAPS",
               "MQTTS", "DNS-over-TLS")
_SIP_METHODS = (b"INVITE", b"ACK", b"BYE", b"CANCEL", b"REGISTER",
                b"OPTIONS", b"SUBSCRIBE", b"NOTIFY", b"MESSAGE",
                b"REFER", b"INFO", b"PRACK", b"UPDATE", b"PUBLISH")


def _printable_ratio(data):
    if not data:
        return 0.0
    return sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13)) / len(data)


def _ber_length(data, offset):
    """(declared content length, header bytes) or (None, 0)."""
    if offset >= len(data):
        return None, 0
    first = data[offset]
    if first < 0x80:
        return first, 1
    count = first & 0x7F
    if count == 0 or count > 4 or offset + 1 + count > len(data):
        return None, 0
    return int.from_bytes(data[offset + 1:offset + 1 + count], "big"), 1 + count


def _validate(proto, data):
    """(ok, reason). Empty payload (bare SYN) cannot be judged: ok."""
    if not data:
        return True, ""
    n = len(data)
    try:
        if proto in _TLS_FAMILY or (proto == "RDP" and data[:1] in
                                    (b"\x14", b"\x15", b"\x16", b"\x17")):
            if data[0] not in (20, 21, 22, 23):
                # A TCP segment from the middle of a TLS record has no
                # record header; binary continuation is not malformed.
                # Readable text on a direct-TLS port is.
                if _printable_ratio(data) > 0.85:
                    return False, "readable text on a direct-TLS port, no TLS record header"
                return True, ""
            if n < 5:
                return False, "truncated TLS record header"
            version = struct.unpack_from(">H", data, 1)[0]
            length = struct.unpack_from(">H", data, 3)[0]
            if version not in (0x0300, 0x0301, 0x0302, 0x0303, 0x0304):
                return False, f"TLS record version 0x{version:04x} does not exist"
            if length == 0 or length > 18432:
                return False, f"TLS record length {length} is impossible"
            return True, ""
        if proto == "RDP":
            if data[:2] == b"\x03\x00" and n >= 4:
                length = struct.unpack_from(">H", data, 2)[0]
                return (length >= 4, "TPKT length too small" if length < 4 else "")
            return False, "neither TPKT nor TLS record structure"
        if proto == "SSH/SFTP":
            if data.startswith(b"SSH-"):
                return (b"\n" in data or n < 255), "SSH banner without line end"
            if _printable_ratio(data) > 0.9:
                return False, "readable text that is not an SSH banner"
            # After NEWKEYS the whole SSH packet, length included,
            # is encrypted: a binary segment on port 22 cannot be
            # judged malformed by its first four bytes. Readable
            # text that is not a banner (above) still is.
            return True, ""
        if proto == "Kerberos":
            body = data
            if n >= 5 and data[0] & 0x80 == 0 and \
                    struct.unpack_from(">I", data, 0)[0] == n - 4:
                body = data[4:]  # TCP length prefix
            if body and body[0] in (0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x7E):
                length, hdr = _ber_length(body, 1)
                if length is None:
                    return False, "Kerberos ASN.1 length is unreadable"
                return True, ""
            return False, "no Kerberos ASN.1 application tag (AS/TGS/error)"
        if proto in ("LDAP", "CLDAP"):
            if data[0] != 0x30:
                return False, "LDAP message is not an ASN.1 SEQUENCE"
            length, hdr = _ber_length(data, 1)
            if length is None or length == 0:
                return False, "LDAP SEQUENCE length is unreadable or zero"
            rest = data[1 + hdr:]
            if proto == "CLDAP" and 1 + hdr + length > n:
                return False, "LDAP length exceeds the datagram"
            if rest and rest[0] != 0x02:
                return False, "LDAP message has no messageID INTEGER"
            return True, ""
        if proto.startswith("RADIUS"):
            if n < 20:
                return False, "RADIUS header truncated"
            code = data[0]
            length = struct.unpack_from(">H", data, 2)[0]
            if code not in (1, 2, 3, 4, 5, 11, 12, 13, 21, 29, 40, 41, 42, 43):
                return False, f"RADIUS code {code} does not exist"
            if length < 20 or length > n:
                return False, f"RADIUS length {length} does not fit the datagram"
            p = 20
            while p + 2 <= length:
                alen = data[p + 1]
                if alen < 2 or p + alen > length:
                    return False, "RADIUS attribute length overruns the packet"
                p += alen
            return (p == length), "RADIUS attributes do not fill the packet"
        if proto == "TACACS+":
            if n < 12:
                return False, "TACACS+ header truncated"
            if data[0] >> 4 != 0xC or data[0] & 0x0F not in (0, 1):
                return False, "TACACS+ major/minor version does not exist"
            if data[1] not in (1, 2, 3):
                return False, f"TACACS+ packet type {data[1]} does not exist"
            return True, ""
        if proto == "SMB2/3":
            for magic in (b"\xfeSMB", b"\xffSMB", b"\xfdSMB"):
                if magic in data[:8]:  # NetBIOS session header is 4 bytes
                    off = data.index(magic)
                    need = 64 if magic == b"\xfeSMB" else 52 if magic == b"\xfdSMB" else 32
                    if n - off < need and off == 4 and \
                            struct.unpack_from(">I", data, 0)[0] & 0xFFFFFF >= need:
                        return True, ""  # segmented header
                    if n - off < need:
                        return False, f"{'SMB2' if need == 64 else 'SMB1'} header truncated"
                    return True, ""
            return False, "no SMB magic (\xfeSMB / \xffSMB) at the header"
        if proto == "NFS/RPC":
            body = data[4:] if n >= 4 and data[0] & 0x80 else data
            if len(body) < 24:
                return False, "RPC header truncated"
            _xid, msg_type, rpc_vers = struct.unpack_from(">III", body, 0)
            if msg_type not in (0, 1):
                return False, f"RPC message type {msg_type} does not exist"
            if msg_type == 0 and rpc_vers != 2:
                return False, f"RPC version {rpc_vers} is not 2"
            return True, ""
        if proto == "MySQL":
            if n >= 5 and data[0] in (20, 21, 22, 23) and data[1] == 3:
                return True, ""  # MySQL upgraded to TLS; encrypted
            if n < 5:
                return False, "MySQL packet header truncated"
            length = int.from_bytes(data[0:3], "little")
            if length == 0:
                return False, "MySQL packet length is zero"
            if data[4] == 0x0A or data[4] <= 0x1F or data[4] == 0xFF:
                return True, ""
            return False, f"MySQL command/handshake byte 0x{data[4]:02x} is unknown"
        if proto == "PostgreSQL":
            if data[:1] in b"QPBDEHSXCFdcp" and n >= 5:
                length = struct.unpack_from(">I", data, 1)[0]
                if length < 4:
                    return False, "PostgreSQL message length too small"
                return True, ""
            if n >= 8:
                length, code = struct.unpack_from(">II", data, 0)
                if code in (196608, 80877103, 80877104) and length >= 8:
                    return True, ""
            return False, "no PostgreSQL message type or startup code"
        if proto == "Redis":
            if data[:1] in b"*$-+:":
                return True, ""
            first = _text(data).strip().split()
            known = {"PING", "AUTH", "GET", "SET", "DEL", "HGET", "HSET",
                     "LPUSH", "RPUSH", "SUBSCRIBE", "PUBLISH", "INFO",
                     "SELECT", "FLUSHALL", "KEYS", "EXPIRE", "TTL"}
            if first and first[0].upper() in known:
                return True, ""
            return False, "neither RESP framing nor a known Redis command"
        if proto == "MongoDB":
            if n < 16:
                return False, "MongoDB header truncated"
            length, _req, _resp, opcode = struct.unpack_from("<IIII", data, 0)
            if length < 16:
                return False, "MongoDB message length too small"
            if opcode not in (1, 2001, 2002, 2003, 2004, 2005, 2006, 2007,
                              2010, 2011, 2012, 2013):
                return False, f"MongoDB opcode {opcode} does not exist"
            return True, ""
        if proto == "NTP":
            if n < 48:
                return False, "NTP packet shorter than the 48-byte header"
            version, mode = (data[0] >> 3) & 7, data[0] & 7
            if version not in (1, 2, 3, 4):
                return False, f"NTP version {version} does not exist"
            if mode not in (1, 2, 3, 4, 5, 6, 7):
                return False, "NTP mode 0 is reserved"
            if data[1] > 16:
                return False, f"NTP stratum {data[1]} is impossible"
            return True, ""
        if proto.startswith("SNMP"):
            if data[0] != 0x30:
                return False, "SNMP message is not an ASN.1 SEQUENCE"
            length, hdr = _ber_length(data, 1)
            if length is None or 1 + hdr + length > n:
                return False, "SNMP SEQUENCE length exceeds the datagram"
            rest = data[1 + hdr:]
            if not rest or rest[0] != 0x02:
                return False, "SNMP message has no version INTEGER"
            return True, ""
        if proto == "Syslog":
            m = re.match(rb"<(\d{1,3})>", data)
            if m:
                return (int(m.group(1)) <= 191), "syslog priority above 191"
            if _printable_ratio(data) > 0.95 and re.match(
                    rb"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ", data):
                return True, ""
            return False, "no syslog <priority> header or timestamp"
        if proto == "MQTT":
            kind = data[0] >> 4
            if kind == 0 or kind > 14:
                return False, f"MQTT packet type {kind} does not exist"
            p, multiplier, remaining = 1, 1, 0
            while p < n and p <= 4:
                remaining += (data[p] & 0x7F) * multiplier
                multiplier *= 128
                p += 1
                if not data[p - 1] & 0x80:
                    break
            else:
                return False, "MQTT remaining-length varint never ends"
            if kind == 1 and b"MQTT" not in data and b"MQIsdp" not in data:
                return False, "MQTT CONNECT without the MQTT protocol name"
            return True, ""
        if proto == "CoAP":
            if n < 4:
                return False, "CoAP header truncated"
            if data[0] >> 6 != 1:
                return False, f"CoAP version {data[0] >> 6} is not 1"
            if (data[0] & 0x0F) > 8:
                return False, "CoAP token length above 8"
            return True, ""
        if proto == "AMQP":
            if data.startswith(b"AMQP"):
                return (n >= 8), "AMQP protocol header truncated"
            if data[0] in (1, 2, 3, 4) and n >= 8:
                size = struct.unpack_from(">I", data, 3)[0]
                if 7 + size < n and data[7 + size] != 0xCE:
                    return False, "AMQP frame does not end with 0xCE"
                return True, ""
            return False, "neither AMQP header nor AMQP frame"
        if proto == "Modbus TCP":
            if n < 8:
                return False, "Modbus MBAP header truncated"
            _tid, pid, length = struct.unpack_from(">HHH", data, 0)
            if pid != 0:
                return False, f"Modbus protocol identifier {pid} is not 0"
            if length < 2:
                return False, "Modbus length too small"
            func = data[7] & 0x7F
            if func == 0 or func > 127:
                return False, "Modbus function code 0 does not exist"
            return True, ""
        if proto == "DNP3":
            if data[:2] != b"\x05\x64":
                return False, "no DNP3 start bytes 0x0564"
            if n < 10 or data[2] < 5:
                return False, "DNP3 frame length too small"
            return True, ""
        if proto == "OPC UA":
            if data[:3] in (b"HEL", b"ACK", b"OPN", b"MSG", b"CLO", b"ERR") \
                    and data[3:4] in b"CFA":
                length = struct.unpack_from("<I", data, 4)[0] if n >= 8 else 0
                if length < 8:
                    return False, "OPC UA message length too small"
                return True, ""
            return False, "no OPC UA message type (HEL/ACK/OPN/MSG/CLO)"
        if proto == "BACnet/IP":
            if data[0] != 0x81:
                return False, "no BACnet BVLC type 0x81"
            if n < 4:
                return False, "BACnet BVLC header truncated"
            length = struct.unpack_from(">H", data, 2)[0]
            if length != n:
                return False, f"BACnet BVLC length {length} != datagram {n}"
            return True, ""
        if proto == "BGP":
            if data[:16] != b"\xff" * 16:
                return False, "no BGP marker of sixteen 0xFF bytes"
            if n < 19:
                return False, "BGP header truncated"
            length, kind = struct.unpack_from(">HB", data, 16)
            if length < 19 or length > 4096:
                return False, f"BGP message length {length} is impossible"
            if kind not in (1, 2, 3, 4, 5):
                return False, f"BGP message type {kind} does not exist"
            return True, ""
        if proto == "OSPF":
            if n < 24:
                return False, "OSPF header truncated"
            if data[0] not in (2, 3):
                return False, f"OSPF version {data[0]} does not exist"
            if data[1] not in (1, 2, 3, 4, 5):
                return False, f"OSPF packet type {data[1]} does not exist"
            length = struct.unpack_from(">H", data, 2)[0]
            if length and length < 24:
                return False, "OSPF packet length too small"
            return True, ""
        if proto == "VRRP":
            if n < 8:
                return False, "VRRP header truncated"
            if data[0] >> 4 not in (2, 3) or data[0] & 0x0F != 1:
                return False, "VRRP version/type is not an advertisement"
            return True, ""
        if proto == "SIP":
            first = data.split(b"\n", 1)[0]
            if first.startswith(b"SIP/2.0 ") or \
                    (first.split(b" ")[0] in _SIP_METHODS and b"SIP/2.0" in first):
                return True, ""
            return False, "no SIP request/status line"
        if proto == "STUN/TURN":
            if n < 20 or data[4:8] != b"\x21\x12\xa4\x42":
                return False, "no STUN magic cookie"
            if data[0] & 0xC0:
                return False, "STUN top two bits are not zero"
            length = struct.unpack_from(">H", data, 2)[0]
            if length % 4 or 20 + length > n:
                return False, "STUN length is not a multiple of 4 within the datagram"
            return True, ""
        if proto == "QUIC/HTTP/3":
            if data[0] & 0x80:
                if n < 7:
                    return False, "QUIC long header truncated"
                version = struct.unpack_from(">I", data, 1)[0]
                dcid_len = data[5]
                if dcid_len > 20 or 6 + dcid_len > n:
                    return False, "QUIC destination connection ID overruns the packet"
                return True, ""
            if not data[0] & 0x40:
                return False, "QUIC fixed bit is not set"
            return True, ""
        if proto == "WireGuard":
            lengths = {1: 148, 2: 92, 3: 64}
            if data[0] not in (1, 2, 3, 4) or data[1:4] != b"\x00\x00\x00":
                return False, "no WireGuard message type with zero reserved bytes"
            if data[0] in lengths and n != lengths[data[0]]:
                return False, f"WireGuard type {data[0]} must be {lengths[data[0]]} bytes, is {n}"
            if data[0] == 4 and n < 32:
                return False, "WireGuard transport packet too small"
            return True, ""
        if proto == "OpenVPN":
            opcode = data[0] >> 3
            if opcode < 1 or opcode > 10:
                return False, f"OpenVPN opcode {opcode} does not exist"
            return True, ""
        if proto in ("IPsec ESP", "IPsec NAT-T"):
            if n < 8:
                return False, "ESP header truncated"
            if struct.unpack_from(">I", data, 0)[0] == 0:
                return False, "ESP SPI is zero"
            return True, ""
        if proto == "IKE/IPsec":
            if n < 28:
                return False, "IKE header truncated"
            if data[17] not in (0x10, 0x20):
                return False, "IKE version byte does not exist"
            length = struct.unpack_from(">I", data, 24)[0]
            if length < 28 or length > n:
                return False, "IKE length does not fit the datagram"
            return True, ""
        if proto == "IPsec AH":
            if n < 12:
                return False, "AH header truncated"
            return True, ""
        if proto == "GRE":
            if n < 4:
                return False, "GRE header truncated"
            if data[0] & 0xF8 and not data[0] & 0x80:
                pass
            if data[1] & 0x07:
                return False, f"GRE version {data[1] & 7} is not 0"
            return True, ""
        if proto == "VXLAN":
            if n < 8:
                return False, "VXLAN header truncated"
            if not data[0] & 0x08:
                return False, "VXLAN I flag (VNI present) is not set"
            return True, ""
        if proto == "Geneve":
            if n < 8:
                return False, "Geneve header truncated"
            if data[0] >> 6 != 0:
                return False, f"Geneve version {data[0] >> 6} is not 0"
            if 8 + (data[0] & 0x3F) * 4 > n:
                return False, "Geneve options overrun the packet"
            return True, ""
        if proto == "gRPC":
            if data.startswith(b"PRI * HTTP/2"):
                return True, ""
            if n >= 9:
                length = int.from_bytes(data[0:3], "big")
                if data[3] <= 9 and length <= 16777215:
                    return True, ""
            return False, "no HTTP/2 preface or frame header"
        if proto == "DTLS":
            if n < 13 or data[0] not in (20, 21, 22, 23):
                return False, "no DTLS record header"
            if data[1:3] not in (b"\xfe\xff", b"\xfe\xfd", b"\xfe\xfc"):
                return False, "DTLS version does not exist"
            length = struct.unpack_from(">H", data, 11)[0]
            if length > n - 13 and length > 18432:
                return False, "DTLS record length is impossible"
            return True, ""
        if proto == "MSSQL monitor":
            return True, ""
        if proto == "DTLS":
            if n < 13 or data[0] not in (20, 21, 22, 23):
                return False, "no DTLS record header"
            if data[1:3] not in (b"\xfe\xff", b"\xfe\xfd", b"\xfe\xfc"):
                return False, "DTLS version does not exist"
            length = struct.unpack_from(">H", data, 11)[0]
            if length > 18432:
                return False, "DTLS record length is impossible"
            return True, ""
        if proto == "MSSQL monitor":
            return True, ""
        if proto == "TFTP":
            if n < 2:
                return False, "TFTP header truncated"
            opcode = struct.unpack_from(">H", data, 0)[0]
            if opcode not in (1, 2, 3, 4, 5, 6):
                return False, f"TFTP opcode {opcode} does not exist"
            if opcode in (1, 2) and b"\x00" not in data[2:]:
                return False, "TFTP request filename is not null-terminated"
            return True, ""
        if proto in ("DNS", "mDNS", "LLMNR", "NBNS", "CLDAP"):
            if proto == "CLDAP":
                return _validate("LDAP", data)
            if n < 12:
                return False, "DNS header truncated"
            qd, an, ns, ar = struct.unpack_from(">HHHH", data, 4)
            if qd + an + ns + ar == 0:
                return False, "DNS header claims no questions or records"
            return True, ""
        if proto == "DHCP":
            if n < 240 or data[236:240] != b"\x63\x82\x53\x63":
                return False, "no BOOTP magic cookie"
            return True, ""
            first = data.split(b"\n", 1)[0]
            if first.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ",
                                 b"HEAD ", b"OPTIONS ", b"PATCH ", b"HTTP/")):
                return True, ""
            # Header/body continuation segments are readable text too.
            if _printable_ratio(data) > 0.85:
                return True, ""
            return False, "HTTP payload is not readable text"
        if proto in ("SMTP", "SMTP submission"):
            from modules.smtp_analysis import validate_smtp_payload
            return validate_smtp_payload(data)
        if proto in ("FTP", "Telnet", "POP3", "IMAP"):
            if _printable_ratio(data) > 0.85:
                return True, ""
            if proto == "Telnet" and b"\xff" in data:
                # IAC negotiation bytes (WILL/WONT/DO/DONT + option)
                # are Telnet working, not unreadable payload.
                stripped = re.sub(rb"\xff[\xfb-\xfe].|\xff\xfa.*?\xff\xf0",
                                  b"", data, flags=re.S)
                if not stripped or _printable_ratio(stripped) > 0.7:
                    return True, ""
            return False, f"{proto} payload is not readable text"
        if proto in ("SSDP", "RTSP"):
            first = data.split(b"\n", 1)[0]
            if b"HTTP/" in first or first.startswith(
                    (b"NOTIFY", b"M-SEARCH", b"OPTIONS", b"DESCRIBE",
                     b"SETUP", b"PLAY", b"TEARDOWN")):
                return True, ""
            return False, f"no {proto} request/status line"
        if proto == "IRC":
            if _printable_ratio(data) > 0.95 and re.match(
                    rb"(:\S+ )?(NICK|USER|JOIN|PART|PRIVMSG|NOTICE|PING|PONG|"
                    rb"QUIT|ISON|WHO|WHOIS|WHOWAS|MODE|TOPIC|NAMES|LIST|"
                    rb"INVITE|KICK|AWAY|CAP|AUTHENTICATE|PASS|OPER|KILL|"
                    rb"ERROR|\d{3})\b", data):
                return True, ""
            return False, "no IRC command line"
        if proto == "IPP":
            if data.startswith((b"POST", b"HTTP/")) or \
                    (n >= 4 and data[0] in (1, 2) and data[1] in (0, 1)):
                return True, ""
            return False, "no IPP version or HTTP framing"
        if proto == "Elasticsearch":
            if data.startswith((b"GET", b"POST", b"PUT", b"DELETE", b"HEAD",
                                b"HTTP/", b"{")):
                return True, ""
            return False, "no HTTP/JSON framing"
        if proto == "S7comm":
            if data[:2] == b"\x03\x00" or b"\x32" in data[:8]:
                return True, ""
            return False, "no TPKT/COTP framing for S7comm"
        if proto in ("NetFlow", "IPFIX"):
            version = struct.unpack_from(">H", data, 0)[0] if n >= 2 else 0
            expected = (5, 9) if proto == "NetFlow" else (10,)
            if version not in expected:
                return False, f"{proto} version {version} does not exist"
            return True, ""
        if proto == "GTP-U":
            if data[0] >> 5 != 1:
                return False, "GTP-U version is not 1"
            return True, ""
        if proto == "SCTP":
            if n < 12:
                return False, "SCTP common header truncated"
            return True, ""
        if proto in ("ICMP", "ICMPv6"):
            return True, ""
        if proto == "LLDP":
            if n < 2 or data[0] >> 1 != 1:
                return False, "LLDP does not start with a chassis ID TLV"
            return True, ""
        if proto == "802.1X/EAPOL":
            if n < 4 or data[0] not in (1, 2, 3):
                return False, "EAPOL version does not exist"
            return True, ""
        if proto == "LACP":
            if data[0] != 1:
                return False, "LACP subtype is not 1"
            return True, ""
    except Exception:
        return False, "structure could not be parsed"
    # Families without a structural rule yet: readable text on a binary
    # service port is suspicious, anything else passes unjudged.
    return True, ""


def _tunnel_inner(proto, data, frame, depth):
    """Parse a tunnel interior; return (detail_suffix, inner_info|None).

    inner_info is a classify() dict for the inner packet plus src/dst,
    so the story can count and narrate it. Truncated interiors are
    named malformed, never silently counted.
    """
    from modules.frames import Frame, parse_frame, _parse_ip
    inner_raw = None
    inner_kind = ""
    try:
        if proto == "GRE":
            if len(data) < 4:
                return "; inner frame truncated", None
            flags, ethertype = struct.unpack_from(">HH", data, 0)
            offset = 4
            if flags & 0x8000:
                offset += 4  # checksum + reserved
            if flags & 0x2000:
                offset += 4  # key
            if flags & 0x1000:
                offset += 4  # sequence
            inner_raw = data[offset:]
            inner_kind = {0x0800: "ip", 0x86DD: "ip"}.get(ethertype, "")
            if not inner_kind:
                return (f"; inner ethertype 0x{ethertype:04x} counted, "
                        "not translated"), None
        elif proto == "VXLAN":
            inner_raw, inner_kind = data[8:], "ethernet"
        elif proto == "Geneve":
            offset = 8 + (data[0] & 0x3F) * 4
            ethertype = struct.unpack_from(">H", data, 2)[0]
            inner_raw = data[offset:]
            inner_kind = "ethernet" if ethertype == 0x6558 else \
                "ip" if ethertype in (0x0800, 0x86DD) else ""
            if not inner_kind:
                return (f"; inner protocol 0x{ethertype:04x} counted, "
                        "not translated"), None
        else:
            return "", None
        if inner_kind == "ethernet":
            if len(inner_raw) < 14:
                return "; inner Ethernet frame truncated (malformed)", None
            inner_frame = parse_frame(inner_raw, 1, frame.time)
        else:
            if len(inner_raw) < 20 or inner_raw[0] >> 4 not in (4, 6):
                return "; inner IP packet truncated or not IP (malformed)", None
            inner_frame = Frame()
            inner_frame.time = frame.time
            inner_frame.eth_src = frame.eth_src
            _parse_ip(inner_frame, inner_raw)
            if not (inner_frame.ip_src or inner_frame.ip6_src):
                return "; inner IP header malformed", None
        src = inner_frame.ip_src or inner_frame.ip6_src
        dst = inner_frame.ip_dst or inner_frame.ip6_dst
        if inner_frame.arp_op >= 0:
            info = {"proto": "ARP", "status": "counted",
                    "detail": f"ARP claim for {inner_frame.arp_psrc}",
                    "service_port": 0, "client": True, "valid": True,
                    "probe": False, "confirmed": True,
                    "confirmed_kind": "payload",
                    "service_status": "counted"}
        else:
            info = classify(inner_frame, _depth=depth + 1) if depth < 2 else None
        if info is None:
            if inner_frame.tcp_sport >= 0:
                what = f"TCP {inner_frame.tcp_sport}->{inner_frame.tcp_dport}"
            elif inner_frame.udp_sport >= 0:
                what = f"UDP {inner_frame.udp_sport}->{inner_frame.udp_dport}"
            else:
                what = f"IP protocol {inner_frame.ip_proto}"
            return (f"; inner {src} -> {dst} {what} counted, "
                    "not translated"), None
        info = dict(info)
        info["src"], info["dst"] = src, dst
        suffix = f"; inner {src} -> {dst} {info['proto']}"
        if info["detail"]:
            suffix += f": {info['detail']}"
        return suffix, info
    except Exception:
        return "; inner frame could not be parsed (malformed)", None


_HTTP_REQUEST_SIGNATURE = re.compile(
    rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT) "
    rb"([^ \r\n]+) HTTP/1\.[01]\r?\n")
_HTTP_RESPONSE_SIGNATURE = re.compile(
    rb"^HTTP/1\.[01] ([0-9]{3})(?: [^\r\n]*)?\r?\n")


def classify(frame, _depth=0):
    """Return dict(proto, status, detail, service_port, client, valid,
    malformed_reason, inner, probe, confirmed, service_status) or None
    when the frame is not a known family. A known port with broken
    structure returns the family named malformed (status "malformed",
    valid False) with its readable evidence, never a clean claim. A
    bare SYN or empty UDP datagram to a known port returns probe True:
    a question was asked, but no payload, response, or recognised
    structure proves the service exists. RTP/RTCP are not claimed here
    at all: shape alone is not evidence (story flow checks do).
    """
    data = frame.payload or b""
    if getattr(frame, "bt_protocol", "") and not frame.ip_src \
            and not frame.ip6_src:
        malformed = getattr(frame, "bt_malformed", "")
        return {"proto": frame.bt_protocol,
                "status": "malformed" if malformed else "readable",
                "detail": frame.bt_detail or frame.bt_protocol,
                "service_port": frame.bt_psm, "client": True,
                "valid": not malformed,
                "malformed_reason": malformed, "inner": None,
                "probe": False, "confirmed": True,
                "confirmed_kind": "payload",
                "service_status": "malformed" if malformed else "readable"}
    if frame.tcp_sport >= 0 and data \
            and b"Upgrade: websocket" not in data \
            and b"Sec-WebSocket-Key" not in data:
        http_match = _HTTP_REQUEST_SIGNATURE.match(data)
        request_service = TCP_SERVICES.get(frame.tcp_dport)
        if request_service and request_service[1] == "encrypted" \
                and frame.tcp_dport != 443:
            http_match = None
        if http_match and (b"\r\nHost:" in data[:2048]
                           or b"\nHost:" in data[:2048]
                           or b"\r\n\r\n" in data[:4096]):
            method = http_match.group(1).decode("ascii")
            target = http_match.group(2).decode("utf-8", "replace")[:160]
            return {"proto": "HTTP", "status": "readable",
                    "detail": f"HTTP {method} {target} on TCP port "
                              f"{frame.tcp_dport} (signature outranks "
                              "the port label)",
                    "service_port": frame.tcp_dport, "client": True,
                    "valid": True, "malformed_reason": "", "inner": None,
                    "probe": False, "confirmed": True,
                    "confirmed_kind": "payload",
                    "service_status": "readable"}
        http_response = _HTTP_RESPONSE_SIGNATURE.match(data)
        response_service = TCP_SERVICES.get(frame.tcp_sport)
        if response_service and response_service[1] == "encrypted" \
                and frame.tcp_sport != 443:
            http_response = None
        if http_response:
            return {"proto": "HTTP", "status": "readable",
                    "detail": f"HTTP response {http_response.group(1).decode('ascii')} "
                              f"on TCP port {frame.tcp_sport} (signature "
                              "outranks the port label)",
                    "service_port": frame.tcp_sport, "client": False,
                    "valid": True, "malformed_reason": "", "inner": None,
                    "probe": False, "confirmed": True,
                    "confirmed_kind": "payload",
                    "service_status": "readable"}
    # Signature overrides first: the bytes outrank the port guess.
    if data.startswith(b"PRI * HTTP/2.0"):
        return {"proto": "HTTP/2", "status": "readable",
                "detail": "HTTP/2 client preface; frames follow",
                "service_port": frame.tcp_dport, "client": True,
                "valid": True, "malformed_reason": "", "inner": None,
                "probe": False, "confirmed": True,
                "confirmed_kind": "payload",
                "service_status": "readable"}
    if data.startswith(b"RFB ") and frame.tcp_sport >= 0:
        return {"proto": "VNC", "status": "readable",
                "detail": "VNC (RFB) banner " + data.splitlines()[0][:30]
                .decode("utf-8", "replace"),
                "service_port": frame.tcp_sport, "client": False,
                "valid": True, "malformed_reason": "", "inner": None,
                "probe": False, "confirmed": True,
                "confirmed_kind": "payload", "service_status": "readable"}
    if frame.udp_sport >= 0 and len(data) >= 4 and data[0] == 0 and \
            data[1] in (3, 4, 5):
        # TFTP moves to ephemeral TID ports after the request:
        # DATA/ACK/ERROR opcodes there are still TFTP.
        return {"proto": "TFTP", "status": "counted",
                "detail": "TFTP data/ack on transfer port",
                "service_port": 69, "client": data[1] == 4,
                "valid": True, "malformed_reason": "", "inner": None,
                "probe": False, "confirmed": True,
                "confirmed_kind": "payload", "service_status": "counted"}
    if data.startswith(b"SSH-") and b"\n" in data[:255]:
        return {"proto": "SSH/SFTP", "status": "encrypted",
                "detail": "SSH banner " + data.splitlines()[0][:60].decode(
                    "utf-8", "replace") + "; session encrypted",
                "service_port": frame.tcp_sport, "client": False,
                "valid": True, "malformed_reason": "", "inner": None,
                "probe": False, "confirmed": True,
                "confirmed_kind": "payload",
                "service_status": "encrypted"}
    if frame.udp_sport >= 0 and len(data) >= 13 and \
            data[0] in (20, 21, 22, 23) and \
            data[1:3] in (b"\xfe\xff", b"\xfe\xfd", b"\xfe\xfc"):
        return {"proto": "DTLS", "status": "encrypted",
                "detail": "DTLS record; content encrypted, not invented",
                "service_port": min(frame.udp_sport, frame.udp_dport),
                "client": True, "valid": True, "malformed_reason": "",
                "inner": None, "probe": False, "confirmed": True,
                "confirmed_kind": "payload",
                "service_status": "encrypted"}
    if b"Upgrade: websocket" in data or b"Sec-WebSocket-Key" in data:
        return {"proto": "WebSocket", "status": "readable",
                "detail": "HTTP upgrade to WebSocket",
                "service_port": frame.tcp_dport, "client": True,
                "valid": True, "malformed_reason": "", "inner": None,
                "probe": False, "confirmed": True,
                "confirmed_kind": "payload",
                "service_status": "readable"}

    def judged(proto, status, port, client):
        if not data and frame.tcp_sport >= 0:
            flags = frame.tcp_flags or 0
            syn, ack, rst = flags & 0x02, flags & 0x10, flags & 0x04
            if not client and syn and ack and not rst:
                # A response from the known port confirms something is
                # listening there; it does not make any content readable.
                return {"proto": proto, "status": "counted",
                        "detail": (f"SYN-ACK response from known TCP port "
                                   f"{port}; service responded, "
                                   "no payload read"),
                        "service_port": port, "client": client,
                        "valid": True, "malformed_reason": "", "inner": None,
                        "probe": False, "confirmed": True,
                        "confirmed_kind": "response",
                        "service_status": status}
            if client and syn and not ack:
                detail = (f"TCP SYN probe to known port {port}; no payload "
                          "or valid response structure, "
                          "service not confirmed")
            elif not client and rst:
                detail = (f"TCP RST from known port {port}; probe answered "
                          "closed/refused, service not confirmed")
            else:
                detail = (f"empty TCP segment {'to' if client else 'from'} "
                          f"known port {port}; no payload or valid "
                          "structure, service not confirmed")
            return {"proto": proto, "status": PROBE_STATUS,
                    "detail": detail, "service_port": port,
                    "client": client, "valid": True,
                    "malformed_reason": "", "inner": None,
                    "probe": True, "confirmed": False, "confirmed_kind": "",
                    "service_status": status}
        if not data and frame.udp_sport >= 0:
            detail = (f"empty UDP datagram {'to' if client else 'from'} "
                      f"known port {port}; no payload or valid structure, "
                      "service not confirmed")
            return {"proto": proto, "status": PROBE_STATUS,
                    "detail": detail, "service_port": port,
                    "client": client, "valid": True,
                    "malformed_reason": "", "inner": None,
                    "probe": True, "confirmed": False, "confirmed_kind": "",
                    "service_status": status}
        ok, reason = _validate(proto, data)
        detail = _detail(proto, data, client)
        inner = None
        if proto in ("GRE", "VXLAN", "Geneve") and data:
            suffix, inner = _tunnel_inner(proto, data, frame, _depth)
            detail = (detail + suffix) if detail else suffix.lstrip("; ")
            if "malformed" in suffix and ok:
                ok, reason = False, "tunnel interior is malformed"
        if not ok:
            evidence = " ".join((detail or (", ".join(
                _strings(data, limit=3)) if data else "")).split())
            detail = (f"malformed {proto}-shaped traffic: {reason}"
                      + (f"; readable evidence: {evidence}" if evidence else ""))
            return {"proto": proto, "status": "malformed", "detail": detail,
                    "service_port": port, "client": client, "valid": False,
                    "malformed_reason": reason, "inner": inner,
                    "probe": False, "confirmed": False, "confirmed_kind": "",
                    "service_status": status}
        return {"proto": proto, "status": status, "detail": detail,
                "service_port": port, "client": client, "valid": True,
                "malformed_reason": "", "inner": inner,
                "probe": False, "confirmed": bool(data),
                "confirmed_kind": "payload" if data else "",
                "service_status": status}

    if frame.tcp_sport >= 0:
        for port, client in ((frame.tcp_dport, True), (frame.tcp_sport, False)):
            if port in TCP_SERVICES:
                proto, status = TCP_SERVICES[port]
                return judged(proto, status, port, client)
        if len(data) >= 5 and data[0] in (20, 21, 22, 23) and \
                data[1] == 3 and data[2] <= 4:
            # TLS record on an unknown port: encrypted, named as
            # TLS, content not invented.
            return {"proto": "TLS (unknown port)", "status": "encrypted",
                    "detail": "TLS record; content encrypted, not invented",
                    "service_port": min(frame.tcp_sport, frame.tcp_dport),
                    "client": True, "valid": True, "malformed_reason": "",
                    "inner": None, "probe": False, "confirmed": True,
                    "confirmed_kind": "payload",
                    "service_status": "encrypted"}
        return None
    if frame.udp_sport >= 0:
        for port, client in ((frame.udp_dport, True), (frame.udp_sport, False)):
            if port in UDP_SERVICES:
                proto, status = UDP_SERVICES[port]
                return judged(proto, status, port, client)
        # Dynamic-port UDP is not claimed by shape: RTP/RTCP need flow
        # evidence, which only the story engine can see across packets.
        return None
    proto_num = frame.ip_proto if frame.ip_src else frame.ip6_next
    if proto_num in IP_PROTOCOLS:
        proto, status = IP_PROTOCOLS[proto_num]
        return judged(proto, status, proto_num, True)
    if frame.eth_type <= 1500 and data[:3] == b"\x42\x42\x03":
        return judged("STP (spanning tree)", "readable", 0, True)
    if frame.eth_type in ETHERTYPES:
        proto, status = ETHERTYPES[frame.eth_type]
        info = judged(proto, status, frame.eth_type, True)
        if proto == "LLDP" and info["valid"] and not info["detail"]:
            strs = _strings(data, limit=4)
            if strs:
                info["detail"] = f"neighbour announcement mentioning {', '.join(strs)}"
        return info
    return None
