"""Protocol translators for the story engine.

Every protocol family Nox listed gets a translator: who talks to whom,
what is asked, what is answered, cleartext credentials visible, and
encrypted traffic counted as encrypted without inventing content.
Parsers are best-effort and honest: a synthetic/malformed fixture is
still named by its port/protocol and whatever readable evidence it
carries, never upgraded into a claim the bytes do not support.
"""

import re
import struct

# status: readable | encrypted | counted
TCP_SERVICES = {
    22: ("SSH/SFTP", "encrypted"), 49: ("TACACS+", "encrypted"),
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
    5672: ("AMQP", "readable"), 6379: ("Redis", "readable"),
    6667: ("IRC", "readable"), 8883: ("MQTTS", "encrypted"),
    9200: ("Elasticsearch", "readable"), 102: ("S7comm", "readable"),
    179: ("BGP", "readable"), 20000: ("DNP3", "readable"),
    27017: ("MongoDB", "readable"),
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
}
IP_PROTOCOLS = {
    1: ("ICMP", "counted"), 47: ("GRE", "counted"),
    50: ("IPsec ESP", "encrypted"), 51: ("IPsec AH", "counted"),
    58: ("ICMPv6", "counted"), 89: ("OSPF", "readable"),
    112: ("VRRP", "readable"), 132: ("SCTP", "counted"),
}
ETHERTYPES = {0x88CC: ("LLDP", "readable"), 0x8809: ("LACP", "counted"),
              0x88E1: ("HomePlug", "counted"), 0x888E: ("802.1X/EAPOL", "readable")}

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
                return f"tunnel VNI {vni}; inner frame counted, not re-narrated"
            return "tunnel traffic"
        if proto == "Geneve":
            if len(data) >= 8:
                vni = int.from_bytes(data[4:7], "big")
                return f"tunnel VNI {vni}; inner frame counted, not re-narrated"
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
        if proto == "SMTP submission":
            first = t.strip().splitlines()[0][:90] if t.strip() else ""
            return first
    except Exception:
        pass
    return f"mentioning {', '.join(s[:3])}" if s else ""


def classify(frame):
    """Return dict(proto, family, status, detail, service_port, client)
    or None when the frame is not a known family."""
    data = frame.payload or b""
    # Signature overrides first: the bytes outrank the port guess.
    if data.startswith(b"PRI * HTTP/2.0"):
        return {"proto": "HTTP/2", "status": "readable",
                "detail": "HTTP/2 client preface; frames follow",
                "service_port": frame.tcp_dport, "client": True}
    if b"Upgrade: websocket" in data or b"Sec-WebSocket-Key" in data:
        return {"proto": "WebSocket", "status": "readable",
                "detail": "HTTP upgrade to WebSocket",
                "service_port": frame.tcp_dport, "client": True}
    if frame.tcp_sport >= 0:
        for port, client in ((frame.tcp_dport, True), (frame.tcp_sport, False)):
            if port in TCP_SERVICES:
                proto, status = TCP_SERVICES[port]
                return {"proto": proto, "status": status,
                        "detail": _detail(proto, data, client),
                        "service_port": port, "client": client}
        # RTP/RTCP have dynamic ports; only claim them by shape on UDP.
        return None
    if frame.udp_sport >= 0:
        for port, client in ((frame.udp_dport, True), (frame.udp_sport, False)):
            if port in UDP_SERVICES:
                proto, status = UDP_SERVICES[port]
                return {"proto": proto, "status": status,
                        "detail": _detail(proto, data, client),
                        "service_port": port, "client": client}
        if len(data) >= 12 and data[0] >> 6 == 2:
            pt = data[1] & 0x7F
            if 72 <= pt <= 76 and data[1] & 0x80:
                return {"proto": "RTCP", "status": "counted",
                        "detail": f"report type {data[1]}",
                        "service_port": frame.udp_dport, "client": True}
            seq = struct.unpack_from(">H", data, 2)[0]
            return {"proto": "RTP", "status": "counted",
                    "detail": f"media payload type {pt} seq {seq}; media counted, not decoded",
                    "service_port": frame.udp_dport, "client": True}
        return None
    proto_num = frame.ip_proto if frame.ip_src else frame.ip6_next
    if proto_num in IP_PROTOCOLS:
        proto, status = IP_PROTOCOLS[proto_num]
        return {"proto": proto, "status": status,
                "detail": _detail(proto, data, True),
                "service_port": proto_num, "client": True}
    if frame.eth_type in ETHERTYPES:
        proto, status = ETHERTYPES[frame.eth_type]
        detail = ""
        if proto == "LLDP":
            strs = _strings(data, limit=4)
            detail = f"neighbour announcement mentioning {', '.join(strs)}" if strs else ""
        return {"proto": proto, "status": status, "detail": detail,
                "service_port": frame.eth_type, "client": True}
    return None
