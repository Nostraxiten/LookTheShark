"""
modules/tls_analysis.py — TLS / Certificates Module.

Detection of obsolete TLS versions, SNI inspection, and JA3 fingerprinting.
"""

import os
import json
import hashlib
from typing import List

from rich.console import Console
from rich.table import Table
from rich import box

from modules import Finding, aggregate_findings, Confidence, safe_get_attr
from ui.theme import module_header, module_footer, severity_style


MODULE_NUM  = 6
MODULE_NAME = "TLS / Certificates"
MODULE_ID   = "tls"


_JA3_DB = {}

def _load_ja3_db():
    global _JA3_DB
    if _JA3_DB: return
    db_path = os.path.join(os.path.dirname(__file__), "..", "data", "ja3_fingerprints.json")
    try:
        with open(db_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            _JA3_DB = data.get("fingerprints", {})
    except Exception:
        pass


def _calc_ja3(pkt) -> str:
    """Calculates or extracts JA3 hash if available from tshark/pyshark."""
    try:
        return pkt.tls.handshake_ja3
    except AttributeError:
        pass
    return ""


def analyze_tls(packets) -> tuple:
    """Analyzes TLS looking for JA3 fingerprints, SNIs, and obsolete versions."""
    _load_ja3_db()
    
    snis = set()
    ja3_hashes = {}  # hash -> {'ip': ip, 'count': int, 'match': str}
    obsolete = []
    
    for pkt in packets:
        if not hasattr(pkt, "tls"):
            continue
            
        # 1. Extract SNI (Server Name Indication)
        try:
            sni = pkt.tls.handshake_extensions_server_name
            if sni and sni not in snis:
                snis.add(sni)
        except AttributeError:
            pass
            
        # 2. JA3 fingerprint
        ja3_hash = _calc_ja3(pkt)
        if ja3_hash:
            src = safe_get_attr(pkt, "ip", "src")
            if ja3_hash not in ja3_hashes:
                match = _JA3_DB.get(ja3_hash, {"client": "Unknown", "risk": "none"})
                ja3_hashes[ja3_hash] = {"ip": src, "count": 0, "match": match}
            ja3_hashes[ja3_hash]["count"] += 1
            
        # 3. Obsolete TLS versions
        try:
            ver_hex = pkt.tls.handshake_version
            if ver_hex in ("0x0300", "0x0301", "0x0302"):
                src = safe_get_attr(pkt, "ip", "src")
                dst = safe_get_attr(pkt, "ip", "dst")
                ver_name = {"0x0300": "SSLv3", "0x0301": "TLS 1.0", "0x0302": "TLS 1.1"}[ver_hex]
                key = (src, dst, ver_name)
                if key not in obsolete:
                    obsolete.append(key)
        except AttributeError:
            pass
            
    return snis, ja3_hashes, obsolete


def run(packets, config: dict, console: Console) -> List[Finding]:
    findings = []
    console.print(module_header(MODULE_NUM, MODULE_NAME))

    snis, ja3_hashes, obsolete = analyze_tls(packets)
    
    console.print(f"  SNIs observed:                  [bold white]{len(snis)}[/]")
    console.print(f"  Obsolete connections detected:  [bold white]{len(obsolete)}[/]")
    console.print()

    # ── SNI List ───────────────────────────────────────
    if snis:
        console.print("  [dim]Top SNI:[/]")
        for sni in list(snis)[:10]:
            console.print(f"    - {sni}")
        console.print()
        
    # ── Obsolete versions ──────────────────────────────
    for src, dst, ver in obsolete:
        findings.append(Finding(
            title=f"Use of obsolete protocol: {ver}",
            description=f"Detected TLS negotiation using {ver}, which is considered insecure.",
            severity="medium",
            confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"{src} -> {dst}",
            pattern="tls_downgrade",
            interpretation=(
                "Downgrade Attack / Insecure TLS Version Negotiation | "
                "Negotiation of legacy SSLv3/TLS 1.0/TLS 1.1 cipher suites vulnerable to POODLE/BEAST | "
                "Legacy embedded devices, unupdated operating systems, or internal compatibility constraints"
            )
        ))
        
    # ── JA3 Fingerprints ───────────────────────────────
    if ja3_hashes:
        console.print("  [bold white]JA3 Fingerprints detected:[/]")
        for h, data in list(ja3_hashes.items())[:10]:
            match = data["match"]
            client = match.get("client", "Unknown")
            risk = match.get("risk", "none")
            
            color = "white"
            if risk == "high": color = "bright_red"
            elif risk == "medium": color = "yellow"
            
            console.print(f"    [dim]{h[:16]}...[/] -> [{color}]{client}[/] [dim]({data['ip']})[/]")
            
            if risk in ("high", "medium"):
                findings.append(Finding(
                    title=f"Suspicious JA3 fingerprint: {client}",
                    description=(
                        f"Detected TLS client matching known pentest frameworks, "
                        f"C2 tooling, or malware ({client}). Review manually."
                    ),
                    severity="high" if risk == "high" else "medium",
                    confidence=Confidence.MEDIUM,
                    module=MODULE_ID,
                    evidence=f"IP: {data['ip']}, JA3: {h}",
                    pattern="unusual_ja3",
                    interpretation=(
                        "Non-Standard / Malicious TLS Client Fingerprint (JA3) | "
                        "JA3 hash matching known penetration testing frameworks, malware C2, or custom automation tooling | "
                        "Custom Python/Go network utilities, automation scrapers, or development testing tools"
                    )
                ))
        console.print()

    # ── Display findings ───────────────────────────────
    if findings:
        findings = aggregate_findings(findings)
        for f in findings:
            console.print(f"  {severity_style(f.severity)}  {f.title}")
            console.print(f"      [dim]{f.description}[/]")
        console.print()
    else:
        console.print("  [bold bright_green][OK][/] [dim]No TLS anomalies (downgrades or suspicious JA3) detected.[/]")
        console.print()

    console.print(module_footer())
    return findings


import hashlib as _hashlib
import re as _re
import struct as _struct
from collections import defaultdict as _defaultdict
from datetime import datetime as _datetime, timezone as _timezone

_GREASE = {0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A,
           0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA,
           0xEAEA, 0xFAFA}


def _u16(data, offset):
    return _struct.unpack_from(">H", data, offset)[0]


def _parse_client_hello(body):
    if len(body) < 34:
        return None
    version = _u16(body, 0)
    offset = 34
    if offset >= len(body):
        return None
    offset += 1 + body[offset]
    if offset + 2 > len(body):
        return None
    cipher_len = _u16(body, offset)
    offset += 2
    ciphers = []
    for pos in range(offset, min(offset + cipher_len, len(body) - 1), 2):
        value = _u16(body, pos)
        if value not in _GREASE:
            ciphers.append(value)
    offset += cipher_len
    if offset >= len(body):
        return None
    offset += 1 + body[offset]
    extensions = []
    groups = []
    point_formats = []
    sni = ""
    alpn = []
    sigalgs = []
    supported_versions = []
    if offset + 2 <= len(body):
        ext_total = _u16(body, offset)
        offset += 2
        end = min(offset + ext_total, len(body))
        while offset + 4 <= end:
            ext_type = _u16(body, offset)
            ext_len = _u16(body, offset + 2)
            ext_body = body[offset + 4:offset + 4 + ext_len]
            if ext_type not in _GREASE:
                extensions.append(ext_type)
            if ext_type == 0 and len(ext_body) >= 5:
                name_len = _u16(ext_body, 3)
                sni = ext_body[5:5 + name_len].decode("latin-1")
            elif ext_type == 10 and len(ext_body) >= 2:
                list_len = _u16(ext_body, 0)
                for pos in range(2, min(2 + list_len,
                                        len(ext_body) - 1), 2):
                    value = _u16(ext_body, pos)
                    if value not in _GREASE:
                        groups.append(value)
            elif ext_type == 11 and ext_body:
                point_formats = list(ext_body[1:1 + ext_body[0]])
            elif ext_type == 16 and len(ext_body) >= 2:
                pos = 2
                while pos < len(ext_body):
                    size = ext_body[pos]
                    alpn.append(ext_body[pos + 1:pos + 1 + size]
                                .decode("latin-1"))
                    pos += 1 + size
            elif ext_type == 13 and len(ext_body) >= 2:
                list_len = _u16(ext_body, 0)
                for pos in range(2, min(2 + list_len,
                                        len(ext_body) - 1), 2):
                    sigalgs.append(_u16(ext_body, pos))
            elif ext_type == 43 and ext_body:
                for pos in range(1, len(ext_body) - 1, 2):
                    value = _u16(ext_body, pos)
                    if value not in _GREASE:
                        supported_versions.append(value)
            offset += 4 + ext_len
    ja3_string = ",".join([
        str(version),
        "-".join(str(c) for c in ciphers),
        "-".join(str(e) for e in extensions),
        "-".join(str(g) for g in groups),
        "-".join(str(p) for p in point_formats)])
    ja3 = _hashlib.md5(ja3_string.encode()).hexdigest()
    tls_version = "13" if 0x0304 in supported_versions else \
        "12" if version == 0x0303 else "11" if version == 0x0302 else \
        "10" if version == 0x0301 else "s3" if version == 0x0300 \
        else "00"
    alpn_code = "00"
    if alpn and alpn[0]:
        first = alpn[0]
        alpn_code = first[0] + first[-1] if len(first) > 1 else \
            first + first
    ja4_a = (f"t{tls_version}{'d' if sni else 'i'}"
             f"{min(len(ciphers), 99):02d}"
             f"{min(len(extensions), 99):02d}{alpn_code}")
    cipher_hash = _hashlib.sha256(
        ",".join(f"{c:04x}" for c in sorted(ciphers)).encode()
    ).hexdigest()[:12]
    ext_for_hash = sorted(e for e in extensions if e not in (0, 16))
    ext_string = ",".join(f"{e:04x}" for e in ext_for_hash)
    if sigalgs:
        ext_string += "_" + ",".join(f"{s:04x}" for s in sigalgs)
    ext_hash = _hashlib.sha256(ext_string.encode()).hexdigest()[:12]
    ja4 = f"{ja4_a}_{cipher_hash}_{ext_hash}"
    return {"version": version, "ciphers": ciphers,
            "extensions": extensions, "sni": sni, "alpn": alpn,
            "ja3": ja3, "ja3_string": ja3_string, "ja4": ja4}


def _parse_server_hello(body):
    if len(body) < 38:
        return None
    version = _u16(body, 0)
    offset = 34
    if offset >= len(body):
        return None
    offset += 1 + body[offset]
    if offset + 3 > len(body):
        return None
    cipher = _u16(body, offset)
    offset += 3
    extensions = []
    supported = None
    if offset + 2 <= len(body):
        ext_total = _u16(body, offset)
        offset += 2
        end = min(offset + ext_total, len(body))
        while offset + 4 <= end:
            ext_type = _u16(body, offset)
            ext_len = _u16(body, offset + 2)
            if ext_type not in _GREASE:
                extensions.append(ext_type)
            if ext_type == 43 and ext_len >= 2:
                supported = _u16(body, offset + 4)
            offset += 4 + ext_len
    ja3s_string = ",".join([str(version), str(cipher),
                            "-".join(str(e) for e in extensions)])
    return {"version": supported or version, "cipher": cipher,
            "extensions": extensions,
            "ja3s": _hashlib.md5(ja3s_string.encode()).hexdigest(),
            "ja3s_string": ja3s_string}


def _der_read(data, offset):
    if offset + 2 > len(data):
        return None
    tag = data[offset]
    length = data[offset + 1]
    header = 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or offset + 2 + count > len(data):
            return None
        length = int.from_bytes(data[offset + 2:offset + 2 + count],
                                "big")
        header = 2 + count
    start = offset + header
    end = start + length
    if end > len(data):
        return None
    return tag, start, end


def _der_children(data, start, end):
    children = []
    offset = start
    while offset < end:
        item = _der_read(data, offset)
        if item is None:
            break
        children.append((item[0], item[1], item[2], offset))
        offset = item[2]
    return children


def _parse_name(data, start, end):
    cn = ""
    for tag, body_start, body_end, _ in _der_children(data, start, end):
        for _tag2, set_start, set_end, _off in _der_children(
                data, body_start, body_end):
            parts = _der_children(data, set_start, set_end)
            if len(parts) >= 2:
                oid = data[parts[0][1]:parts[0][2]]
                if oid == bytes([0x55, 0x04, 0x03]):
                    cn = data[parts[1][1]:parts[1][2]].decode(
                        "utf-8", "replace")
    return cn


def _parse_time_value(raw):
    text = raw.decode("latin-1").strip()
    try:
        if len(text) >= 13 and text[12] in "Z+-":
            year = int(text[0:2])
            year += 2000 if year < 50 else 1900
            return _datetime(year, int(text[2:4]), int(text[4:6]),
                             int(text[6:8]), int(text[8:10]),
                             int(text[10:12]),
                             tzinfo=_timezone.utc).timestamp()
        return _datetime(int(text[0:4]), int(text[4:6]),
                         int(text[6:8]), int(text[8:10]),
                         int(text[10:12]), int(text[12:14]),
                         tzinfo=_timezone.utc).timestamp()
    except Exception:
        return None


def parse_certificate(der):
    result = {"cn": "", "issuer_cn": "", "not_before": None,
              "not_after": None, "sans": []}
    outer = _der_read(der, 0)
    if outer is None:
        return result
    children = _der_children(der, outer[1], outer[2])
    if not children:
        return result
    tbs = children[0]
    fields = _der_children(der, tbs[1], tbs[2])
    index = 0
    if fields and fields[0][0] == 0xA0:
        index = 1
    if len(fields) < index + 6:
        return result
    issuer = fields[index + 2]
    validity = fields[index + 3]
    subject = fields[index + 4]
    result["issuer_cn"] = _parse_name(der, issuer[1], issuer[2])
    result["cn"] = _parse_name(der, subject[1], subject[2])
    times = _der_children(der, validity[1], validity[2])
    if len(times) >= 2:
        result["not_before"] = _parse_time_value(
            der[times[0][1]:times[0][2]])
        result["not_after"] = _parse_time_value(
            der[times[1][1]:times[1][2]])
    for tag, start, end, _off in fields:
        if tag != 0xA3:
            continue
        for _t, ext_start, ext_end, _o in _der_children(der, start, end):
            for _t2, item_start, item_end, _o2 in _der_children(
                    der, ext_start, ext_end):
                parts = _der_children(der, item_start, item_end)
                if len(parts) >= 2 and \
                        der[parts[0][1]:parts[0][2]] == \
                        bytes([0x55, 0x1D, 0x11]):
                    value = der[parts[-1][1]:parts[-1][2]]
                    seq = _der_read(value, 0)
                    if seq:
                        for name_tag, ns, ne, _no in _der_children(
                                value, seq[1], seq[2]):
                            if name_tag == 0x82:
                                result["sans"].append(
                                    value[ns:ne].decode("latin-1"))
    return result


def _tls_records(stream):
    offset = 0
    while offset + 5 <= len(stream):
        record_type = stream[offset]
        version = _u16(stream, offset + 1)
        length = _u16(stream, offset + 3)
        if record_type not in (20, 21, 22, 23) or \
                not 0x0300 <= version <= 0x0304 or length > 18432:
            offset += 1
            continue
        body = stream[offset + 5:offset + 5 + length]
        if len(body) < length:
            break
        yield record_type, body
        offset += 5 + length


def _handshakes(stream):
    pending = b""
    for record_type, body in _tls_records(stream):
        if record_type != 22:
            continue
        pending += body
        while len(pending) >= 4:
            msg_type = pending[0]
            length = int.from_bytes(pending[1:4], "big")
            if len(pending) < 4 + length:
                break
            yield msg_type, pending[4:4 + length]
            pending = pending[4 + length:]


def analyze_frames_tls(frames):
    _load_ja3_db()
    streams = _defaultdict(list)
    for frame in frames:
        src = frame.ip_src or frame.ip6_src
        dst = frame.ip_dst or frame.ip6_dst
        if not src or not dst or frame.tcp_sport < 0 or not frame.payload:
            continue
        if frame.payload[0] not in (20, 21, 22, 23):
            continue
        streams[(src, frame.tcp_sport, dst, frame.tcp_dport)].append(
            (frame.time, frame.tcp_seq, frame.payload))
    clients = []
    servers = []
    certificates = []
    for (src, sport, dst, dport), chunks in streams.items():
        chunks.sort(key=lambda chunk: chunk[1])
        stream = b""
        next_seq = None
        for _when, seq, payload in chunks:
            if next_seq is None:
                stream += payload
                next_seq = seq + len(payload)
            elif seq >= next_seq:
                stream += payload
                next_seq = seq + len(payload)
            elif seq + len(payload) > next_seq:
                stream += payload[next_seq - seq:]
                next_seq = seq + len(payload)
        when = chunks[0][0]
        tls_start = stream.find(b"\x16\x03")
        hs_stream = bytes(stream[tls_start:]) if tls_start != -1 else bytes(stream)
        for msg_type, body in _handshakes(hs_stream):
            if msg_type == 1:
                parsed = _parse_client_hello(body)
                if parsed:
                    parsed.update({"src": src, "dst": dst,
                                   "port": dport, "when": when})
                    clients.append(parsed)
            elif msg_type == 2:
                parsed = _parse_server_hello(body)
                if parsed:
                    parsed.update({"src": src, "dst": dst,
                                   "port": sport, "when": when})
                    servers.append(parsed)
            elif msg_type == 11:
                offset = 0
                if len(body) > 4 and not (
                        int.from_bytes(body[0:3], "big") == len(body) - 3):
                    offset = 1 + body[0]
                if offset + 3 <= len(body):
                    total = int.from_bytes(body[offset:offset + 3],
                                           "big")
                    pos = offset + 3
                    end = min(pos + total, len(body))
                    while pos + 3 <= end:
                        size = int.from_bytes(body[pos:pos + 3], "big")
                        der = body[pos + 3:pos + 3 + size]
                        if len(der) == size and size > 0:
                            cert = parse_certificate(der)
                            cert.update({"src": src, "dst": dst,
                                         "port": sport, "when": when})
                            certificates.append(cert)
                            break
                            if offset == 1:
                                pos += 3 + size + 2
                                continue
                        pos += 3 + size
    return {"clients": clients, "servers": servers,
            "certificates": certificates}


_OBSOLETE_TLS_VERSIONS = {0x0300: "SSLv3", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1"}
_WEAK_TLS_CIPHERS = {
    0x0000: ("TLS_NULL_WITH_NULL_NULL", "high", "No encryption (NULL)"),
    0x0001: ("TLS_RSA_WITH_NULL_MD5", "high", "No encryption (NULL) + MD5"),
    0x0002: ("TLS_RSA_WITH_NULL_SHA", "high", "No encryption (NULL)"),
    0x0003: ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", "high", "EXPORT 40-bit RC4"),
    0x0004: ("TLS_RSA_WITH_RC4_128_MD5", "high", "Broken RC4 + MD5"),
    0x0005: ("TLS_RSA_WITH_RC4_128_SHA", "high", "Broken RC4"),
    0x0009: ("TLS_RSA_WITH_DES_CBC_SHA", "high", "Broken 56-bit DES"),
    0x000A: ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "medium", "Legacy 3DES (Sweet32) + non-PFS RSA"),
    0x002F: ("TLS_RSA_WITH_AES_128_CBC_SHA", "low", "Non-PFS RSA key exchange + CBC-SHA1"),
    0x0035: ("TLS_RSA_WITH_AES_256_CBC_SHA", "low", "Non-PFS RSA key exchange + CBC-SHA1"),
    0x003C: ("TLS_RSA_WITH_AES_128_CBC_SHA256", "low", "Non-PFS RSA key exchange"),
    0x009C: ("TLS_RSA_WITH_AES_128_GCM_SHA256", "low", "Non-PFS RSA key exchange"),
    0x009D: ("TLS_RSA_WITH_AES_256_GCM_SHA384", "low", "Non-PFS RSA key exchange"),
    0xC011: ("TLS_ECDHE_RSA_WITH_RC4_128_SHA", "high", "Broken RC4"),
    0xC012: ("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "medium", "Legacy 3DES (Sweet32)"),
}


def _audit_ssh_frames(frames):
    findings = []
    seen = set()
    for f in frames:
        if f.tcp_sport < 0 or not f.payload:
            continue
        p = f.payload
        src = f.ip_src or f.ip6_src or ""
        dst = f.ip_dst or f.ip6_dst or ""
        if p.startswith(b"SSH-1.") and (src, dst, "ssh1") not in seen:
            seen.add((src, dst, "ssh1"))
            findings.append(Finding(
                title=f"Obsolete SSH-1.x protocol: {src} -> {dst}",
                description=f"SSH-1.x banner ({p.splitlines()[0][:40].decode('utf-8', 'replace')}) has known cryptographic breaks.",
                severity="high", confidence=Confidence.HIGH, module=MODULE_ID,
                evidence=f"{src} -> {dst} SSH-1.x",
                pattern="ssh_obsolete_version",
            ))
        # SSH binary packet: uint32 pkt_len, byte pad_len, byte msg_type (20 = KEXINIT)
        if len(p) > 26 and p[5] == 20 and (22 in (f.tcp_sport, f.tcp_dport) or p[6:22]):
            pkt_len = int.from_bytes(p[:4], "big")
            if 20 < pkt_len <= len(p) and p[5] == 20:
                pos = 22
                lists = []
                for _ in range(10):
                    if pos + 4 > len(p):
                        break
                    nl = int.from_bytes(p[pos:pos + 4], "big")
                    pos += 4
                    if pos + nl > len(p):
                        break
                    lists.append(p[pos:pos + nl].decode("ascii", "replace"))
                    pos += nl
                if len(lists) >= 7:
                    weak = []
                    for alg in lists[0].split(","):
                        if "group1-sha1" in alg or "sha1" in alg and "ecdh" not in alg:
                            weak.append(f"kex:{alg}")
                    for alg in lists[2].split(","):
                        if "arcfour" in alg or "3des" in alg or alg.endswith("-cbc"):
                            weak.append(f"enc:{alg}")
                    for alg in lists[4].split(","):
                        if "hmac-md5" in alg or alg == "hmac-sha1":
                            weak.append(f"mac:{alg}")
                    if weak and (src, dst, "kex") not in seen:
                        seen.add((src, dst, "kex"))
                        findings.append(Finding(
                            title=f"Weak SSH algorithms offered: {src} -> {dst}",
                            description=f"SSH_MSG_KEXINIT includes weak/legacy algorithms: {', '.join(weak[:8])}.",
                            severity="medium", confidence=Confidence.HIGH, module=MODULE_ID,
                            evidence=f"{src} -> {dst} ({', '.join(weak[:4])})",
                            pattern="ssh_weak_crypto",
                        ))
    return findings


def tls_findings(frames):
    data = analyze_frames_tls(frames)
    findings = []
    sni_by_server = _defaultdict(set)
    seen_obsolete = set()
    for srv in data["servers"]:
        ver = srv["version"]
        if ver in _OBSOLETE_TLS_VERSIONS:
            vname = _OBSOLETE_TLS_VERSIONS[ver]
            key = (srv["src"], srv["dst"], srv["port"], vname)
            if key not in seen_obsolete:
                seen_obsolete.add(key)
                findings.append(Finding(
                    title=f"Obsolete TLS version negotiated ({vname}): {srv['src']}:{srv['port']}",
                    description=f"Server {srv['src']}:{srv['port']} negotiated {vname} with {srv['dst']}.",
                    severity="medium", confidence=Confidence.HIGH, module=MODULE_ID,
                    evidence=f"{srv['src']}:{srv['port']} -> {srv['dst']} {vname}",
                    pattern="tls_downgrade",
                ))
        c_info = _WEAK_TLS_CIPHERS.get(srv["cipher"])
        if c_info:
            cname, sev, reason = c_info
            key = (srv["src"], srv["dst"], srv["port"], cname)
            if key not in seen_obsolete:
                seen_obsolete.add(key)
                findings.append(Finding(
                    title=f"Weak/non-PFS TLS cipher negotiated ({cname}): {srv['src']}:{srv['port']}",
                    description=f"Server {srv['src']}:{srv['port']} selected {cname} ({reason}).",
                    severity=sev, confidence=Confidence.HIGH, module=MODULE_ID,
                    evidence=f"{srv['src']}:{srv['port']} -> {srv['dst']} {cname}",
                    pattern="tls_weak_cipher",
                ))
    findings.extend(_audit_ssh_frames(frames))
    for client in data["clients"]:
        if client["sni"]:
            sni_by_server[(client["dst"], client["port"])].add(
                client["sni"])
        match = _JA3_DB.get(client["ja3"], {})
        risk = match.get("risk", "none")
        if risk in ("high", "medium"):
            findings.append(Finding(
                title=f"Suspicious JA3 fingerprint: "
                      f"{match.get('client', 'Unknown')}",
                description=(
                    f"Native JA3 {client['ja3']} and JA4 {client['ja4']} "
                    f"from {client['src']} to {client['dst']}:"
                    f"{client['port']} match known tooling "
                    f"({match.get('client', 'Unknown')}). Fingerprints "
                    "identify the TLS stack, not intent; custom "
                    "automation can share them."),
                severity="high" if risk == "high" else "medium",
                confidence=Confidence.MEDIUM, module=MODULE_ID,
                evidence=f"{client['src']} -> {client['dst']}:"
                         f"{client['port']} JA3 {client['ja3']} "
                         f"JA4 {client['ja4']}",
                pattern="unusual_ja3",
                interpretation=(
                    "Non-Standard TLS Client Fingerprint | JA3/JA4 "
                    "matching known C2 or pentest tooling | custom "
                    "automation, scrapers")))
    cert_names_by_server = _defaultdict(set)
    for cert in data["certificates"]:
        if cert["cn"]:
            cert_names_by_server[(cert["src"], cert["port"])].add(
                cert["cn"])
    seen_certs = set()
    for cert in data["certificates"]:
        issues = []
        if cert["cn"] and cert["cn"] == cert["issuer_cn"]:
            issues.append("self-signed")
        if cert["when"] > 946684800:
            if cert["not_after"] and cert["when"] > cert["not_after"]:
                issues.append("expired at capture time")
            if cert["not_before"] and cert["when"] < cert["not_before"]:
                issues.append("not yet valid at capture time")
        snis = sni_by_server.get((cert["src"], cert["port"]), set())
        names = [name.lower() for name in cert["sans"]
                 if all(32 <= ord(ch) < 127 for ch in name)] or \
            ([cert["cn"].lower()] if cert["cn"] else [])
        if len(names) < 20 and len(snis) == 1 and \
                len(cert_names_by_server.get(
                (cert["src"], cert["port"]), set())) == 1 and \
                names and not any(
                sni.lower() == name or
                (name.startswith("*.") and
                 sni.lower().endswith(name[1:]) and
                 sni.lower().count(".") == name.count("."))
                for sni in snis for name in names):
            issues.append(
                f"name mismatch with SNI {sorted(snis)[0]}")
        if len(issues) == 1 and "mismatch" in issues[0]:
            issues = []
        cert_key = (cert["src"], cert["cn"], tuple(issues))
        if cert_key in seen_certs:
            continue
        seen_certs.add(cert_key)
        if issues:
            findings.append(Finding(
                title=f"TLS certificate problem from {cert['src']}: "
                      f"{', '.join(issues)}",
                description=(
                    f"Certificate for {cert['cn'] or 'unknown CN'} "
                    f"(issuer {cert['issuer_cn'] or 'unknown'}, SAN "
                    f"{', '.join(cert['sans']) or 'none'}) presented "
                    f"by {cert['src']}:{cert['port']} is "
                    f"{', '.join(issues)}. Malware C2 and intercepting "
                    "proxies often present such certificates; internal "
                    "services with private PKI are the legitimate "
                    "alternative."),
                severity="high" if "expired at capture time" in issues
                or any("mismatch" in issue for issue in issues)
                else "medium",
                confidence=Confidence.MEDIUM, module=MODULE_ID,
                evidence=f"{cert['src']}:{cert['port']} CN "
                         f"{cert['cn']} issuer {cert['issuer_cn']}",
                pattern="tls_certificate",
                interpretation=(
                    "Suspicious TLS Certificate | self-signed, expired "
                    "or mismatched certificate | private PKI, internal "
                    "service, TLS inspection")))
    return findings, data
