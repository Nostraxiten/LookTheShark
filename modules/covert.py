"""
modules/covert.py — Generic covert-channel hunt.

Looks for the shapes covert channels take, without hardcoding any
capture: constant identifiers sitting among random-looking bytes,
rare/experimental options, orderable fragments, and XOR keys hiding
in anomalous places. XOR decryption happens only when the key itself
appears in the capture, with the key's evidence cited; encrypted
payloads with no key in the capture are counted as encrypted without
a key, never invented. Every claim carries evidence and honest
confidence: a decrypted readable sentence is strong, a constant
identifier is only a shape worth a human look.
"""

import math
import re
import struct
from collections import Counter, defaultdict

_FLAG_RE = re.compile(rb"[A-Za-z][A-Za-z0-9_]{1,30}\{[A-Za-z0-9_.\-!]{3,120}\}")
_KEY_LABEL_RE = re.compile(
    rb"(?i)(?:xor[-_ ]?key|key|clave|password|passwd|secret)\s*[:=]\s*"
    rb"([!-~]{2,32})")
_TOKEN_RE = re.compile(rb"[A-Za-z0-9_\-]{4,32}")
_COMMON_TOKENS = {
    b"http", b"https", b"host", b"user", b"agent", b"content", b"type",
    b"length", b"server", b"client", b"example", b"windows", b"linux",
    b"mozilla", b"accept", b"connection", b"keep", b"alive", b"data",
    b"true", b"false", b"null", b"index", b"html", b"text",
    b"krbtgt", b"kerberos", b"realm", b"principal", b"ticket",
    b"application", b"image", b"audio", b"video", b"multipart",
    b"charset", b"boundary", b"cache", b"control", b"cookie",
    b"session", b"request", b"response", b"message", b"protocol",
}
# Rare/experimental option identifiers worth naming wherever they sit.
_RARE_TCP_OPTIONS = {8: "TCP timestamps (normal)", 34: "TCP Fast Open",
                     254: "TCP experimental option 254",
                     253: "TCP experimental option 253"}
_RARE_DHCP_OPTIONS = {224: "private/experimental DHCP option",
                      225: "private/experimental DHCP option",
                      254: "private/experimental DHCP option"}


def _entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _printable_ratio(data):
    if not data:
        return 0.0
    return sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13)) / len(data)


def _proto_key(fr):
    if fr.tcp_sport >= 0:
        ports = (fr.tcp_sport, fr.tcp_dport)
        low = min(ports)
        known = [p for p in ports if p in _KNOWN_SERVICE_PORTS]
        if known:
            return f"TCP/{known[0]}"
        return f"TCP/{low}" if low <= 1024 else \
            f"TCP/{min(ports)}-{max(ports)}"
    if fr.udp_sport >= 0:
        ports = (fr.udp_sport, fr.udp_dport)
        low = min(ports)
        known = [p for p in ports if p in _KNOWN_SERVICE_PORTS]
        if known:
            return f"UDP/{known[0]}"
        return f"UDP/{low}" if low <= 1024 else \
            f"UDP/{min(ports)}-{max(ports)}"
    if fr.ip6_src:
        return f"IPv6 next-header {fr.ip6_next}"
    if fr.ip_src:
        return f"IP protocol {fr.ip_proto}"
    return f"ethertype 0x{fr.eth_type:04x}"


def _xor(data, key):
    if not data or not key:
        return bytes(data)
    if len(key) == 1:
        return data.translate(bytes(value ^ key[0] for value in range(256)))
    repeats = (len(data) + len(key) - 1) // len(key)
    stream = (key * repeats)[:len(data)]
    return (int.from_bytes(data, "big")
            ^ int.from_bytes(stream, "big")).to_bytes(len(data), "big")


def _plaintext_score(data):
    """0..1: how much this looks like readable human text."""
    if len(data) < 8:
        return 0.0
    ratio = _printable_ratio(data)
    if _FLAG_RE.search(data) and ratio >= 0.75:
        return 1.4
    if ratio < 0.85:
        return ratio * 0.5
    text = data.decode("utf-8", "replace")
    score = ratio
    if " " in text:
        score += 0.15
    if _FLAG_RE.search(data):
        score += 0.5
    words = re.findall(r"[A-Za-z]{3,}", text)
    if len(words) >= 3 and ratio >= 0.9:
        score += 0.15
    return min(score, 1.5)



def _readable_text(data):
    """Return decoded text when data is convincingly readable, else ''."""
    if not data or len(data) < 8:
        return ""
    if _plaintext_score(data) >= 1.0 and _printable_ratio(data) >= 0.85:
        text = data.decode("utf-8", "replace").strip()
        # Real-stack gibberish (TTL bytes spelling k/l/m/n...) is
        # printable without being text: no spaces, almost no vowels
        # and a tiny alphabet over a long run is not readable.
        letters = [c for c in text if c.isalpha()]
        vowels = sum(1 for c in letters if c.lower() in "aeiou")
        flag = _FLAG_RE.search(data)
        plausible = flag and _plausible_flag(
            flag.group(0).decode("utf-8", "replace"))
        if not plausible and " " not in text and letters and \
                vowels / len(letters) < 0.15:
            return ""
        if not plausible and len(letters) < 0.5 * len(text):
            return ""
        if not plausible and len(text) >= 24 and \
                len(set(text)) <= 4:
            return ""
        return text
    return ""


_HEX_TOKEN_RE = re.compile(rb"[0-9a-fA-F]{24,512}")
_DECOY_WORDS = ("nope", "fake", "decoy", "not_the", "not-the", "try_again",
                "good_try", "go0dtry", "nice_try", "placeholder",
                "example", "sample", "dummy", "wrong")


def _plausible_flag(text):
    """Complete flag with a plausible body, or False.

    XOR with a wrong key produces flag-shaped gibberish by chance
    (wz{wpr}, c6{PT2}, Utcp_tsaMgweIc{iEomAkCQ} in a real capture),
    so a decrypted candidate must look like a flag a human planted:
    a sane prefix (not mixed-case noise) and a body that is long
    hex, word-like with separators, or otherwise structured.
    """
    m = re.fullmatch(r"([A-Za-z][A-Za-z0-9_]{1,30})\{([A-Za-z0-9_.\-!]{3,120})\}",
                     text.strip())
    if not m:
        return False
    prefix, body = m.group(1), m.group(2)
    # Random mixed case (upper after lower) is gibberish, not a name.
    if re.search(r"[a-z][A-Z]", prefix):
        return False
    if len(body) < 8:
        return False
    if re.fullmatch(r"[0-9a-fA-F]{16,}", body):
        return True
    if "_" in body or "-" in body:
        return True
    # Structured token: digits plus letters, not pure random case.
    if any(c.isdigit() for c in body) and \
            not re.search(r"[a-z][A-Z]|[A-Z][a-z][A-Z]", body):
        return True
    return False


# Known discovery/service ports above 1024: their constant tokens
# (mDNS, SSDP, Spotify Connect...) are protocol, not covert keys.
_KNOWN_SERVICE_PORTS = {1900, 3702, 5353, 5355, 57621, 1194, 4500,
                        51820, 3389, 3306, 5432, 6379, 27017, 11211,
                        3478, 5349,  # STUN/TURN: tailnode is protocol
                        1812, 1813, 161, 162, 389, 445, 5060, 6667,
                        1434, 9200, 631, 554, 102, 50051, 4840, 5672,
                        20000, 2049, 1883, 8883, 4433}


def _is_standard_router_alert(fr, value, raw=None):
    """IPv4 option 148 is Router Alert (RFC 2113), mandatory on IGMP
    reports to a multicast group with value 0/1/2. That is the
    protocol working, not a rare/experimental covert carrier."""
    if value != 148:
        return False
    if raw is not None and raw not in (b"\x00\x00", b"\x00\x01",
                                       b"\x00\x02"):
        return False
    dst = fr.ip_dst or ""
    return fr.ip_proto == 2 or dst.startswith("224.") or raw is not None


def _flag_assessment(text):
    """(is_decoy, reasons) for a flag-shaped candidate."""
    m = re.search(r"\{([^}]*)\}?", text)
    body = (m.group(1) if m else text).lower()
    reasons = []
    if body and len(set(body.replace("_", "").replace("-", ""))) <= 2:
        reasons.append("the body is one repeated character, like a "
                       "placeholder")
    hits = [w for w in _DECOY_WORDS if w in body]
    if hits:
        reasons.append("the wording itself says so "
                       f"({', '.join(hits)})")
    if not text.rstrip().endswith("}"):
        reasons.append("it is incomplete (no closing brace in the "
                       "capture)")
    return bool(reasons), reasons


def _flag_context(text, hidden_channel=False):
    """Context note for a flag-shaped candidate. Every candidate is
    shown; this only weighs how much it looks like a decoy/placeholder
    versus a real hidden payload, with the reasons stated."""
    is_decoy, reasons = _flag_assessment(text)
    if is_decoy:
        return (" Decoy/placeholder context: " + "; ".join(reasons) +
                ". Shown anyway; a decoy is still evidence of the "
                "channel that carried it.")
    if hidden_channel:
        return (" No decoy wording and it arrived through a hidden "
                "channel, which makes it the stronger candidate.")
    return ""


def _hex_decoded_text(token):
    """Decode a hex token when the result is flag-shaped or readable.
    Returns (text, is_flag) or ('', False)."""
    token = token.strip()
    if len(token) < 24 or len(token) % 2:
        return "", False
    try:
        decoded = bytes.fromhex(token.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        return "", False
    if _FLAG_RE.search(decoded) or \
            re.search(rb"[A-Za-z][A-Za-z0-9_]{1,30}\{", decoded):
        return decoded.decode("utf-8", "replace").strip(), True
    text = _readable_text(decoded)
    if text and len(text) >= 12:
        return text, False
    return "", False


def _bits_to_bytes(bits):
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | (bit & 1)
        out.append(byte)
    return bytes(out)


def _field_decodings(values):
    """Ways a numeric header field can carry bytes: low/high byte
    verbatim, and one bit per packet (LSB)."""
    yield "low byte", bytes(v & 0xFF for v in values)
    yield "high byte", bytes((v >> 8) & 0xFF for v in values)
    yield "LSB bits", _bits_to_bytes([v & 1 for v in values])
    yield "LSB bits inverted", _bits_to_bytes([1 - (v & 1) for v in values])


def _header_channels(frames, findings, key_candidates, extra_ciphertexts):
    """Channels that hide in headers and fields, not payloads:
    rare-option content, ARP fields, DNS label reassembly, ICMP
    constant-ID fragments, IP ID / TTL / TCP window / timing."""
    # Rare-option content: named, read, and offered as XOR key.
    option_groups = {}
    for fr in frames:
        for kind, value, raw in getattr(fr, "option_values", ()) or ():
            entry = option_groups.setdefault((kind, value), [])
            if len(entry) < 64:
                entry.append((raw, fr))
    for (kind, value), entries in sorted(option_groups.items()):
        if kind == "ipv4opt" and all(
                _is_standard_router_alert(fr, value, raw)
                for raw, fr in entries):
            continue
        contents = []
        for raw, _fr in entries:
            if raw and raw not in contents:
                contents.append(raw)
        if not contents:
            continue
        fr = entries[0][1]
        proto = _proto_key(fr)
        src, dst = fr.ip_src or fr.ip6_src, fr.ip_dst or fr.ip6_dst
        joined = b"".join(contents)
        text = _readable_text(joined)
        snippet = joined[:48].decode("utf-8", "replace") \
            if _printable_ratio(joined[:48]) >= 0.8 else joined[:24].hex()
        findings.append({
            "kind": "rare_option_content",
            "title": (f"Rare {kind} option {value} content read: "
                      f"{snippet!r} in {proto}"),
            "detail": (f"{len(entries)} packet(s) carry {kind} option "
                       f"{value} with {len(joined)} distinct content "
                       f"byte(s): {snippet!r}. Option content is a "
                       "classic place to hide a key or a fragment; it "
                       "can also be a vendor extension. The bytes are "
                       "shown verbatim, their meaning is not invented."
                       + (f" Readable text: \"{text[:200]}\"." if text else "")),
            "evidence": f"{src} -> {dst} via {proto} option {kind}/{value}",
            "confidence": "medium" if text else "low",
            "proto": proto, "src": src, "dst": dst, "when": fr.time,
            "decrypted": text})
        for raw in contents:
            if 2 <= len(raw) <= 32:
                key_candidates.append(
                    (raw, f"content of rare {kind} option {value} in {proto}",
                     proto, src, dst, fr.time))
            for m in _TOKEN_RE.finditer(raw):
                token = m.group(0)
                if 4 <= len(token) <= 32:
                    key_candidates.append(
                        (token,
                         f"token inside rare {kind} option {value} in {proto}",
                         proto, src, dst, fr.time))
                    # A hex-looking token may be the key encoded.
                    if len(token) % 2 == 0 and \
                            re.fullmatch(rb"[0-9a-fA-F]+", token):
                        try:
                            key_candidates.append(
                                (bytes.fromhex(token.decode()),
                                 f"hex-decoded token inside rare {kind} "
                                 f"option {value} in {proto}",
                                 proto, src, dst, fr.time))
                        except ValueError:
                            pass
        if len(joined) >= 16 and not text:
            extra_ciphertexts.append((proto, joined, fr))

    # ARP fields as a channel.
    arp_by_sender = defaultdict(list)
    for fr in frames:
        if fr.arp_op >= 0:
            arp_by_sender[fr.eth_src or fr.arp_hwsrc].append(fr)
    for sender, group in arp_by_sender.items():
        anomalous = []
        for fr in group:
            reasons = []
            if fr.eth_src and fr.arp_hwsrc and \
                    fr.arp_hwsrc.lower() != fr.eth_src.lower():
                reasons.append("sender hardware address differs from "
                               "Ethernet source")
            if fr.arp_op == 1 and fr.arp_hwdst not in (
                    "", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                reasons.append("request carries a filled target "
                               "hardware address")
            if fr.arp_op == 2 and fr.eth_dst and fr.arp_hwdst and \
                    fr.arp_hwdst.lower() != fr.eth_dst.lower():
                reasons.append("reply target hardware address differs "
                               "from Ethernet destination")
            for label, addr in (("sender", fr.arp_psrc),
                                ("target", fr.arp_pdst)):
                if addr:
                    first = int(addr.split(".")[0])
                    if first >= 224 or addr == "255.255.255.255":
                        reasons.append(f"{label} protocol address {addr} "
                                       "is multicast/reserved")
            padding = fr.payload or b""
            if padding and any(padding):
                reasons.append("non-zero trailing padding after the "
                               "28-byte ARP body")
            if reasons:
                anomalous.append((fr, reasons))
        if len(anomalous) < 3:
            continue
        channel = bytearray()
        for fr, _reasons in anomalous[:512]:
            if fr.payload and any(fr.payload):
                channel += fr.payload.rstrip(b"\x00")
            elif fr.arp_hwdst:
                try:
                    channel += bytes(int(x, 16)
                                     for x in fr.arp_hwdst.split(":"))
                except ValueError:
                    pass
        fr, _reasons = anomalous[0]
        text = _readable_text(bytes(channel))
        # Anomalous ARP fields alone are usually the ARP spoofing
        # itself (already reported as an attack), proxy ARP or a
        # broken stack. They are a covert-channel claim only when
        # the field bytes actually read as text; otherwise the bytes
        # are still offered silently as a possible ciphertext below.
        if not text:
            if len(channel) >= 16:
                extra_ciphertexts.append(("ARP", bytes(channel), fr))
            continue
        all_reasons = sorted({r for _f, rs in anomalous for r in rs})
        findings.append({
            "kind": "arp_field_channel",
            "title": (f"Anomalous ARP fields from {sender}: "
                      f"{len(anomalous)} packet(s)"),
            "detail": (f"{len(anomalous)} ARP packet(s) from {sender} "
                       f"carry field anomalies "
                       f"({'; '.join(all_reasons[:3])}). "
                       "ARP address/padding fields are a known covert "
                       "carrier; proxy ARP, clustering and broken "
                       "stacks are the legitimate alternatives."
                       + (f" Field bytes read as: \"{text[:200]}\"."
                          if text else "")),
            "evidence": (f"{sender} ARP x{len(anomalous)} "
                         f"e.g. {fr.arp_psrc} -> {fr.arp_pdst}"),
            "confidence": "medium" if text else "low",
            "proto": "ARP", "src": fr.arp_psrc, "dst": fr.arp_pdst,
            "when": fr.time, "decrypted": text})
        if len(channel) >= 16 and not text:
            extra_ciphertexts.append(("ARP", bytes(channel), fr))

    # DNS label reassembly across identities.
    import base64 as _b64
    dns_by_parent = defaultdict(list)
    for fr in frames:
        qname = getattr(fr, "dns_qname", "") or ""
        labels = qname.split(".")
        if fr.udp_dport == 53 and len(labels) >= 3 and len(labels[0]) >= 8:
            dns_by_parent[".".join(labels[-2:])].append((labels[0], fr))
    for parent, entries in dns_by_parent.items():
        if len(entries) < 4:
            continue
        labels = [label for label, _fr in entries[:2000]]
        fr = entries[0][1]
        decodings = {}
        joined = "".join(labels)
        if re.fullmatch(r"[0-9a-fA-F]+", joined) and len(joined) % 2 == 0:
            try:
                decodings["hexadecimal"] = bytes.fromhex(joined[:16384])
            except ValueError:
                pass
        upper = joined.upper().rstrip("=")
        if re.fullmatch(r"[A-Z2-7]+", upper):
            try:
                decodings["base32"] = _b64.b32decode(
                    upper + "=" * (-len(upper) % 8))
            except Exception:
                pass
        if re.fullmatch(r"[A-Za-z0-9_\-]+", joined):
            try:
                decodings["base64url"] = _b64.urlsafe_b64decode(
                    joined + "=" * (-len(joined) % 4))
            except Exception:
                pass
        for encoding, decoded in decodings.items():
            text = _readable_text(decoded)
            if text:
                findings.append({
                    "kind": "dns_reassembled",
                    "title": (f"DNS labels under {parent} reassemble "
                              f"({encoding}) into readable text"),
                    "detail": (f"{len(labels)} encoded labels under "
                               f"{parent}, concatenated in capture "
                               f"order across identities and decoded "
                               f"as {encoding}, read: \"{text[:300]}\"."),
                    "evidence": f"*.{parent} x{len(labels)} labels",
                    "confidence": "high", "proto": "UDP/53",
                    "src": fr.ip_src or fr.ip6_src,
                    "dst": fr.ip_dst or fr.ip6_dst, "when": fr.time,
                    "decrypted": text})
            elif len(decoded) >= 32 and _entropy(decoded[:512]) >= 5.0:
                extra_ciphertexts.append(("UDP/53", decoded, fr))

    # ICMP constant identifier + orderable sequence fragments.
    icmp_groups = defaultdict(list)
    icmp_total = 0
    for fr in frames:
        if fr.icmp_type == 8 and fr.icmp_id >= 0:
            icmp_total += 1
            if len(icmp_groups[fr.icmp_id]) < 256:
                icmp_groups[fr.icmp_id].append(fr)
    for icmp_id, group in icmp_groups.items():
        # Three echo requests under one identifier is an ordinary
        # ping burst, not a fragment channel. Five orderable
        # fragments is the minimum shape worth naming.
        if len(group) < 5:
            continue
        by_seq = {}
        for fr in group:
            if fr.icmp_seq >= 0 and fr.payload:
                by_seq.setdefault(fr.icmp_seq, fr)
        if len(by_seq) < 5:
            continue
        seqs = sorted(by_seq)
        contiguous = seqs == list(range(seqs[0], seqs[0] + len(seqs)))
        prefixes = [by_seq[s].payload[:8] for s in seqs]
        counting = all(p == bytes((p[0] + i) & 0xFF for i in range(len(p)))
                       for p in prefixes if p)
        rare_id = len(group) <= max(64, icmp_total * 0.02)
        if not contiguous or counting or not rare_id:
            continue
        bodies = [by_seq[s].payload for s in seqs]
        fr = by_seq[seqs[0]]
        findings.append({
            "kind": "icmp_constant_id",
            "title": (f"ICMP echo fragments under constant identifier "
                      f"0x{icmp_id:04x}: {len(seqs)} packets in sequence"),
            "detail": (f"{len(seqs)} ICMP echo requests share "
                       f"identifier 0x{icmp_id:04x} with sequence "
                       f"numbers {seqs[0]}..{seqs[-1]} in order, "
                       f"among {icmp_total} echo requests in the "
                       "capture, and their payload prefixes do not "
                       "follow the standard ping counting pattern. "
                       "That is an orderable-fragment covert shape; "
                       "an ordinary ping process is the legitimate "
                       "alternative."),
            "evidence": (f"{fr.ip_src} -> {fr.ip_dst} ICMP id "
                         f"0x{icmp_id:04x} seq {seqs[0]}..{seqs[-1]}"),
            "confidence": "medium", "proto": "ICMP",
            "src": fr.ip_src, "dst": fr.ip_dst, "when": fr.time,
            "decrypted": ""})
        extra_ciphertexts.append(("ICMP", bodies, fr))
        key_candidates.append(
            (struct.pack(">H", icmp_id),
             f"constant ICMP identifier 0x{icmp_id:04x}",
             "ICMP", fr.ip_src, fr.ip_dst, fr.time))

    # Numeric header fields and timing, per flow.
    flows = defaultdict(list)
    for fr in frames:
        src = fr.ip_src or fr.ip6_src
        if src:
            # Port-less flows (ICMP echo above all) carry timing and
            # header-field channels too; grouping is by endpoints and
            # protocol shape either way.
            key = (src, fr.ip_dst or fr.ip6_dst, _proto_key(fr))
            if len(flows[key]) < 4096:
                flows[key].append(fr)
    for (src, dst, proto), group in flows.items():
        if len(group) < 16:
            continue
        series = {}
        ip_ids = [fr.ip_id for fr in group if fr.ip_id >= 0]
        if len(ip_ids) >= 16 and len(set(ip_ids)) >= 8:
            steps = [b - a for a, b in zip(ip_ids, ip_ids[1:])]
            if not all(0 < s <= 4 for s in steps):
                series["IP ID"] = ip_ids
        ttls = [fr.ip_ttl for fr in group if fr.ip_ttl]
        if len(ttls) >= 16 and len(set(ttls)) >= 2:
            series["TTL"] = ttls
        windows = [fr.tcp_window for fr in group if fr.tcp_sport >= 0]
        if len(windows) >= 16 and len(set(windows)) >= 2:
            series["TCP window"] = windows
        for field, values in series.items():
            for encoding, decoded in _field_decodings(values):
                text = _readable_text(decoded)
                raw = decoded[:len(text)] if text else b""
                monotonic = len(raw) >= 12 and sum(
                    1 for a, b in zip(raw, raw[1:]) if 0 <= b - a <= 4
                ) >= 0.8 * (len(raw) - 1)
                near_constant = len(set(values)) <= 3 and "LSB" not in encoding
                if monotonic or near_constant:
                    text = ""
                if text and (len(text) >= 12 or _FLAG_RE.search(decoded)):
                    findings.append({
                        "kind": "header_field_channel",
                        "title": (f"{field} field carries readable text "
                                  f"in {proto} ({encoding})"),
                        "detail": (f"The {field} values of "
                                   f"{len(values)} {proto} packets "
                                   f"{src} -> {dst}, read as "
                                   f"{encoding}, decode to: "
                                   f"\"{text[:300]}\". Header fields "
                                   "that spell text are a covert "
                                   "channel, not stack behaviour."),
                        "evidence": f"{src} -> {dst} via {proto} {field}",
                        "confidence": "high", "proto": proto,
                        "src": src, "dst": dst, "when": group[0].time,
                        "decrypted": text})
                    break
        times = sorted(fr.time for fr in group)
        deltas = [b - a for a, b in zip(times, times[1:]) if b > a]
        if len(deltas) >= 48:
            low, high = min(deltas), max(deltas)
            # A timing channel is bimodal: gaps cluster at a short
            # and a long value, they do not smear across the range.
            rounded = Counter(round(d * 1000) for d in deltas)
            bimodal = sum(c for _v, c in rounded.most_common(2)) >= \
                len(deltas) * 0.8
            if low > 0 and high >= low * 2 and bimodal:
                threshold = (low + high) / 2
                bits = [1 if d > threshold else 0 for d in deltas]
                for label, bit_list in (
                        ("short/long gaps", bits),
                        ("short/long gaps inverted",
                         [1 - b for b in bits])):
                    decoded = _bits_to_bytes(bit_list)
                    text = _readable_text(decoded)
                    flag_like = bool(_FLAG_RE.search(decoded) or
                                     re.search(
                                         rb"[A-Za-z][A-Za-z0-9_]{1,30}\{"
                                         rb"[A-Za-z0-9_.\-!]*$", decoded))
                    if not text and flag_like and \
                            _printable_ratio(decoded) >= 0.9:
                        text = decoded.decode("utf-8", "replace").strip()
                    if text and (flag_like or len(text) >= 16):
                        leftover = len(bit_list) % 8
                        tail = ""
                        if leftover >= 4:
                            tail_bits = "".join(
                                str(b) for b in bit_list[-leftover:])
                            tail = (f" The last {leftover} bits "
                                    f"({tail_bits}) are an incomplete "
                                    "final byte, so the text may be "
                                    "truncated by one character.")
                        findings.append({
                            "kind": "timing_channel",
                            "title": (f"Timing channel in {proto}: "
                                      "inter-arrival gaps spell text"),
                            "detail": (f"{len(deltas)} inter-arrival "
                                       f"gaps {src} -> {dst} via "
                                       f"{proto}, clustered at "
                                       f"{low * 1000:.0f} ms and "
                                       f"{high * 1000:.0f} ms and read "
                                       f"as {label}, decode to: "
                                       f"\"{text[:300]}\"." + tail
                                       + _flag_context(text)),
                            "evidence": f"{src} -> {dst} via {proto} timing",
                            "confidence": "high", "proto": proto,
                            "src": src, "dst": dst,
                            "when": group[0].time, "decrypted": text})
                        break


def _hex_and_fragment_channels(frames, findings, extra_ciphertexts):
    """Hex-encoded tokens anywhere (payload, DNS name, joined rare-
    option contents) decoded and shown, plus IP fragment reassembly:
    fragments are put back in offset order and the result, forward
    and reversed, is read for flag-shaped or readable text."""
    seen = set()

    def add_hex(token, where, fr):
        text, is_flag = _hex_decoded_text(token)
        if not text or text in seen:
            return
        seen.add(text)
        proto = _proto_key(fr)
        src, dst = fr.ip_src or fr.ip6_src, fr.ip_dst or fr.ip6_dst
        findings.append({
            "kind": "hex_decoded",
            "title": f"Hex-encoded text decoded in {proto}: {text[:80]}",
            "detail": (f"A {len(token)}-character hexadecimal token "
                       f"in {where} decodes to: \"{text[:300]}\". "
                       "Hex is how a readable string hides inside "
                       "otherwise random-looking labels and options; "
                       "hashes and IDs are the legitimate alternative "
                       "when the decode is not readable."
                       + _flag_context(text)),
            "evidence": f"{src} -> {dst} via {proto}; hex token in {where}",
            "confidence": "high" if is_flag else "medium",
            "proto": proto, "src": src, "dst": dst, "when": fr.time,
            "decrypted": text})

    for fr in frames:
        qname = getattr(fr, "dns_qname", "") or ""
        if qname:
            for token in _HEX_TOKEN_RE.findall(qname.encode()):
                add_hex(token, "a DNS query name", fr)
        payload = fr.payload or b""
        if len(payload) >= 24:
            for token in _HEX_TOKEN_RE.findall(payload):
                add_hex(token, "a payload", fr)
    # Rare-option contents joined across packets first: a hex string
    # split mid-nibble between two options only decodes joined.
    option_groups = {}
    for fr in frames:
        for kind, value, raw in getattr(fr, "option_values", ()) or ():
            option_groups.setdefault((kind, value), []).append((raw, fr))
    for (kind, value), entries in sorted(option_groups.items()):
        joined = b"".join(raw for raw, _fr in entries if raw)
        for token in _HEX_TOKEN_RE.findall(joined):
            add_hex(token, f"joined rare {kind} option {value} contents",
                    entries[0][1])

    # IP fragments: group, order by offset, reassemble, read.
    frag_groups = {}
    for fr in frames:
        if getattr(fr, "ip_payload", b"") and \
                (fr.ip_frag_more or fr.ip_frag_offset):
            key = (fr.ip_src or fr.ip6_src, fr.ip_dst or fr.ip6_dst,
                   fr.ip_id, fr.ip_proto)
            frag_groups.setdefault(key, []).append(fr)
    for (src, dst, ip_id, proto_num), group in frag_groups.items():
        if len(group) < 2:
            continue
        group = sorted(group, key=lambda f: f.ip_frag_offset)
        buf = bytearray()
        gaps = False
        for fr in group:
            if len(buf) < fr.ip_frag_offset:
                gaps = True
                buf += b"\x00" * (fr.ip_frag_offset - len(buf))
            end = fr.ip_frag_offset + len(fr.ip_payload)
            if len(buf) < end:
                buf += b"\x00" * (end - len(buf))
            buf[fr.ip_frag_offset:end] = fr.ip_payload
        complete = not gaps and not group[-1].ip_frag_more and \
            group[0].ip_frag_offset == 0
        proto = f"IP protocol {proto_num}" if proto_num >= 0 else "IPv6"
        fr = group[0]
        shown = ""
        direction = ""
        # A complete flag in either direction beats a partial
        # flag-shaped run (hex text ending in "{GALF" is the reversed
        # flag seen from the wrong side, not a flag itself).
        for pattern in (_FLAG_RE,
                        re.compile(rb"(?<![A-Za-z0-9_])[A-Za-z]"
                                   rb"[A-Za-z0-9_]{1,30}\{"
                                   rb"[A-Za-z0-9_.\-!]*")):
            for label, data in (("forward", bytes(buf)),
                                ("reversed", bytes(buf)[::-1])):
                m = pattern.search(data)
                if m:
                    shown = m.group(0).decode("utf-8", "replace")
                    direction = label
                    break
            if shown:
                break
        if not shown:
            for label, data in (("forward", bytes(buf)),
                                ("reversed", bytes(buf)[::-1])):
                text = _readable_text(data)
                if text and len(text) >= 16:
                    shown, direction = text, label
                    break
        if shown:
            findings.append({
                "kind": "ip_fragment_reassembled",
                "title": (f"IP fragments reassemble ({direction}) into: "
                          f"{shown[:80]}"),
                "detail": (f"{len(group)} IP fragments {src} -> {dst} "
                           f"(id {ip_id}, offsets "
                           f"{[f.ip_frag_offset for f in group]}) "
                           f"reassemble in offset order; read "
                           f"{direction} they contain: \"{shown[:300]}\". "
                           "Fragmentation plus reversal is a classic "
                           "way to keep a string out of plain sight; "
                           "ordinary MTU fragmentation is the "
                           "legitimate alternative."
                           + _flag_context(shown, hidden_channel=True)),
                "evidence": (f"{src} -> {dst} via {proto} fragments "
                             f"id {ip_id} x{len(group)}"),
                "confidence": "high", "proto": proto, "src": src,
                "dst": dst, "when": fr.time, "decrypted": shown})
        else:
            findings.append({
                "kind": "ip_fragment_reassembled",
                "title": (f"IP fragments reassembled, no readable text: "
                          f"{src} -> {dst}"),
                "detail": (f"{len(group)} IP fragments {src} -> {dst} "
                           f"(id {ip_id}) reassemble to {len(buf)} "
                           f"bytes ({'complete' if complete else 'incomplete: gaps or the last fragment is missing'}) "
                           "with no readable or flag-shaped text "
                           "forward or reversed. Counted as a "
                           "fragment channel; content is not invented."),
                "evidence": (f"{src} -> {dst} via {proto} fragments "
                             f"id {ip_id} x{len(group)}"),
                "confidence": "low", "proto": proto, "src": src,
                "dst": dst, "when": fr.time, "decrypted": ""})
            if complete and len(buf) >= 16:
                extra_ciphertexts.append((proto, bytes(buf), fr))


def hunt(frames, max_groups=400, sample_per_group=200,
         synthetic_suspect=False):
    """Return list of covert findings (dicts), evidence first.

    Each: kind, title, detail, evidence, confidence, proto, src, dst,
    when, decrypted (optional verbatim plaintext).

    synthetic_suspect: the capture already looks synthetic, so a
    planted flag is plausible. In a capture that does not look
    synthetic, XOR only affirms a flag with strong key evidence
    (labelled key, rare-option content, constant ICMP identifier);
    a constant token in ordinary traffic is not enough, because
    XORing real traffic with it invents flags by chance.
    """
    frames = list(frames)
    findings = []
    groups = defaultdict(list)
    key_candidates = []   # (key bytes, evidence, proto, src, dst, when)
    rare_options = Counter()
    rare_option_evidence = {}

    for fr in frames:
        payload = fr.payload or b""
        proto = _proto_key(fr)
        src = fr.ip_src or fr.ip6_src
        dst = fr.ip_dst or fr.ip6_dst
        # Rare/experimental options the frame parser retained.
        for kind, value in getattr(fr, "options", ()) or ():
            label = None
            if kind == "tcp" and value in (253, 254):
                label = _RARE_TCP_OPTIONS[value]
            elif kind == "dhcp" and value >= 224:
                label = f"private/experimental DHCP option {value}"
            elif kind == "ipv6opt":
                label = f"experimental IPv6 option type 0x{value:02x}"
            elif kind == "ipv6ext":
                label = f"IPv6 extension header {value}"
            elif kind == "ipv4opt" and not _is_standard_router_alert(
                    fr, value):
                label = f"IPv4 option {value}"
            elif kind == "ntpext":
                label = f"NTP extension field type 0x{value:04x}"
            elif kind == "dnsopt":
                label = f"EDNS option code {value}"
            if label:
                family = label.split(" type ")[0].split(" option ")[0]
                rare_options[(proto, family)] += 1
                entry = rare_option_evidence.setdefault(
                    (proto, family), (fr.time, src, dst, set()))
                entry[3].add(label)
        if not payload or not src:
            continue
        if len(groups[proto]) < sample_per_group or proto not in groups:
            groups[proto].append(fr)
        # Explicitly labelled keys anywhere in the capture.
        m = _KEY_LABEL_RE.search(payload)
        if m:
            key = m.group(1).strip().strip(b"\"'.,;")
            if 2 <= len(key) <= 32:
                key_candidates.append(
                    (key, f"labelled key in {proto} payload from {src}",
                     proto, src, dst, fr.time))

    extra_ciphertexts = []
    _header_channels(frames, findings, key_candidates, extra_ciphertexts)
    _hex_and_fragment_channels(frames, findings, extra_ciphertexts)

    for (proto, family), count in rare_options.most_common(20):
        when, src, dst, examples = rare_option_evidence[(proto, family)]
        label = family
        findings.append({
            "kind": "rare_option",
            "title": f"Rare/experimental option: {label} in {proto}",
            "detail": (f"{label} appears {count} time(s) in {proto} "
                       f"(e.g. {', '.join(sorted(examples)[:4])}). Rare "
                       "options are a classic covert-channel carrier; they "
                       "can also be a vendor extension. The option is "
                       "named, its meaning is not invented."),
            "evidence": f"{src} -> {dst} via {proto} x{count}",
            "confidence": "low", "proto": proto, "src": src, "dst": dst,
            "when": when, "decrypted": ""})

    # Distributed DNS covert shape: many unique long encoded labels
    # under one parent domain, even when every query wears a different
    # identity so per-device exfiltration logic sees one query each.
    dns_parents = {}
    for fr in frames:
        qname = getattr(fr, "dns_qname", "") or ""
        labels = qname.split(".")
        if fr.udp_dport == 53 and len(labels) >= 3:
            parent = ".".join(labels[-2:])
            entry = dns_parents.setdefault(parent, {"labels": [], "frame": fr})
            if len(entry["labels"]) < 5000:
                entry["labels"].append(labels[0])
    dns_ciphertexts = []
    for parent, entry in dns_parents.items():
        labels = entry["labels"]
        long_labels = [l for l in labels if len(l) >= 12]
        unique = set(long_labels)
        hexish = [l for l in long_labels
                  if re.fullmatch(r"[0-9a-fA-F]+", l) and len(l) % 2 == 0]
        if len(long_labels) >= 20 and len(unique) >= 20 and \
                len(unique) / max(len(long_labels), 1) >= 0.8:
            fr = entry["frame"]
            findings.append({
                "kind": "covert_dns_distributed",
                "title": (f"Distributed encoded DNS labels under {parent}: "
                          f"{len(unique)} unique long subdomains"),
                "detail": (f"{len(long_labels)} sampled queries carry long, mostly "
                           f"unique encoded labels under {parent} "
                           f"({len(hexish)} hexadecimal-shaped), spread "
                           "across identities so no single device looks "
                           "like the exfiltrator. That shape is a covert "
                           "channel candidate; a CDN or anti-spam lookup "
                           "service is the legitimate alternative."),
                "evidence": f"*.{parent} x{len(long_labels)} unique labels",
                "confidence": "medium", "proto": "UDP/53",
                "src": fr.ip_src or fr.ip6_src,
                "dst": fr.ip_dst or fr.ip6_dst, "when": fr.time,
                "decrypted": ""})
            if len(hexish) >= 20:
                try:
                    joined = "".join(hexish[:500])
                    dns_ciphertexts.append(
                        ("UDP/53", bytes.fromhex(joined[:8192]), fr))
                except ValueError:
                    pass

    # Constant identifiers among random-looking bytes, and orderable
    # fragments, per protocol group. Known encrypted services are not
    # "encrypted without a key" news; known readable services are not
    # constant-identifier news.
    _known_encrypted = {"TCP/443", "TCP/22", "TCP/636", "TCP/993",
                        "TCP/995", "TCP/465", "TCP/853", "TCP/8883",
                        "TCP/3389", "TCP/1194", "UDP/443", "UDP/500",
                        "UDP/4500", "UDP/1194", "UDP/51820",
                        "IP protocol 50"}
    _known_readable = {"TCP/21", "TCP/23", "TCP/25", "TCP/80", "TCP/110",
                       "TCP/143", "TCP/389", "TCP/445", "TCP/587",
                       "TCP/1883", "TCP/3306", "TCP/5432", "TCP/6379",
                       "TCP/5060", "UDP/5060", "UDP/161", "UDP/162",
                       "TCP/88", "UDP/88", "TCP/179", "TCP/502",
                       "TCP/2049", "TCP/27017", "TCP/4840", "TCP/5672",
                       "TCP/20000", "UDP/1812", "UDP/1813",
                       "TCP/6667", "UDP/1434", "TCP/9200", "TCP/631",
                       "TCP/554", "TCP/102", "UDP/4433",
                       # Discovery protocols: constant tokens there
                       # are the protocol talking, not a covert key.
                       "UDP/5353", "UDP/57621", "UDP/1900", "UDP/3702",
                       "UDP/5355", "UDP/137", "UDP/138", "UDP/123",
                       "UDP/67", "UDP/68", "UDP/69", "UDP/514",
                       "UDP/520", "TCP/5353", "TCP/1900",
                       # STUN/TURN (a constant "tailnode" marker is
                       # Tailscale/STUN protocol, not a covert key),
                       # IGMP, OSPF, VRRP and link-layer discovery:
                       # their normal content is not covert news.
                       "UDP/3478", "TCP/3478", "UDP/5349", "TCP/5349",
                       "IP protocol 2", "IP protocol 89",
                       "IP protocol 112",
                       "ethertype 0x88cc", "ethertype 0x8809",
                       "ethertype 0x888e", "ethertype 0x88e1"}
    encrypted_groups = []
    for proto, group in list(groups.items())[:max_groups]:
        payloads = [fr.payload for fr in group if fr.payload]
        if len(payloads) < 3:
            continue
        avg_entropy = sum(_entropy(p[:256]) for p in payloads[:50]) / \
            min(len(payloads), 50)
        readable = sum(_printable_ratio(p) for p in payloads[:50]) / \
            min(len(payloads), 50)
        # Short random payloads cap out near 6 bits/byte by sample
        # size alone; 5.2 with low readability already means noise.
        # A banner/record signature proves a known encrypted
        # service even on ephemeral ports (SSH/DTLS/TLS moved):
        # its ciphertext is not "encrypted without a key" news.
        _signed_encrypted = any(
            p.startswith(b"SSH-") or
            (len(p) >= 13 and p[0] in (20, 21, 22, 23) and
             p[1:3] in (b"\xfe\xff", b"\xfe\xfd", b"\xfe\xfc")) or
            (len(p) >= 5 and p[0] in (20, 21, 22, 23) and p[1] == 3
             and p[2] <= 4)
            for p in payloads[:50])
        if _signed_encrypted:
            continue
        looks_encrypted = avg_entropy >= 5.2 and readable < 0.75
        if looks_encrypted and proto not in _known_encrypted and \
                proto not in _known_readable:
            encrypted_groups.append((proto, group))

        # Repeated readable token while the rest looks random.
        if (looks_encrypted or (avg_entropy >= 4.5 and readable < 0.85)) and \
                proto not in _known_encrypted and proto not in _known_readable:
            token_counts = Counter()
            token_frame = {}
            for fr in group:
                seen = set()
                for m in _TOKEN_RE.finditer(fr.payload):
                    token = m.group(0)
                    if token.lower() in _COMMON_TOKENS or token in seen:
                        continue
                    if not any(65 <= b <= 90 or 97 <= b <= 122 for b in token):
                        continue
                    seen.add(token)
                    token_counts[token] += 1
                    token_frame.setdefault(token, fr)
            for token, count in token_counts.most_common(5):
                if count < 3 or count < len(payloads) * 0.5:
                    continue
                fr = token_frame[token]
                findings.append({
                    "kind": "constant_identifier",
                    "title": (f"Constant identifier among random bytes: "
                              f"{token.decode('utf-8', 'replace')} in {proto}"),
                    "detail": (f"The identifier "
                               f"\"{token.decode('utf-8', 'replace')}\" repeats "
                               f"in {count}/{len(payloads)} {proto} payloads "
                               f"whose remaining bytes look random "
                               f"(mean entropy {avg_entropy:.1f} bits/byte). "
                               "A constant marker among noise is a covert-"
                               "channel shape; it can also be a session ID."),
                    "evidence": (f"{fr.ip_src or fr.ip6_src} -> "
                                 f"{fr.ip_dst or fr.ip6_dst} via {proto}"),
                    "confidence": "medium", "proto": proto,
                    "src": fr.ip_src or fr.ip6_src,
                    "dst": fr.ip_dst or fr.ip6_dst, "when": fr.time,
                    "decrypted": ""})
                # A constant identifier can itself be the XOR key.
                key_candidates.append(
                    (token, f"constant identifier in {proto} payloads",
                     proto, fr.ip_src or fr.ip6_src,
                     fr.ip_dst or fr.ip6_dst, fr.time))

        # Orderable fragments: an index byte (possibly after a
        # constant identifier prefix) or an "i/n" text marker, where
        # the indexes actually form a sequence. Random first bytes
        # do not form one and claim nothing.
        fragments = {}
        fragment_frame = {}
        text_fragments = {}
        _known_proto = proto in _known_encrypted or \
            proto in _known_readable
        for fr in ([] if _known_proto else group):
            m = re.match(rb"(?:part|frag|chunk)?\s*(\d{1,3})\s*/\s*(\d{1,3})[:\s]",
                         fr.payload, re.I)
            if m and int(m.group(1)) <= int(m.group(2)) <= 512:
                text_fragments.setdefault(int(m.group(1)),
                                          (fr.payload[m.end():], fr))
        if len(text_fragments) >= 3:
            fragments = {i: body for i, (body, _fr) in text_fragments.items()}
            fragment_frame = {i: fr for i, (_b, fr) in text_fragments.items()}
        elif not _known_proto:
            for pos in range(0, 9):
                candidate = {}
                prefixes = Counter(fr.payload[:pos] for fr in group
                                   if len(fr.payload) > pos + 8)
                common_prefix = prefixes.most_common(1)[0][0] if prefixes else b""
                for fr in group:
                    data = fr.payload
                    if len(data) <= pos + 8:
                        continue
                    # An index after a prefix only counts when that
                    # prefix is the constant identifier, not noise.
                    if pos and data[:pos] != common_prefix:
                        continue
                    index = data[pos]
                    if index > 128 or index in candidate:
                        continue
                    if _entropy(data[pos + 1:pos + 65]) < 3.5:
                        continue
                    candidate[index] = (data[pos + 1:], fr)
                if len(candidate) < 3:
                    continue
                # Noise packets in the same group are not fragments:
                # keep the length cluster the chunks share.
                best_cluster = candidate
                for center in {len(b) for b, _f in candidate.values()}:
                    clustered = {i: v for i, v in candidate.items()
                                 if abs(len(v[0]) - center) <= 8}
                    if len(clustered) > len(best_cluster) or \
                            len(best_cluster) == len(candidate):
                        if len(clustered) >= 3:
                            best_cluster = clustered
                # A short final fragment belongs to the sequence too.
                if best_cluster is not candidate and best_cluster:
                    nxt = max(best_cluster) + 1
                    if nxt in candidate:
                        best_cluster = dict(best_cluster)
                        best_cluster[nxt] = candidate[nxt]
                candidate = best_cluster
                indexes = sorted(candidate)
                base = indexes[0]
                if base not in (0, 1):
                    continue
                expected = set(range(base, base + len(indexes)))
                if set(indexes) != expected:
                    continue
                lengths = [len(body) for body, _fr in candidate.values()]
                if max(lengths) > min(lengths) * 3 + 16:
                    continue
                fragments = {i: body for i, (body, _fr) in candidate.items()}
                fragment_frame = {i: fr for i, (_b, fr) in candidate.items()}
                break
        if len(fragments) >= 3:
            ordered = b"".join(fragments[i] for i in sorted(fragments))
            fr = fragment_frame[sorted(fragments)[0]]
            findings.append({
                "kind": "orderable_fragments",
                "title": (f"Orderable fragments in {proto}: "
                          f"{len(fragments)} chunks reassemble in order"),
                "detail": (f"{len(fragments)} {proto} payloads carry chunk "
                           f"indexes {sorted(fragments)}; reassembled they "
                           f"make {len(ordered)} bytes "
                           f"(entropy {_entropy(ordered[:512]):.1f} bits/byte, "
                           f"printable {_printable_ratio(ordered):.0%})."),
                "evidence": (f"{fr.ip_src or fr.ip6_src} -> "
                             f"{fr.ip_dst or fr.ip6_dst} via {proto}"),
                "confidence": "medium", "proto": proto,
                "src": fr.ip_src or fr.ip6_src,
                "dst": fr.ip_dst or fr.ip6_dst, "when": fr.time,
                "decrypted": "", "_reassembled": ordered,
                "_fragment_bodies": [fragments[i] for i in sorted(fragments)]})

    # XOR decryption, only with a key that appears in the capture.
    decrypted_protos = set()
    # Candidate ciphertexts: encrypted groups + reassembled fragments.
    ciphertexts = []
    for proto, group in encrypted_groups:
        for fr in group[:50]:
            ciphertexts.append((proto, fr.payload, fr))
    for f in findings:
        if f.get("_reassembled"):
            ciphertexts.append((f["proto"], f["_reassembled"], None))
        if f.get("_fragment_bodies"):
            # Key may restart at every fragment.
            ciphertexts.append((f["proto"], f["_fragment_bodies"], None))
    ciphertexts.extend(dns_ciphertexts)
    ciphertexts.extend(extra_ciphertexts)
    seen_keys = set()
    xor_budget = [40_000_000]
    ordered_keys = sorted(
        key_candidates,
        key=lambda item: item[1].startswith("constant identifier"))
    for key, key_evidence, kproto, ksrc, kdst, kwhen in ordered_keys:
        if xor_budget[0] <= 0:
            break
        if key in seen_keys or not key:
            continue
        seen_keys.add(key)
        best = None
        for proto, data, fr in ciphertexts:
            if isinstance(data, list):
                # Full bodies, and bodies trimmed to a shared prefix
                # length (noise/padding tails after each chunk).
                variants = [b"".join(_xor(body, key) for body in data)]
                max_len = max(len(body) for body in data)
                for cut in range(2, max_len):
                    variants.append(b"".join(
                        _xor(body[:cut], key) for body in data))
                    # Or the key stream continues across fragments.
                    variants.append(_xor(
                        b"".join(body[:cut] for body in data), key))
                for plain in variants:
                    xor_budget[0] -= len(plain)
                    if xor_budget[0] <= 0:
                        break
                    score = _plaintext_score(plain) + min(len(plain), 500) / 10000
                    if best is None or score > best[0]:
                        best = (score, proto, plain, fr)
                continue
            if len(data) < 8:
                continue
            # The ciphertext may sit after an identifier/index prefix:
            # try key alignments at plausible starting offsets.
            for offset in range(0, min(64, len(data) - 8) + 1):
                plain = _xor(data[offset:offset + 2048], key)
                xor_budget[0] -= len(plain)
                if xor_budget[0] <= 0:
                    break
                score = _plaintext_score(plain)
                if best is None or score > best[0]:
                    best = (score, proto, plain, fr)
                if score >= 1.4:
                    break
        # Short printable gibberish is what XOR with a wrong key
        # produces by chance; a real decrypt is a plausible complete
        # flag or long word-like text, not eight lucky characters.
        # In a capture that does not look synthetic, a flag claim
        # also needs strong key evidence: a constant token in
        # ordinary traffic (mDNS, Spotify Connect...) XORed against
        # real payloads invents flags, as seen in a real spoof
        # capture. Weak keys may still decrypt long readable text.
        strong_key = not key_evidence.startswith("constant identifier")
        flag_match = _FLAG_RE.search(best[2]) if best else None
        plausible = bool(flag_match) and _plausible_flag(
            flag_match.group(0).decode("utf-8", "replace"))
        words = len(re.findall(rb"[A-Za-z]{3,}", best[2])) if best else 0
        claim = False
        if best and best[0] >= 1.0 and _printable_ratio(best[2]) >= 0.85:
            if plausible and (strong_key or synthetic_suspect):
                claim = True
            elif not flag_match and len(best[2].strip()) >= 24 \
                    and words >= 4 and best[2].count(b" ") >= 3 \
                    and (strong_key or synthetic_suspect):
                claim = True
        if claim:
            score, proto, plain, fr = best
            text = plain.decode("utf-8", "replace").strip()
            # Drop non-printable tail bytes (padding after the text).
            text = "".join(c for c in text
                           if c.isprintable() or c in "\t\n").strip()
            src = (fr.ip_src or fr.ip6_src) if fr else ksrc
            dst = (fr.ip_dst or fr.ip6_dst) if fr else kdst
            when = fr.time if fr else kwhen
            decrypted_protos.add(proto)
            findings.append({
                "kind": "xor_decrypted",
                "title": f"XOR-decrypted covert payload in {proto}: {text[:80]}",
                "detail": (f"XOR with the key found in the capture "
                           f"({key_evidence}) turns {proto} payload bytes "
                           f"into readable text: \"{text[:300]}\". "
                           "Decryption is shown because the key is in the "
                           "capture itself, not guessed."),
                "evidence": (f"key: {key_evidence}; ciphertext {src} -> "
                             f"{dst} via {proto}"),
                "confidence": "high" if score >= 1.3 else "medium",
                "proto": proto, "src": src, "dst": dst, "when": when,
                "decrypted": text})

    # Encrypted-looking groups with no key in the capture: counted,
    # named, never invented.
    # One aggregated line per sender: bulk binary (file transfers,
    # executables) looks encrypted too, so this is counted once,
    # never spammed per flow and never suspicion on its own.
    enc_by_sender = {}
    for proto, group in encrypted_groups:
        if proto in decrypted_protos:
            continue
        fr = group[0]
        src = fr.ip_src or fr.ip6_src
        entry = enc_by_sender.setdefault(src, {"fr": fr, "protos": [],
                                               "count": 0})
        entry["protos"].append(proto)
        entry["count"] += len(group)
    for src, entry in enc_by_sender.items():
        fr = entry["fr"]
        protos = ", ".join(sorted(set(entry["protos"]))[:6])
        findings.append({
            "kind": "encrypted_no_key",
            "title": (f"Encrypted-looking payloads from {src}, "
                      "no key in capture"),
            "detail": (f"{entry['count']} sampled payloads ({protos}) "
                       "look encrypted/random and no XOR key for them "
                       "appears in the capture. Bulk binary transfers "
                       "look the same, so this is counted once as "
                       "encrypted without a key; content is not "
                       "invented and this alone is not suspicion."),
            "evidence": f"{src} -> {fr.ip_dst or fr.ip6_dst} via {protos}",
            "confidence": "low", "proto": protos,
            "src": src, "dst": fr.ip_dst or fr.ip6_dst,
            "when": fr.time, "decrypted": ""})

    for f in findings:
        f.pop("_reassembled", None)
        f.pop("_fragment_bodies", None)
        # Flag-candidate summary data: every flag-shaped text the
        # hunt decoded, assessed decoy vs real candidate with
        # reasons. Nothing is hidden either way.
        text = f.get("decrypted") or ""
        m = _FLAG_RE.search(text.encode()) or re.search(
            rb"[A-Za-z][A-Za-z0-9_]{1,30}\{[A-Za-z0-9_.\-!]*$",
            text.encode())
        if m:
            flag_text = m.group(0).decode("utf-8", "replace")
            is_decoy, reasons = _flag_assessment(flag_text)
            # Implausible flag-shaped gibberish is not a candidate;
            # decoys/incomplete planted flags still are.
            if not (_plausible_flag(flag_text) or is_decoy):
                continue
            f["flag_text"] = flag_text
            f["flag_assessment"] = "decoy" if is_decoy else "real"
            f["flag_reasons"] = reasons
    order = {"xor_decrypted": 0, "hex_decoded": 0,
             "ip_fragment_reassembled": 0, "dns_reassembled": 1,
             "header_field_channel": 1, "timing_channel": 1,
             "icmp_constant_id": 2, "constant_identifier": 2,
             "covert_dns_distributed": 3, "orderable_fragments": 3,
             "arp_field_channel": 4, "rare_option_content": 4,
             "rare_option": 5, "encrypted_no_key": 6}
    findings.sort(key=lambda f: (order.get(f["kind"], 9), f["when"]))
    return findings
