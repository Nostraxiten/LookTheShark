import re
import struct
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime, timezone

from modules import Confidence, Finding

MODULE_ID = "attacks"

AUTH_PORTS = {
    22: "SSH", 21: "FTP", 3389: "RDP", 445: "SMB", 139: "SMB",
    23: "Telnet",
    3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 5900: "VNC",
}


def _src(frame):
    return frame.ip_src or frame.ip6_src


def _dst(frame):
    return frame.ip_dst or frame.ip6_dst


def _stamp(when):
    try:
        return datetime.fromtimestamp(when, timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def _finding(title, description, severity, confidence, evidence, pattern,
             when, interpretation):
    return Finding(
        title=title, description=description, severity=severity,
        confidence=confidence, module=MODULE_ID, evidence=evidence,
        pattern=pattern, timestamp=_stamp(when),
        interpretation=interpretation)


def _is_private(ip):
    if ip.startswith(("10.", "192.168.", "127.", "169.254.")):
        return True
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except Exception:
            return False
    lowered = ip.lower()
    return lowered.startswith(("fe8", "fe9", "fea", "feb", "fc", "fd",
                               "::1"))


def detect_syn_flood(frames):
    findings = []
    per_dst = defaultdict(lambda: {"syn": 0, "synack": 0, "sources": set(),
                                   "macs": set(), "first": None,
                                   "last": None, "ports": Counter()})
    udp_per_dst = defaultdict(lambda: {"count": 0, "bytes": 0,
                                       "sources": set(), "first": None,
                                       "last": None, "ports": Counter()})
    icmp_per_dst = defaultdict(lambda: {"count": 0, "bytes": 0,
                                        "sources": set(), "first": None})
    for frame in frames:
        src, dst = _src(frame), _dst(frame)
        if not src or not dst:
            continue
        if frame.tcp_dport >= 0:
            flags = frame.tcp_flags
            if flags & 0x02 and not flags & 0x10:
                item = per_dst[dst]
                item["syn"] += 1
                item["sources"].add(src)
                if frame.eth_src:
                    item["macs"].add(frame.eth_src)
                item["ports"][frame.tcp_dport] += 1
                if item["first"] is None:
                    item["first"] = frame.time
                item["last"] = frame.time
            elif flags & 0x02 and flags & 0x10:
                per_dst[src]["synack"] += 1
        elif frame.udp_dport >= 0:
            item = udp_per_dst[dst]
            item["count"] += 1
            item["bytes"] += frame.payload_len
            item["sources"].add(src)
            item["ports"][frame.udp_dport] += 1
            if item["first"] is None:
                item["first"] = frame.time
            item["last"] = frame.time
        elif frame.icmp_type in (8, 128):
            item = icmp_per_dst[dst]
            item["count"] += 1
            item["bytes"] += frame.payload_len
            item["sources"].add(src)
            if item["first"] is None:
                item["first"] = frame.time
    for dst, item in per_dst.items():
        duration = max(0.001, (item["last"] or 0) - (item["first"] or 0))
        rate = item["syn"] / duration
        half_open = item["syn"] - item["synack"]
        spoofed_shape = len(item["sources"]) >= 50 and \
            len(item["macs"]) <= max(3, len(item["sources"]) // 50)
        strong = item["syn"] >= 500 and rate >= 100 and \
            (half_open >= item["syn"] * 0.5 or spoofed_shape)
        degraded = not strong and item["syn"] >= 200 and \
            rate >= 20 and half_open >= item["syn"] * 0.8 and \
            (len(item["sources"]) >= 20 or spoofed_shape)
        if strong or degraded:
            port = item["ports"].most_common(1)[0][0]
            findings.append(_finding(
                f"Possible SYN flood against {dst}:{port}"
                if strong else
                f"Suspicious SYN burst against {dst}:{port}",
                f"{item['syn']} TCP SYN packets reached {dst}:{port} in "
                f"{duration:.1f} s ({rate:.0f}/s) from "
                f"{len(item['sources'])} source addresses, with only "
                f"{item['synack']} SYN-ACK replies seen. "
                + ("Many claimed sources share very few Ethernet "
                   "addresses, the spoofed-source shape. "
                   if spoofed_shape else "")
                + ("Below the flood threshold, so this is reported "
                   "as suspicious only. " if degraded else "")
                + "A flash crowd or a load test can look similar, but "
                  "legitimate clients complete handshakes.",
                ("critical" if rate >= 1000 else "high")
                if strong else "medium",
                (Confidence.HIGH if spoofed_shape
                 else Confidence.MEDIUM) if strong
                else Confidence.LOW,
                f"{item['syn']} SYN to {dst}:{port}, "
                f"{len(item['sources'])} sources, "
                f"{item['synack']} SYN-ACK",
                "syn_flood" if strong else "syn_flood_suspected",
                item["first"] or 0,
                "Network Denial of Service | SYN flood with half-open "
                "connections and spoofed sources | flash crowd, load "
                "testing, broken client retry storm"))
    for dst, item in udp_per_dst.items():
        duration = max(0.001, (item["last"] or 0) - (item["first"] or 0))
        rate = item["count"] / duration
        strong = item["count"] >= 1000 and rate >= 500
        degraded = not strong and item["count"] >= 300 and \
            rate >= 50 and len(item["sources"]) >= 20
        if strong or degraded:
            port = item["ports"].most_common(1)[0][0]
            findings.append(_finding(
                f"Possible UDP flood against {dst}:{port}"
                if strong else
                f"Suspicious UDP burst against {dst}:{port}",
                f"{item['count']} UDP packets ({item['bytes']} payload "
                f"bytes) reached {dst}:{port} in {duration:.1f} s "
                f"({rate:.0f}/s) from {len(item['sources'])} sources. "
                "Media streaming and game traffic are the legitimate "
                "alternative; check whether replies flow back.",
                "high" if strong else "medium",
                Confidence.MEDIUM if strong else Confidence.LOW,
                f"{item['count']} UDP to {dst}:{port} at {rate:.0f}/s",
                "udp_flood" if strong else "udp_flood_suspected",
                item["first"] or 0,
                "Network Denial of Service | UDP flood | streaming, "
                "gaming, backup replication"))
    for dst, item in icmp_per_dst.items():
        strong = item["count"] >= 1000
        degraded = not strong and item["count"] >= 300 and \
            len(item["sources"]) >= 20
        if strong or degraded:
            findings.append(_finding(
                f"Possible ICMP flood against {dst}"
                if strong else
                f"Suspicious ICMP burst against {dst}",
                f"{item['count']} ICMP echo requests "
                f"({item['bytes']} payload bytes) targeted {dst} from "
                f"{len(item['sources'])} sources. Monitoring sweeps "
                "ping too, but not at this volume to one host.",
                "high" if strong else "medium",
                Confidence.MEDIUM if strong else Confidence.LOW,
                f"{item['count']} echo requests to {dst}",
                "icmp_flood" if strong else "icmp_flood_suspected",
                item["first"] or 0,
                "Network Denial of Service | ICMP echo flood | "
                "monitoring, diagnostics"))
    return findings


def detect_amplification(frames):
    findings = []
    responses = defaultdict(lambda: {"count": 0, "bytes": 0,
                                     "servers": set(), "first": None})
    requests = Counter()
    for frame in frames:
        src, dst = _src(frame), _dst(frame)
        if not src or not dst or frame.udp_dport < 0:
            continue
        if frame.udp_sport in (53, 123, 161, 389, 11211, 1900) and \
                frame.payload_len >= 200:
            item = responses[(dst, frame.udp_sport)]
            item["count"] += 1
            item["bytes"] += frame.payload_len
            item["servers"].add(src)
            if item["first"] is None:
                item["first"] = frame.time
        if frame.udp_dport in (53, 123, 161, 389, 11211, 1900):
            requests[(src, frame.udp_dport)] += 1
    names = {53: "DNS", 123: "NTP", 161: "SNMP", 389: "CLDAP",
             11211: "memcached", 1900: "SSDP"}
    for (dst, port), item in responses.items():
        asked = requests.get((dst, port), 0)
        if item["count"] >= 100 and item["bytes"] >= 100000 and \
                item["count"] >= max(10, asked * 5):
            findings.append(_finding(
                f"Possible {names[port]} amplification against {dst}",
                f"{item['count']} large {names[port]} responses "
                f"({item['bytes']} bytes) arrived at {dst} from "
                f"{len(item['servers'])} servers, while only {asked} "
                f"matching requests from {dst} are in the capture. "
                "That mismatch is the reflection shape; a resolver "
                "behind NAT can hide the requests.",
                "high", Confidence.MEDIUM,
                f"{item['count']} {names[port]} responses to {dst}, "
                f"{asked} requests seen",
                "amplification", item["first"] or 0,
                "Network Denial of Service | reflection amplification "
                "with spoofed victim address | NAT hiding requests, "
                "busy resolver"))
    return findings


def detect_brute_force(frames):
    findings = []
    attempts = defaultdict(lambda: {"syn": 0, "rst": 0, "payloads": 0,
                                    "first": None, "last": None,
                                    "mac": "", "sports": set()})
    failures = defaultdict(int)
    sessions = defaultdict(lambda: {"client": 0, "sizes": [],
                                    "server": 0, "failures": 0,
                                    "first": None, "last": None})
    http_auth = defaultdict(lambda: {"count": 0, "first": None,
                                     "paths": Counter()})
    for frame in frames:
        src, dst = _src(frame), _dst(frame)
        if not src or not dst or frame.tcp_dport < 0:
            continue
        if frame.tcp_dport in AUTH_PORTS and frame.payload:
            session = sessions[(src, dst, frame.tcp_sport,
                                frame.tcp_dport)]
            session["client"] += 1
            session["sizes"].append(frame.payload_len)
            if session["first"] is None:
                session["first"] = frame.time
            session["last"] = frame.time
        if frame.tcp_sport in AUTH_PORTS and frame.payload:
            session = sessions[(dst, src, frame.tcp_dport,
                                frame.tcp_sport)]
            session["server"] += 1
            text = frame.payload[:512].lower()
            if any(marker in text for marker in
                   (b"permission denied", b"authentication failed",
                    b"login incorrect", b"530 ", b"401 unauthorized",
                    b"403 forbidden")):
                session["failures"] += 1
        if frame.tcp_dport in AUTH_PORTS and frame.tcp_flags & 0x02 \
                and not frame.tcp_flags & 0x10:
            item = attempts[(src, dst, frame.tcp_dport)]
            item["syn"] += 1
            item["sports"].add(frame.tcp_sport)
            item["mac"] = frame.eth_src or item["mac"]
            if item["first"] is None:
                item["first"] = frame.time
            item["last"] = frame.time
        if frame.tcp_sport in AUTH_PORTS and frame.payload:
            text = frame.payload[:512].lower()
            if any(marker in text for marker in
                   (b"permission denied", b"authentication failed",
                    b"login incorrect", b"530 ", b"401 unauthorized",
                    b"403 forbidden")):
                failures[(dst, src, frame.tcp_sport)] += 1
        if frame.tcp_dport in (80, 8080) and frame.payload:
            head = frame.payload[:1024]
            if head.startswith((b"POST ", b"GET ")) and any(
                    marker in head.lower() for marker in
                    (b"/login", b"/signin", b"/auth", b"authorization:")):
                item = http_auth[(src, dst)]
                item["count"] += 1
                if item["first"] is None:
                    item["first"] = frame.time
                match = re.search(rb"^\w+ ([^ ]+)", head)
                if match:
                    item["paths"][match.group(1)[:80].decode(
                        "latin-1")] += 1
    for (src, dst, port), item in attempts.items():
        service = AUTH_PORTS[port]
        duration = max(0.001, (item["last"] or 0) - (item["first"] or 0))
        failed = failures.get((src, dst, port), 0)
        threshold = 20
        strong = item["syn"] >= threshold and duration <= 3600
        degraded = not strong and item["syn"] >= 10 and \
            duration <= 86400 and (failed >= 3 or item["syn"] >= 12)
        if strong or degraded:
            findings.append(_finding(
                f"Possible {service} brute force: {src} -> {dst}:{port}"
                if strong else
                f"Suspicious repeated {service} logins: "
                f"{src} -> {dst}:{port}",
                f"{item['syn']} separate {service} connections from "
                f"{src} to {dst}:{port} in {duration:.0f} s"
                + (f", with {failed} visible authentication failures"
                   if failed else "")
                + (". Below the brute-force threshold, so this is "
                   "reported as suspicious only and guessing is not "
                   "claimed. " if degraded else ". ")
                + "Repeated short logins are the password-guessing "
                  "shape; a misconfigured client retrying with stale "
                  "credentials looks the same and still needs fixing.",
                ("high" if item["syn"] >= 50 or failed >= 10
                 else "medium") if strong else "medium",
                (Confidence.HIGH if failed >= 10
                 else Confidence.MEDIUM) if strong
                else Confidence.LOW,
                f"{item['syn']} {service} connections {src} -> "
                f"{dst}:{port} in {duration:.0f} s",
                "brute_force" if strong else "brute_force_suspected",
                item["first"] or 0,
                "Brute Force | repeated authentication attempts against "
                "one service | stale credentials, monitoring checks, "
                "legitimate password spraying by an admin tool"))
    for (src, dst, sport, port), item in sessions.items():
        sizes = sorted(item["sizes"])
        if item["client"] < 15 or not sizes:
            continue
        median_size = sizes[len(sizes) // 2]
        duration = max(0.001, (item["last"] or 0) - (item["first"] or 0))
        readable_failures = item["failures"] >= 5
        encrypted_shape = port == 22 and median_size <= 64 and \
            item["server"] >= 10 and duration >= 120
        if not readable_failures and not encrypted_shape:
            continue
        service = AUTH_PORTS[port]
        findings.append(_finding(
            f"Possible {service} brute force in one session: "
            f"{src} -> {dst}:{port}",
            f"One {service} session from {src} to {dst}:{port} "
            f"carries {item['client']} small client messages "
            f"(median {median_size} bytes) and {item['server']} "
            f"server replies in {duration:.0f} s"
            + (f", with {item['failures']} visible authentication "
               "failures" if item["failures"] else "")
            + ". Repeated attempts inside a single connection are "
              "invisible to connection counting. "
            + ("The payload is encrypted, so attempts are inferred "
               "from message shape and not read directly. "
               if encrypted_shape and not readable_failures else "")
            + "An interactive session with many short commands is "
              "the legitimate alternative.",
            "medium",
            Confidence.MEDIUM if readable_failures
            else Confidence.LOW,
            f"{item['client']} client messages in one {service} "
            f"session {src} -> {dst}:{port}",
            "brute_force_suspected", item["first"] or 0,
            "Brute Force | repeated attempts inside one session | "
            "interactive shell, automation client"))
    for (src, dst), item in http_auth.items():
        if item["count"] >= 15:
            path = item["paths"].most_common(1)[0][0] \
                if item["paths"] else "/login"
            findings.append(_finding(
                f"Possible HTTP login brute force: {src} -> {dst}"
                if item["count"] >= 30 else
                f"Suspicious repeated HTTP logins: {src} -> {dst}",
                f"{item['count']} authentication requests from {src} "
                f"to {dst}, mostly {path}. Credential stuffing and "
                "password guessing look like this; a broken SSO client "
                "looping is the innocent alternative.",
                "high" if item["count"] >= 30 else "medium",
                Confidence.MEDIUM if item["count"] >= 30
                else Confidence.LOW,
                f"{item['count']} auth requests {src} -> {dst} {path}",
                "brute_force" if item["count"] >= 30
                else "brute_force_suspected", item["first"] or 0,
                "Brute Force | repeated HTTP login attempts | SSO "
                "redirect loop, health checks"))
    return findings


def detect_portscan(frames):
    findings = []
    scans = defaultdict(lambda: {"ports": defaultdict(set),
                                 "hosts": set(), "first": None,
                                 "last": None, "syn": 0})
    stealth = defaultdict(lambda: {"ports": defaultdict(set),
                                   "kinds": Counter(), "first": None,
                                   "last": None, "count": 0})
    for frame in frames:
        src, dst = _src(frame), _dst(frame)
        if not src or not dst:
            continue
        port = -1
        if frame.tcp_dport >= 0 and frame.tcp_flags & 0x02 and \
                not frame.tcp_flags & 0x10:
            port = frame.tcp_dport
        elif frame.udp_dport >= 0 and frame.payload_len <= 64:
            port = frame.udp_dport
        if frame.tcp_dport >= 0 and not frame.payload:
            flags = frame.tcp_flags & 0x3F
            kind = ""
            if flags == 0x01:
                kind = "FIN"
            elif flags == 0:
                kind = "NULL"
            elif flags == 0x29:
                kind = "XMAS"
            elif flags == 0x10 and frame.tcp_dport <= 1024:
                kind = "ACK"
            if kind:
                item = stealth[src]
                item["ports"][dst].add(frame.tcp_dport)
                item["kinds"][kind] += 1
                item["count"] += 1
                if item["first"] is None:
                    item["first"] = frame.time
                item["last"] = frame.time
        if port < 0:
            continue
        item = scans[src]
        item["ports"][dst].add(port)
        item["hosts"].add(dst)
        item["syn"] += 1
        if item["first"] is None:
            item["first"] = frame.time
        item["last"] = frame.time
    for src, item in scans.items():
        widest = max((len(ports) for ports in item["ports"].values()),
                     default=0)
        duration = max(0.001, (item["last"] or 0) - (item["first"] or 0))
        vertical = widest >= 25
        horizontal = len(item["hosts"]) >= 25 and widest <= 3
        if (vertical or horizontal) and duration <= 3600:
            version = "IPv6" if ":" in src else "IPv4"
            shape = (f"{widest} distinct ports on one host" if vertical
                     else f"{len(item['hosts'])} hosts on few ports")
            findings.append(_finding(
                f"Possible {version} port scan from {src}",
                f"{src} probed {shape} in {duration:.0f} s "
                f"({item['syn']} probes). Vulnerability scanners and "
                "asset inventory do this on purpose; unscheduled, it "
                "is reconnaissance.",
                "high", Confidence.MEDIUM,
                f"{src} {shape} in {duration:.0f} s",
                "portscan", item["first"] or 0,
                "Network Service Discovery | many ports or hosts "
                "probed from one source | authorized vulnerability "
                "scan, inventory"))
    for src, item in stealth.items():
        widest = max((len(ports) for ports in item["ports"].values()),
                     default=0)
        duration = max(0.001, (item["last"] or 0) - (item["first"] or 0))
        if widest >= 15 and duration <= 3600:
            kinds = ", ".join(
                f"{kind} x{count}"
                for kind, count in item["kinds"].most_common())
            findings.append(_finding(
                f"Possible stealth port scan from {src}",
                f"{src} sent {item['count']} TCP probes without SYN "
                f"({kinds}) covering {widest} distinct ports on one "
                f"host in {duration:.0f} s. FIN, NULL, XMAS and ACK "
                "probes map open and filtered ports while avoiding "
                "SYN-based detection. A broken TCP stack or a "
                "firewall test is the legitimate alternative.",
                "high", Confidence.MEDIUM,
                f"{src} {kinds}, {widest} ports in {duration:.0f} s",
                "stealth_portscan", item["first"] or 0,
                "Network Service Discovery | FIN, NULL, XMAS or ACK "
                "probes without SYN | firewall validation, broken "
                "TCP stack"))
    return findings


def detect_ipv6_ndp(frames):
    findings = []
    ra_by_mac = defaultdict(lambda: {"count": 0, "first": None,
                                     "prefixes": set(), "srcs": set(),
                                     "times": []})
    host_prefixes = set()
    sender_macs = set()
    na_claims = defaultdict(set)
    na_counts = Counter()
    ns_counts = Counter()
    for frame in frames:
        if frame.ip6_src and ":" in frame.ip6_src:
            host_prefixes.add(":".join(frame.ip6_src.split(":")[:4]))
        if frame.eth_src:
            sender_macs.add(frame.eth_src)
        if frame.icmp_type == 134:
            item = ra_by_mac[frame.eth_src or _src(frame)]
            item["count"] += 1
            item["times"].append(frame.time)
            item["srcs"].add(_src(frame))
            if item["first"] is None:
                item["first"] = frame.time
            payload = frame.payload
            offset = 12
            while offset + 8 <= len(payload):
                opt_type = payload[offset]
                opt_len = payload[offset + 1] * 8
                if opt_len < 8:
                    break
                if opt_type == 3 and offset + 32 <= len(payload):
                    raw = payload[offset + 16:offset + 32]
                    prefix = ":".join(
                        f"{struct.unpack_from('>H', raw, i)[0]:x}"
                        for i in range(0, 16, 2))
                    item["prefixes"].add(
                        f"{prefix}/{payload[offset + 2]}")
                offset += opt_len
        elif frame.icmp_type == 136 and len(frame.payload) >= 20:
            target = frame.payload[4:20]
            target_ip = ":".join(
                f"{struct.unpack_from('>H', target, i)[0]:x}"
                for i in range(0, 16, 2))
            if frame.eth_src:
                na_claims[target_ip].add(frame.eth_src)
            na_counts[(target_ip, frame.eth_src)] += 1
        elif frame.icmp_type == 135:
            ns_counts[_src(frame)] += 1
    for mac, item in ra_by_mac.items():
        multiple = len(ra_by_mac) > 1
        if not multiple and 3 <= item["count"] < 10:
            times = sorted(item["times"])
            intervals = [b - a for a, b in zip(times, times[1:])]
            rapid = bool(intervals) and \
                sorted(intervals)[len(intervals) // 2] < 60
            unseen_prefix = any(
                ":".join(prefix.split(":")[:4]) not in host_prefixes
                for prefix in item["prefixes"])
            signals = sum((rapid, unseen_prefix,
                           len(sender_macs) <= 2))
            if signals >= 2:
                findings.append(_finding(
                    f"Suspected rogue Router Advertisement from {mac}",
                    f"{item['count']} ICMPv6 Router Advertisements "
                    f"from {mac}, the only router sender in this "
                    "capture, below the volume threshold. "
                    "Corroboration: "
                    + ", ".join(part for part, present in (
                        ("rapid interval under 60 s", rapid),
                        ("announced prefix used by no host in the "
                         "capture", unseen_prefix),
                        ("sender seen in almost no other traffic",
                         len(sender_macs) <= 2)) if present)
                    + ". A legitimate router also advertises at low "
                      "volume, so this is suspected, not claimed. "
                      "Check whether this MAC is a known gateway.",
                    "medium", Confidence.LOW,
                    f"{item['count']} RA from {mac}",
                    "rogue_ra_suspected", item["first"] or 0,
                    "Adversary-in-the-Middle | low-volume rogue IPv6 "
                    "router advertisement | legitimate router, "
                    "SLAAC test lab"))
        if item["count"] >= 10 or multiple:
            findings.append(_finding(
                f"Possible rogue Router Advertisement from {mac}",
                f"{item['count']} ICMPv6 Router Advertisements from "
                f"{mac} ({', '.join(sorted(item['srcs']))})"
                + (f" announcing {', '.join(sorted(item['prefixes']))}"
                   if item["prefixes"] else "")
                + (f". {len(ra_by_mac)} distinct senders advertise "
                   "routers in this capture, so at most the known "
                   "routers are legitimate." if multiple else
                   ". A single legitimate router also advertises; "
                   "the volume or an unknown sender is what makes "
                   "this worth checking.")
                + " A rogue RA reroutes IPv6 traffic through the "
                  "sender.",
                "high" if multiple or item["count"] >= 30 else "medium",
                Confidence.MEDIUM,
                f"{item['count']} RA from {mac}",
                "rogue_ra", item["first"] or 0,
                "Adversary-in-the-Middle | rogue IPv6 router "
                "advertisement | legitimate router, SLAAC test lab"))
    for target, macs in na_claims.items():
        if len(macs) > 1:
            findings.append(_finding(
                f"Possible NDP spoofing for {target}",
                f"{len(macs)} Ethernet addresses claim IPv6 address "
                f"{target} in Neighbor Advertisements: "
                f"{', '.join(sorted(macs))}. That is the IPv6 twin of "
                "ARP spoofing; failover and anycast are the innocent "
                "alternatives.",
                "high", Confidence.MEDIUM,
                f"{target} claimed by {', '.join(sorted(macs))}",
                "ndp_spoof", 0,
                "Adversary-in-the-Middle | NDP cache poisoning | "
                "failover, anycast, VM migration"))
    return findings


def analyze_frames(frames):
    findings = []
    findings.extend(detect_syn_flood(frames))
    findings.extend(detect_amplification(frames))
    findings.extend(detect_fragment_flood(frames))
    findings.extend(detect_brute_force(frames))
    findings.extend(detect_portscan(frames))
    findings.extend(detect_ipv6_ndp(frames))
    findings.extend(detect_name_poisoning(frames))
    findings.extend(detect_ntlm_kerberos(frames))
    findings.extend(detect_lateral_smb(frames))
    findings.extend(detect_stp(frames))
    findings.extend(detect_icmp_tunnel(frames))
    findings.extend(detect_web_attacks(frames))
    findings.extend(detect_wifi(frames))
    findings.extend(detect_exfiltration_adaptive(frames))
    try:
        from modules.tls_analysis import tls_findings
        findings.extend(tls_findings(frames)[0])
    except Exception:
        pass
    return {"findings": findings, "attack_events": [], "actions": []}


def detect_name_poisoning(frames):
    findings = []
    queries = defaultdict(set)
    answers = defaultdict(lambda: {"names": set(), "count": 0,
                                   "first": None, "clients": set(),
                                   "self_claims": 0, "protocols": set(),
                                   "unsolicited": 0})
    for frame in frames:
        port = frame.udp_dport if frame.udp_dport in (5355, 137, 5353) \
            else frame.udp_sport
        if port not in (5355, 137, 5353):
            continue
        proto = {5355: "LLMNR", 137: "NBNS", 5353: "mDNS"}[port]
        if frame.dns_qr == 0 and frame.dns_qname:
            queries[proto].add(frame.dns_qname.lower())
        elif frame.dns_qr == 1:
            item = answers[(_src(frame), frame.eth_src)]
            item["protocols"].add(proto)
            item["count"] += 1
            if frame.dns_qname:
                name = frame.dns_qname.lower()
                item["names"].add(name)
                if name not in queries[proto]:
                    item["unsolicited"] += 1
            if _src(frame) in frame.dns_answers:
                item["self_claims"] += 1
            item["clients"].add(_dst(frame))
            if item["first"] is None:
                item["first"] = frame.time
    for (src, mac), item in answers.items():
        distinct = len(item["names"])
        proto = "/".join(sorted(item["protocols"]))
        sensitive = any(name.split(".")[0] in
                        ("wpad", "isatap", "proxy", "fileserver",
                         "dc", "domaincontroller")
                        for name in item["names"])
        signals = []
        if len(item["protocols"]) >= 2:
            signals.append("answers on several name protocols")
        if item["self_claims"] >= 3:
            signals.append("answers point back to itself")
        if sensitive:
            signals.append("answers a sensitive service name")
        if item["unsolicited"] >= 3:
            signals.append("answers without a matching query")
        if len(item["clients"]) >= 3:
            signals.append("answers several clients")
        strong = distinct >= 8 or item["count"] >= 20
        degraded = not strong and item["count"] >= 3 and \
            len(signals) >= 2
        if strong or degraded:
            findings.append(_finding(
                f"Possible {proto} poisoning by {src}"
                if strong else
                f"Suspicious {proto} answers by {src}",
                f"{src} ({mac}) answered {item['count']} {proto} "
                f"queries covering {distinct} distinct names for "
                f"{len(item['clients'])} client(s). "
                + (f"Corroboration: {'; '.join(signals)}. "
                   if signals else "")
                + ("Low volume, so poisoning is suspected and not "
                   "confirmed. " if degraded else "")
                + "Answering every name lookup is the Responder "
                  "shape; a real name server answers its own names, "
                  "not all of them. Credentials sent to the fake "
                  "service can be relayed or cracked offline.",
                "high" if strong else "medium",
                Confidence.MEDIUM if strong else Confidence.LOW,
                f"{item['count']} {proto} answers, {distinct} names, "
                f"from {src}",
                "name_poisoning" if strong
                else "name_poisoning_suspected", item["first"] or 0,
                "LLMNR/NBT-NS Poisoning and SMB Relay | one host "
                "answers all local name queries | legitimate name "
                "server, lab Responder test"))
    return findings


def detect_ntlm_kerberos(frames):
    findings = []
    ntlm = defaultdict(lambda: {"types": Counter(), "first": None,
                                "targets": set()})
    kerb = defaultdict(lambda: {"as_req": 0, "as_rep_rc4": 0,
                                "tgs_req": 0, "tgs_req_rc4": 0,
                                "tgs_rep_rc4": 0, "first": None,
                                "names": set()})
    for frame in frames:
        src, dst = _src(frame), _dst(frame)
        payload = frame.payload or b""
        if b"NTLMSSP\x00" in payload:
            index = payload.index(b"NTLMSSP\x00")
            if index + 12 <= len(payload):
                msg_type = struct.unpack_from("<I", payload, index + 8)[0]
                item = ntlm[src]
                item["types"][msg_type] += 1
                item["targets"].add(dst)
                if item["first"] is None:
                    item["first"] = frame.time
        if 88 in (frame.udp_sport, frame.udp_dport,
                  frame.tcp_sport, frame.tcp_dport) and payload:
            body = payload
            if frame.tcp_sport == 88 or frame.tcp_dport == 88:
                if len(body) > 4:
                    body = body[4:]
            if not body:
                continue
            tag = body[0]
            rc4 = b"\x02\x01\x17" in body
            item = kerb[src]
            if item["first"] is None:
                item["first"] = frame.time
            for name in re.findall(rb"[A-Za-z0-9_.$-]{4,40}", body):
                text = name.decode("latin-1")
                if "/" in text or text.endswith("$"):
                    item["names"].add(text)
            if tag == 0x6A:
                item["as_req"] += 1
            elif tag == 0x6B and rc4:
                item["as_rep_rc4"] += 1
            elif tag == 0x6C:
                item["tgs_req"] += 1
                if rc4:
                    item["tgs_req_rc4"] += 1
            elif tag == 0x6D and rc4:
                item["tgs_rep_rc4"] += 1
    for src, item in ntlm.items():
        if item["types"].get(3, 0) >= 1:
            relay_shape = len(item["targets"]) >= 3
            findings.append(_finding(
                f"NTLM authentication from {src}",
                f"{src} sent {item['types'][3]} NTLM type 3 "
                f"authenticate messages to "
                f"{len(item['targets'])} target(s). NTLM hashes are "
                "not repeated here. "
                + ("One client authenticating to many targets is "
                   "compatible with relay or password spraying. "
                   if relay_shape else "")
                + "Legacy Windows authentication is the legitimate "
                  "alternative; Kerberos is preferred where possible.",
                "high" if relay_shape else "medium",
                Confidence.MEDIUM,
                f"NTLM type3 x{item['types'][3]} from {src}",
                "ntlm_auth", item["first"] or 0,
                "Forced Authentication / NTLM Relay | NTLMv2 "
                "responses captured or relayed | legacy Windows "
                "authentication"))
    for src, item in kerb.items():
        if item["tgs_req_rc4"] >= 5 or item["tgs_rep_rc4"] >= 5:
            findings.append(_finding(
                f"Possible Kerberoasting by {src}",
                f"{src} is linked to {item['tgs_req_rc4']} RC4 "
                f"TGS requests and {item['tgs_rep_rc4']} RC4 TGS "
                "replies. RC4 service tickets can be cracked offline, "
                "which is why roasting asks for them; legacy services "
                "that only support RC4 are the innocent alternative.",
                "high", Confidence.MEDIUM,
                f"RC4 TGS req {item['tgs_req_rc4']}, rep "
                f"{item['tgs_rep_rc4']}, from {src}",
                "kerberoasting", item["first"] or 0,
                "Steal or Forge Kerberos Tickets | Kerberoasting "
                "with RC4 service tickets | legacy RC4-only service"))
        if 3 <= max(item["tgs_req_rc4"], item["tgs_rep_rc4"]) < 5:
            findings.append(_finding(
                f"Suspected Kerberoasting by {src}",
                f"{src} is linked to {item['tgs_req_rc4']} RC4 "
                f"TGS requests and {item['tgs_rep_rc4']} RC4 TGS "
                "replies, below the confirmed threshold. A few "
                "RC4 service tickets are already crackable "
                "offline, and a careful roaster asks for few. "
                "Legacy RC4-only services are the innocent "
                "alternative, so this is suspected, not claimed.",
                "medium", Confidence.LOW,
                f"RC4 TGS req {item['tgs_req_rc4']}, rep "
                f"{item['tgs_rep_rc4']}, from {src}",
                "kerberoasting_suspected", item["first"] or 0,
                "Steal or Forge Kerberos Tickets | low-volume "
                "Kerberoasting with RC4 tickets | legacy "
                "RC4-only service"))
        if 6 <= item["as_req"] < 10 and len(item["names"]) >= 3:
            findings.append(_finding(
                f"Suspected Kerberos password spraying by {src}",
                f"{src} sent {item['as_req']} Kerberos AS-REQ "
                f"messages naming {len(item['names'])} distinct "
                "accounts or services, below the confirmed "
                "threshold. Slow spraying stays under volume "
                "checks on purpose. A broken client retrying "
                "logons is the alternative, so this is "
                "suspected, not claimed.",
                "medium", Confidence.LOW,
                f"{item['as_req']} AS-REQ from {src}",
                "kerberos_spray_suspected", item["first"] or 0,
                "Password Spraying | low-volume Kerberos AS-REQ "
                "across accounts | broken logon client"))
        if item["as_req"] >= 10:
            findings.append(_finding(
                f"Possible Kerberos password spraying by {src}",
                f"{src} sent {item['as_req']} Kerberos AS-REQ "
                "messages. Spraying tries few passwords against many "
                "accounts through the KDC; a broken client retrying "
                "logons is the alternative.",
                "high", Confidence.MEDIUM,
                f"{item['as_req']} AS-REQ from {src}",
                "brute_force", item["first"] or 0,
                "Password Spraying | many Kerberos AS-REQ from one "
                "source | broken logon client"))
        if 3 <= item["as_rep_rc4"] < 5:
            findings.append(_finding(
                f"Suspected AS-REP roasting involving {src}",
                f"{item['as_rep_rc4']} RC4 AS-REP messages "
                f"involve {src}, below the confirmed threshold. "
                "Accounts without pre-authentication return "
                "crackable material to anyone who asks, and few "
                "requests are enough. Old RC4-only domains are "
                "the alternative, so this is suspected, not "
                "claimed.",
                "medium", Confidence.LOW,
                f"RC4 AS-REP x{item['as_rep_rc4']} involving "
                f"{src}",
                "asrep_roasting_suspected", item["first"] or 0,
                "Steal or Forge Kerberos Tickets | low-volume "
                "AS-REP roasting without pre-authentication | "
                "legacy RC4 domain"))
        if item["as_rep_rc4"] >= 5:
            findings.append(_finding(
                f"Possible AS-REP roasting involving {src}",
                f"{item['as_rep_rc4']} RC4 AS-REP messages involve "
                f"{src}. Accounts without Kerberos pre-authentication "
                "return crackable material to anyone who asks; old "
                "RC4-only domains are the alternative explanation.",
                "high", Confidence.MEDIUM,
                f"RC4 AS-REP x{item['as_rep_rc4']} involving {src}",
                "asrep_roasting", item["first"] or 0,
                "Steal or Forge Kerberos Tickets | AS-REP roasting "
                "without pre-authentication | legacy RC4 domain"))
    return findings


_SVCCTL_UUID = bytes.fromhex("81bb7a364498f135ad3298f038001003")
_WMI_UUID = bytes.fromhex("18adf3096ad8d011a07500c04fb68820")


def detect_lateral_smb(frames):
    findings = []
    per_pair = defaultdict(lambda: {"admin": 0, "svcctl": 0, "wmi": 0,
                                    "psexec": 0, "smb": 0,
                                    "encrypted": 0, "replies": 0,
                                    "first": None})
    for frame in frames:
        payload = frame.payload or b""
        is_smb = b"\xfeSMB" in payload or b"\xffSMB" in payload
        is_encrypted = b"\xfdSMB" in payload
        is_rpc = _SVCCTL_UUID in payload or _WMI_UUID in payload
        if not is_smb and not is_rpc and not is_encrypted:
            continue
        src, dst = _src(frame), _dst(frame)
        item = per_pair[(src, dst)]
        if is_smb:
            item["smb"] += 1
        if is_encrypted and frame.tcp_dport == 445:
            item["encrypted"] += 1
        if is_encrypted and frame.tcp_sport == 445:
            per_pair[(dst, src)]["replies"] += 1
        if item["first"] is None:
            item["first"] = frame.time
        lowered = payload.lower()
        wide = payload.decode("utf-16-le", "ignore").lower()
        if any(share in wide for share in
               ("ipc$", "admin$", "c$")) or \
                any(share in lowered for share in
                    (b"ipc$", b"admin$", b"c$")):
            item["admin"] += 1
        if _SVCCTL_UUID in payload or b"svcctl" in wide.encode() or \
                "svcctl" in wide:
            item["svcctl"] += 1
        if "winmgmt" in wide or "root\\cimv2" in wide or \
                _WMI_UUID in payload:
            item["wmi"] += 1
        if "psexec" in wide or "psexesvc" in wide:
            item["psexec"] += 1
    for (src, dst), item in per_pair.items():
        if item["encrypted"] >= 30 and item["replies"] >= 10 \
                and not (item["svcctl"] or item["wmi"]
                         or item["psexec"] or item["admin"]):
            findings.append(_finding(
                f"Suspected encrypted SMB lateral movement: "
                f"{src} -> {dst}",
                f"{src} sent {item['encrypted']} SMB3 encrypted "
                f"messages to {dst}:445 with {item['replies']} "
                "encrypted replies and no plaintext share, svcctl "
                "or WMI markers to inspect. Encrypted SMB hides "
                "exactly the admin-share and service-control "
                "evidence lateral movement normally leaves, so "
                "the shape is all that remains. Encrypted file "
                "sharing, backup and software deployment produce "
                "the same shape; PsExec is not claimed.",
                "medium", Confidence.LOW,
                f"SMB3 encrypted x{item['encrypted']} {src} -> "
                f"{dst}, replies x{item['replies']}",
                "lateral_smb_suspected", item["first"] or 0,
                "Remote Services | encrypted SMB hiding admin "
                "shares and service control | encrypted file "
                "sharing, backup, deployment"))
        strong = item["svcctl"] + item["wmi"] + item["psexec"]
        if (item["admin"] >= 1 or item["smb"] >= 1) and strong >= 1 \
                or item["psexec"] >= 1:
            tools = []
            if item["svcctl"]:
                tools.append("DCERPC svcctl")
            if item["wmi"]:
                tools.append("WMI")
            if item["psexec"]:
                tools.append("PsExec service")
            findings.append(_finding(
                f"Possible SMB lateral movement: {src} -> {dst}",
                f"{src} used administrative SMB shares on {dst} "
                f"({item['admin']} admin-share references) together "
                f"with {', '.join(tools)}. That combination executes "
                "code remotely in PsExec and WMI style movement; "
                "legitimate administration and software deployment "
                "use the same pipes.",
                "high", Confidence.MEDIUM,
                f"SMB admin shares x{item['admin']}, "
                f"{', '.join(tools)}, {src} -> {dst}",
                "lateral_movement_smb", item["first"] or 0,
                "Remote Services | SMB admin shares with svcctl or "
                "WMI remote execution | legitimate administration, "
                "software deployment"))
    return findings


def detect_stp(frames):
    findings = []
    bpdu = defaultdict(lambda: {"count": 0, "roots": set(),
                                "tcn": 0, "first": None,
                                "root_priority": None,
                                "claims_root": False})
    for frame in frames:
        if frame.wifi_type >= 0:
            continue
        is_stp = frame.eth_dst == "01:80:c2:00:00:00" or \
            frame.eth_type == 0x4242
        if not is_stp:
            continue
        payload = frame.payload or b""
        item = bpdu[frame.eth_src]
        item["count"] += 1
        if item["first"] is None:
            item["first"] = frame.time
        body = payload
        if len(body) >= 3 and body[0] == 0x42 and body[1] == 0x42:
            body = body[3:]
        if len(body) >= 35:
            root = body[5:13]
            item["roots"].add(root.hex())
            item["root_priority"] = struct.unpack_from(">H", root)[0]
            root_mac = ":".join(f"{byte:02x}" for byte in root[2:8])
            if root_mac == frame.eth_src:
                item["claims_root"] = True
            if body[4] == 0x80:
                item["tcn"] += 1
    roots = set()
    for item in bpdu.values():
        roots.update(item["roots"])
    for mac, item in bpdu.items():
        strong = item["count"] >= 20 and (len(roots) > 1 or
                                          item["tcn"] >= 5 or
                                          item["count"] >= 100)
        if not strong and item["count"] >= 20 and item["claims_root"] \
                and item["root_priority"] is not None \
                and item["root_priority"] < 32768:
            findings.append(_finding(
                f"Suspected STP root claim from {mac}",
                f"{item['count']} STP BPDUs from {mac} claim root "
                f"bridge with priority {item['root_priority']}, "
                "below the default 32768, with a single root and "
                "no topology-change flood. That is the quiet way "
                "to win root election. A real root switch "
                "configured with a low priority looks identical, "
                "so this is suspected, not claimed. Check whether "
                "this MAC is a known switch.",
                "medium", Confidence.LOW,
                f"{item['count']} BPDU from {mac}, root priority "
                f"{item['root_priority']}",
                "stp_suspected", item["first"] or 0,
                "Network Denial of Service | quiet STP root claim "
                "with low priority | legitimate root switch"))
        if strong:
            findings.append(_finding(
                f"Possible STP attack from {mac}",
                f"{item['count']} STP BPDUs came from {mac}, with "
                f"{len(roots)} distinct root bridge IDs in the "
                f"capture and {item['tcn']} topology-change flags. "
                "Forged BPDUs can claim root and reroute or loop "
                "traffic; a real switch topology change is the "
                "legitimate alternative.",
                "high", Confidence.MEDIUM,
                f"{item['count']} BPDU from {mac}, {len(roots)} roots",
                "stp_attack", item["first"] or 0,
                "Network Denial of Service | forged STP BPDUs "
                "claiming root bridge | legitimate topology change"))
    return findings


def _entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    import math
    return -sum((count / total) * math.log2(count / total)
                for count in counts.values())


def detect_icmp_tunnel(frames):
    findings = []
    flows = defaultdict(lambda: {"count": 0, "bytes": 0, "first": None,
                                 "sample": b"", "replies": 0,
                                 "sizes": set()})
    for frame in frames:
        if frame.icmp_type in (8, 128):
            item = flows[(_src(frame), _dst(frame))]
            item["count"] += 1
            item["bytes"] += frame.payload_len
            item["sizes"].add(frame.payload_len)
            if item["first"] is None:
                item["first"] = frame.time
            if len(item["sample"]) < 8192:
                item["sample"] += frame.payload[:1024]
        elif frame.icmp_type in (0, 129):
            flows[(_dst(frame), _src(frame))]["replies"] += 1
    for (src, dst), item in flows.items():
        if item["count"] < 20:
            continue
        average = item["bytes"] / item["count"]
        entropy = _entropy(item["sample"])
        small_chunk = item["count"] >= 50 and \
            item["bytes"] >= 4000 and 32 <= average < 200 and \
            entropy >= 5.5 and len(item["sizes"]) >= 5
        if average >= 200 and entropy >= 6.5 or small_chunk:
            strong = average >= 200 and entropy >= 6.5
            findings.append(_finding(
                f"Possible ICMP tunnel: {src} -> {dst}"
                if strong else
                f"Suspicious ICMP data channel: {src} -> {dst}",
                f"{item['count']} ICMP echo requests from {src} to "
                f"{dst} carry {item['bytes']} payload bytes, averaging "
                f"{average:.0f} bytes with entropy {entropy:.1f}. "
                "Normal ping payloads are small and patterned; "
                "sustained variable-size high-entropy echo data is "
                "how ptunnel and similar tools move traffic, "
                "including when split into small chunks. "
                + ("Chunked evidence is weaker, so a tunnel is "
                   "suspected and not confirmed. "
                   if not strong else "")
                + "Large MTU diagnostics are the innocent "
                  "alternative.",
                "high" if strong else "medium",
                Confidence.MEDIUM if strong else Confidence.LOW,
                f"{item['count']} echo requests, avg {average:.0f} "
                f"bytes, entropy {entropy:.1f}, {src} -> {dst}",
                "icmp_tunnel" if strong
                else "icmp_tunnel_suspected", item["first"] or 0,
                "Protocol Tunneling | data inside ICMP echo payloads "
                "| MTU diagnostics, monitoring with large pings"))
    return findings


_WEB_PATTERNS = [
    ("sql_injection", re.compile(
        rb"(?i)(\bunion\s+(all\s+)?select\b|\bor\s+1\s*=\s*1\b|"
        rb"\band\s+sleep\s*\(|benchmark\s*\(|information_schema|"
        rb"'\s*or\s*'|;\s*drop\s+table\b|xp_cmdshell)")),
    ("xss", re.compile(
        rb"(?i)(<script[\s>]|javascript:|onerror\s*=|onload\s*=|"
        rb"<svg[\s>]|<img[^>]+onerror|document\.cookie)")),
    ("path_traversal", re.compile(
        rb"(?i)(\.\./|\.\.\\|%2e%2e[%2f\\]|/etc/passwd|"
        rb"c:\\windows\\win\.ini|boot\.ini)")),
    ("webshell", re.compile(
        rb"(?i)(cmd=|shell=|exec=|passthru|system\s*\(|eval\s*\(|"
        rb"base64_decode\s*\(|/c99\.php|/r57\.php|/wso\.php|"
        rb"antSword|behinder|godzilla|uploads?/[^ ]*\.php|"
        rb"/(shell|wshell|webshell|backdoor)\.php)")),
    ("log4shell", re.compile(
        rb"(?i)(\$\{jndi:(ldap|rmi|dns|ldaps)://|\$\{\$\{)")),
    ("command_injection", re.compile(
        rb"(?i)(;\s*(cat|id|whoami|uname|wget|curl)\b|"
        rb"\|\s*(cat|id|whoami)\b|\$\((id|whoami|cat)\))")),
]
_OFFENSIVE_UA = re.compile(
    rb"(?i)(sqlmap|nikto|nmap|masscan|zgrab|hydra|dirbuster|gobuster|"
    rb"ffuf|wpscan|nuclei|metasploit|burp|acunetix|nessus|openvas|"
    rb"python-requests|go-http-client|curl/|wget/)")


def detect_web_attacks(frames):
    findings = []
    hits = defaultdict(lambda: {"count": 0, "first": None,
                                "examples": []})
    agents = defaultdict(lambda: {"count": 0, "first": None,
                                  "agent": ""})
    import urllib.parse
    for frame in frames:
        payload = frame.payload or b""
        if not payload.startswith((b"GET ", b"POST ", b"PUT ",
                                    b"DELETE ", b"HEAD ", b"OPTIONS ",
                                    b"PATCH ")):
            continue
        src, dst = _src(frame), _dst(frame)
        head, _sep, body = payload[:8192].partition(b"\r\n\r\n")
        request_line = head.split(b"\r\n")[0]
        decoded = urllib.parse.unquote_to_bytes(
            (request_line + b" " + body).replace(b"+", b" "))
        header_lines = [line for line in head.split(b"\r\n")[1:]
                        if re.match(
                            rb"(?i)(cookie|referer|x-forwarded-for|"
                            rb"x-original-url|x-rewrite-url|"
                            rb"user-agent)\s*:", line)]
        header_text = urllib.parse.unquote_to_bytes(
            b" ".join(header_lines).replace(b"+", b" "))
        full = urllib.parse.unquote_to_bytes(
            payload[:8192].replace(b"+", b" "))
        for pattern, regex in _WEB_PATTERNS:
            target = full if pattern == "log4shell" else decoded
            in_headers = pattern in ("sql_injection", "xss",
                                     "path_traversal") and \
                bool(header_text) and regex.search(header_text)
            if regex.search(target) or in_headers:
                item = hits[(pattern, src, dst)]
                item["count"] += 1
                if item["first"] is None:
                    item["first"] = frame.time
                if len(item["examples"]) < 2:
                    line = payload.split(b"\r\n")[0][:160]
                    item["examples"].append(
                        line.decode("latin-1", "replace"))
        match = re.search(rb"(?im)^User-Agent:\s*([^\r\n]+)", payload)
        if match and _OFFENSIVE_UA.search(match.group(1)):
            agent = match.group(1).decode("latin-1", "replace")[:80]
            item = agents[(src, dst, agent.split("/")[0])]
            item["count"] += 1
            item["agent"] = agent
            if item["first"] is None:
                item["first"] = frame.time
    labels = {"sql_injection": "SQL injection", "xss": "XSS",
              "path_traversal": "path traversal",
              "webshell": "webshell", "log4shell": "Log4Shell",
              "command_injection":
              "command injection"}
    for (pattern, src, dst), item in hits.items():
        findings.append(_finding(
            f"Possible {labels[pattern]}: {src} -> {dst}",
            f"{item['count']} HTTP requests from {src} to {dst} match "
            f"{labels[pattern]} patterns. Example: "
            f"{item['examples'][0] if item['examples'] else ''}. "
            "Authorized testing and WAF validation generate the same "
            "requests; unscheduled, this is an attack attempt. "
            "Success is not claimed from the request alone.",
            "high" if item["count"] >= 5 else "medium",
            Confidence.MEDIUM,
            f"{item['count']} {labels[pattern]} requests {src} -> {dst}",
            pattern, item["first"] or 0,
            f"Exploit Public-Facing Application | {labels[pattern]} "
            "in HTTP requests | authorized pentest, WAF testing"))
    for (src, dst, _tool), item in agents.items():
        strong = any(tool in item["agent"].lower() for tool in
                     ("sqlmap", "nikto", "hydra", "metasploit", "nuclei",
                      "wpscan", "acunetix", "nessus"))
        if strong or item["count"] >= 20:
            findings.append(_finding(
                f"Offensive tool user-agent from {src}",
                f"{src} sent {item['count']} requests to {dst} with "
                f"user-agent {item['agent']}. That tool identifies "
                "itself; authorized scanning is the legitimate "
                "explanation.",
                "medium", Confidence.HIGH,
                f"{item['count']} requests, UA {item['agent']}",
                "offensive_tool", item["first"] or 0,
                "Active Scanning | offensive tool user-agent | "
                "authorized vulnerability scan"))
    return findings


def detect_wifi(frames):
    findings = []
    deauth = defaultdict(lambda: {"count": 0, "first": None,
                                  "targets": set(), "reasons": Counter()})
    aps = defaultdict(dict)
    handshakes = defaultdict(lambda: {"messages": set(), "first": None,
                                      "count": 0})
    for frame in frames:
        if frame.wifi_type < 0:
            continue
        if frame.wifi_type == 0 and frame.wifi_subtype in (12, 10):
            item = deauth[frame.eth_src]
            item["count"] += 1
            item["targets"].add(frame.eth_dst)
            item["reasons"][frame.wifi_reason] += 1
            if item["first"] is None:
                item["first"] = frame.time
        if frame.wifi_type == 0 and frame.wifi_subtype in (8, 5) and \
                frame.wifi_ssid:
            aps[frame.wifi_ssid][frame.wifi_bssid or frame.eth_src] = {
                "channel": frame.wifi_channel,
                "security": frame.wifi_security,
                "when": frame.time}
        if frame.wifi_eapol > 0:
            key = tuple(sorted([frame.eth_src, frame.eth_dst]))
            item = handshakes[key]
            item["messages"].add(frame.wifi_eapol)
            item["count"] += 1
            if item["first"] is None:
                item["first"] = frame.time
    for mac, item in deauth.items():
        if 8 <= item["count"] < 20 and len(item["targets"]) == 1 \
                and "ff:ff:ff:ff:ff:ff" not in item["targets"]:
            target = next(iter(item["targets"]))
            findings.append(_finding(
                f"Suspected targeted Wi-Fi deauthentication "
                f"from {mac}",
                f"{item['count']} deauthentication or "
                f"disassociation frames from {mac} all target one "
                f"client, {target}, below the flood threshold. "
                "Aimed deauth kicks one victim off to force a "
                "handshake or an evil twin join without flooding "
                "the channel. Band steering and a sticky client "
                "being moved are the legitimate alternatives, so "
                "this is suspected, not claimed.",
                "medium", Confidence.LOW,
                f"{item['count']} deauth frames from {mac} to "
                f"{target}",
                "wifi_deauth_suspected", item["first"] or 0,
                "Network Denial of Service | targeted Wi-Fi "
                "deauthentication of one client | band steering, "
                "sticky client roaming"))
        if item["count"] >= 20:
            broadcast = "ff:ff:ff:ff:ff:ff" in item["targets"]
            findings.append(_finding(
                f"Possible Wi-Fi deauthentication flood from {mac}",
                f"{item['count']} deauthentication or disassociation "
                f"frames from {mac} targeted "
                f"{len(item['targets'])} address(es)"
                + (", including broadcast" if broadcast else "")
                + f", reasons {dict(item['reasons'])}. That volume "
                  "kicks clients off an AP and often precedes "
                  "handshake capture or an evil twin. A controller "
                  "restart or band steering burst is the legitimate "
                  "alternative.",
                "high", Confidence.MEDIUM,
                f"{item['count']} deauth frames from {mac}",
                "wifi_deauth", item["first"] or 0,
                "Network Denial of Service | Wi-Fi deauthentication "
                "flood | controller restart, band steering"))
    for ssid, bssids in aps.items():
        if len(bssids) < 2:
            continue
        securities = {item["security"] for item in bssids.values()
                      if item["security"]}
        channels = {item["channel"] for item in bssids.values()
                    if item["channel"] >= 0}
        if len(securities) > 1 or len(bssids) >= 3:
            detail = ", ".join(
                f"{bssid} ch{item['channel']} {item['security']}"
                for bssid, item in sorted(bssids.items()))
            findings.append(_finding(
                f"Possible evil twin for SSID {ssid}",
                f"SSID {ssid} is advertised by {len(bssids)} BSSIDs "
                f"({detail}) with "
                f"{'different security settings' if len(securities) > 1 else 'many radios'}. "
                "Enterprise WLANs legitimately use many BSSIDs for one "
                "SSID; a mismatched security profile or one unknown "
                "BSSID is the evil-twin shape.",
                "high" if len(securities) > 1 else "medium",
                Confidence.MEDIUM,
                f"SSID {ssid}: {detail}",
                "evil_twin", min(item["when"]
                                 for item in bssids.values()),
                "Rogue Access Point | evil twin SSID with mismatched "
                "security | enterprise multi-AP WLAN"))
    for pair, item in handshakes.items():
        complete = item["messages"] >= {1, 2, 3, 4}
        findings.append(_finding(
            f"WPA handshake {'complete' if complete else 'partial'}: "
            f"{pair[0]} <-> {pair[1]}",
            f"{item['count']} EAPOL key messages between {pair[0]} "
            f"and {pair[1]}, messages "
            f"{sorted(item['messages'])} of the 4-way handshake seen. "
            + ("A complete handshake can be attacked offline against "
               "weak passphrases. " if complete else "")
            + "Normal client association produces the same exchange.",
            "medium" if complete else "low", Confidence.HIGH,
            f"EAPOL messages {sorted(item['messages'])} "
            f"{pair[0]} <-> {pair[1]}",
            "wpa_handshake", item["first"] or 0,
            "Steal or Forge Authentication Certificates | WPA "
            "handshake capture for offline cracking | normal "
            "association"))
    return findings


def detect_exfiltration_adaptive(frames):
    findings = []
    pairs = defaultdict(lambda: {"bytes": Counter(), "first": None,
                                 "packets": Counter()})
    for frame in frames:
        src, dst = _src(frame), _dst(frame)
        if not src or not dst or src == dst:
            continue
        key = tuple(sorted([src, dst]))
        item = pairs[key]
        item["bytes"][(src, dst)] += frame.payload_len
        item["packets"][(src, dst)] += 1
        if item["first"] is None:
            item["first"] = frame.time
    pair_totals = {key: sum(item["bytes"].values())
                   for key, item in pairs.items()}
    by_source = defaultdict(lambda: {"destinations": {},
                                     "received": 0, "first": None})
    for (first_ip, second_ip), item in pairs.items():
        for src, dst in ((first_ip, second_ip),
                         (second_ip, first_ip)):
            sent = item["bytes"].get((src, dst), 0)
            if sent >= 512 * 1024 and not _is_private(dst):
                entry = by_source[src]
                entry["destinations"][dst] = sent
                entry["received"] += item["bytes"].get((dst, src), 0)
                if entry["first"] is None:
                    entry["first"] = item["first"]
    for src, entry in by_source.items():
        destinations = entry["destinations"]
        total = sum(destinations.values())
        ratio = total / max(1, entry["received"])
        if len(destinations) >= 5 and total >= 10 * 1024 * 1024 \
                and ratio >= 5:
            findings.append(_finding(
                f"Suspected fan-out data exfiltration from {src}",
                f"{src} sent {total} payload bytes spread across "
                f"{len(destinations)} external destinations, each "
                "below the per-pair threshold, and received "
                f"{entry['received']} back, a {ratio:.0f}:1 ratio. "
                "Splitting one transfer across many destinations "
                "evades per-pair volume checks. Backups to "
                "several endpoints, peer-to-peer seeding and "
                "media publishing are the legitimate "
                "alternatives, so this is suspected, not "
                "confirmed exfiltration.",
                "medium", Confidence.LOW,
                f"{total} bytes from {src} to "
                f"{len(destinations)} destinations, "
                f"{entry['received']} back",
                "exfiltration_fanout", entry["first"] or 0,
                "Exfiltration Over Alternative Protocol | bulk "
                "transfer split across many destinations | "
                "multi-endpoint backup, peer-to-peer seeding"))
    
    sorted_totals = sorted(pair_totals.values())
    for (first_ip, second_ip), item in pairs.items():
        if len(sorted_totals) > 1:
            own = pair_totals[(first_ip, second_ip)]
            pos = bisect_left(sorted_totals, own)
            k = (len(sorted_totals) - 1) // 2
            median_total = sorted_totals[k] if k < pos else sorted_totals[k + 1]
        else:
            median_total = 0
        threshold = max(5 * 1024 * 1024, median_total * 20)
        for src, dst in ((first_ip, second_ip), (second_ip, first_ip)):
            sent = item["bytes"].get((src, dst), 0)
            received = item["bytes"].get((dst, src), 0)
            if sent < threshold:
                continue
            if _is_private(dst) and not _is_private(src):
                continue
            ratio = sent / max(1, received)
            if ratio < 5:
                continue
            findings.append(_finding(
                f"Possible data exfiltration: {src} -> {dst}",
                f"{src} sent {sent} payload bytes to {dst} and "
                f"received {received} back, a {ratio:.0f}:1 ratio. "
                f"The adaptive threshold for this capture is "
                f"{threshold:.0f} bytes, from a median pair volume of "
                f"{median_total:.0f} bytes, so this flow is an outlier "
                "for this network, not just large. Backups, uploads "
                "and media publishing are the legitimate alternatives.",
                "high", Confidence.MEDIUM,
                f"{sent} bytes {src} -> {dst}, {received} back, "
                f"threshold {threshold:.0f}",
                "exfiltration", item["first"] or 0,
                "Exfiltration Over Alternative Protocol | one-way "
                "bulk transfer far above capture baseline | backup, "
                "upload, media publishing"))
    return findings


def detect_fragment_flood(frames):
    findings = []
    per_dst = defaultdict(lambda: {"count": 0, "bytes": 0,
                                   "sources": set(), "first": None})
    for frame in frames:
        if frame.ip_frag_offset or frame.ip_frag_more:
            item = per_dst[_dst(frame)]
            item["count"] += 1
            item["bytes"] += frame.payload_len
            item["sources"].add(_src(frame))
            if item["first"] is None:
                item["first"] = frame.time
    for dst, item in per_dst.items():
        if item["count"] >= 500:
            findings.append(_finding(
                f"Possible fragmented flood against {dst}",
                f"{item['count']} IP fragments ({item['bytes']} "
                f"payload bytes) targeted {dst} from "
                f"{len(item['sources'])} sources. Fragmented "
                "amplification responses and fragment floods look "
                "like this; a path with a small MTU fragments "
                "legitimate traffic too, but not at this volume to "
                "one host.",
                "high", Confidence.MEDIUM,
                f"{item['count']} fragments to {dst}",
                "amplification", item["first"] or 0,
                "Network Denial of Service | fragmented reflection "
                "flood | small-MTU path"))
    return findings
