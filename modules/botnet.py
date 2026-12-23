import ipaddress
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone

from modules import Confidence, Finding

MODULE_ID = "botnet"

KNOWN_TCP_PORTS = {
    21, 22, 23, 25, 49, 53, 80, 88, 110, 143, 389, 443, 445, 465,
    502, 554, 587, 631, 636, 853, 993, 995, 1194, 1883, 2049, 3128,
    3306, 3389, 4840, 5060, 5432, 5671, 5672, 5900, 5901, 5902,
    6379, 6667, 8000, 8080, 8883, 8888, 9200, 27017, 50051,
}
KNOWN_UDP_PORTS = {
    53, 67, 68, 69, 88, 123, 137, 138, 161, 162, 389, 443, 500,
    514, 1194, 1434, 1812, 1813, 1900, 2055, 3478, 3702, 4433,
    4500, 4739, 4789, 5060, 5353, 5355, 5349, 5678, 5683, 6081,
    51820, 47808,
}
AUTH_PORTS = {21, 22, 23, 139, 445, 1433, 3306, 3389, 5432, 5900}
HTTP_REQUEST = re.compile(
    rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) ([^ \r\n]+) HTTP/1\.[01]")
IRC_LINE = re.compile(
    rb"(?m)^(NICK|USER|JOIN|PART|PRIVMSG|NOTICE|PING|PONG|MODE) "
    rb"([^\r\n]{1,200})")


def _stamp(epoch):
    try:
        return datetime.fromtimestamp(
            float(epoch), tz=timezone.utc).strftime("%H:%M:%S UTC")
    except Exception:
        return "?"


def _median(values):
    return statistics.median(values) if values else 0


def _bursts(events):
    bursts = []
    for when, size in sorted(events):
        if bursts and when - bursts[-1][0] <= 2.0:
            start, total, count = bursts[-1]
            bursts[-1] = (start, total + size, count + 1)
        else:
            bursts.append((when, size, 1))
    return bursts


def _periodic_candidates(frames, named_destinations):
    flows = defaultdict(list)
    seen = set()
    tcp_initiators = set()
    udp_first_sender = {}
    for frame in frames:
        src = frame.ip_src or frame.ip6_src
        dst = frame.ip_dst or frame.ip6_dst
        if not src or not dst:
            continue
        if frame.tcp_sport >= 0 and frame.tcp_flags == 0x02:
            tcp_initiators.add((src, frame.tcp_sport, dst, frame.tcp_dport))
        elif frame.udp_sport >= 0 and frame.payload_len:
            pair = tuple(sorted([(src, frame.udp_sport),
                                 (dst, frame.udp_dport)]))
            if pair not in udp_first_sender:
                udp_first_sender[pair] = (src, frame.udp_sport)
    for frame in frames:
        src = frame.ip_src or frame.ip6_src
        dst = frame.ip_dst or frame.ip6_dst
        if not src or not dst or not frame.payload_len:
            continue
        try:
            destination = ipaddress.ip_address(dst)
        except ValueError:
            destination = None
        if destination is not None and (
                destination.is_multicast or destination.is_unspecified
                or str(destination) == "255.255.255.255"):
            continue
        if frame.tcp_sport >= 0:
            if frame.tcp_dport == 443 and not HTTP_REQUEST.match(
                    bytes(frame.payload[:512])):
                continue
            if (dst, frame.tcp_dport, src, frame.tcp_sport) in tcp_initiators:
                continue
            protocol = "TCP"
            port = frame.tcp_dport
            identity = (src, dst, frame.tcp_sport, port,
                        frame.tcp_seq, frame.payload_len,
                        bytes(frame.payload[:64]))
        elif frame.udp_sport >= 0:
            if frame.udp_dport in (53, 67, 68, 137, 138, 1900,
                                   5353, 5355):
                continue
            pair = tuple(sorted([(src, frame.udp_sport),
                                 (dst, frame.udp_dport)]))
            if udp_first_sender.get(pair) not in (None, (src, frame.udp_sport)):
                continue
            protocol = "UDP"
            port = frame.udp_dport
            identity = (src, dst, frame.udp_sport, port,
                        round(frame.time, 2), frame.payload_len,
                        bytes(frame.payload[:64]))
        else:
            continue
        if identity in seen:
            continue
        seen.add(identity)
        flows[(frame.eth_src, src, dst, protocol, port)].append(
            (frame.time, frame.payload_len, bytes(frame.payload[:512])))
    candidates = []
    for (mac, src, dst, protocol, port), events in flows.items():
        bursts = _bursts([(when, size) for when, size, _ in events])
        if len(bursts) < 8:
            continue
        times = [item[0] for item in bursts]
        intervals = [later - earlier
                     for earlier, later in zip(times, times[1:])
                     if later - earlier > 1.0]
        if len(intervals) < 7:
            continue
        median_interval = _median(intervals)
        if median_interval < 2.0:
            continue
        deviations = [abs(value - median_interval) for value in intervals]
        mad_ratio = _median(deviations) / median_interval
        tolerance = max(1.0, median_interval * 0.20)
        regular = sum(1 for value in intervals
                      if abs(value - median_interval) <= tolerance)
        regular_fraction = regular / len(intervals)
        jittered = mad_ratio > 0.20 and regular_fraction < 0.75
        if jittered and mad_ratio > 0.30:
            continue
        sizes = [item[1] for item in bursts]
        median_size = _median(sizes)
        size_tolerance = max(64, median_size * 0.50)
        fixed_fraction = sum(
            1 for size in sizes
            if abs(size - median_size) <= size_tolerance) / len(sizes)
        payloads = [payload for _, _, payload in events if payload]
        readable_http = any(HTTP_REQUEST.search(payload)
                            for payload in payloads[:20])
        signals = []
        if dst not in named_destinations:
            signals.append("no DNS name or TLS SNI for the destination "
                           "anywhere in the capture")
        known_ports = KNOWN_TCP_PORTS if protocol == "TCP" \
            else KNOWN_UDP_PORTS
        if port not in known_ports:
            signals.append(f"non-standard {protocol} port {port}")
        if median_size <= 1024 and fixed_fraction >= 0.70:
            signals.append(f"small, near-fixed payload size "
                           f"(median {median_size:.0f} bytes)")
        if len(bursts) >= 15:
            signals.append(f"sustained for {len(bursts)} bursts")
        if readable_http and port == 443:
            signals.append("cleartext HTTP on the TLS port 443, "
                           "not a TLS record")
        if not readable_http and port not in known_ports:
            signals.append("opaque payload, not a readable application "
                           "protocol")
        if jittered and len(signals) < 3:
            continue
        candidates.append({
            "mac": mac, "src": src, "dst": dst, "protocol": protocol,
            "port": port, "bursts": len(bursts), "when": times[0],
            "median_interval": median_interval,
            "regular": regular, "intervals": len(intervals),
            "median_size": median_size, "signals": signals,
            "readable_http": readable_http,
            "jittered": jittered, "mad_ratio": mad_ratio,
        })
    candidates.sort(key=lambda item: (-len(item["signals"]),
                                      -item["bursts"]))
    return candidates


def analyze_frames(frames, named_destinations=None):
    named_destinations = set(named_destinations or ())
    findings = []
    attack_events = []
    actions = []
    candidates = _periodic_candidates(frames, named_destinations)
    shown_candidates = candidates[:12]
    for item in shown_candidates:
        auth_service = item["protocol"] == "TCP" and \
            item["port"] in AUTH_PORTS
        is_c2 = len(item["signals"]) >= 3 and \
            not item.get("jittered") and not auth_service
        pattern = "c2_beacon" if is_c2 else "periodic_beacon"
        title = (f"Possible C2 beaconing: {item['src']} -> "
                 f"{item['dst']}:{item['port']}" if is_c2 else
                 f"Periodic beaconing: {item['src']} -> "
                 f"{item['dst']}:{item['port']}")
        description = (
            f"{item['bursts']} small {item['protocol']} bursts to "
            f"{item['dst']}:{item['port']} with median interval "
            f"{item['median_interval']:.1f} s "
            f"({item['regular']}/{item['intervals']} regular intervals, "
            f"median burst {item['median_size']:.0f} bytes).")
        if is_c2:
            description += (" Independent signals: "
                            + "; ".join(item["signals"])
                            + ". Together that is the C2 beacon shape; "
                            "content and endpoint ownership are not "
                            "proven by timing alone. Legitimate "
                            "telemetry, update checks and sync clients "
                            "are the alternative.")
        elif auth_service:
            description += (" The destination is an authentication "
                            "service, so repeated short connections "
                            "are explained first as login attempts or "
                            "brute force, not C2 beaconing. "
                            "Independent signals: "
                            + "; ".join(item["signals"]) + ".")
        elif item.get("jittered"):
            description += (" High timing jitter (MAD/median "
                            f"{item['mad_ratio']:.2f}), so this stays "
                            "periodic only and C2 is not claimed. "
                            "Independent signals: "
                            + "; ".join(item["signals"])
                            + ". Legitimate telemetry, update checks "
                            "and sync clients are the alternative.")
        else:
            description += (" Beacon pattern; regularity alone does "
                            "not claim C2, because updates, telemetry "
                            "and sync are periodic too.")
        findings.append(Finding(
            title=title, description=description,
            severity="high" if is_c2 else "medium",
            confidence=Confidence.MEDIUM, module=MODULE_ID,
            evidence=(f"{item['src']} -> {item['dst']}:{item['port']} "
                      f"{item['protocol']} x{item['bursts']}, median "
                      f"{item['median_interval']:.1f} s"),
            pattern=pattern, timestamp=_stamp(item["when"]),
            interpretation=(
                "C2 beaconing | periodic small bursts plus independent "
                "signals | telemetry, update checks, sync clients"
                if is_c2 else
                "Periodic beaconing | regular small bursts | updates, "
                "telemetry, sync clients")))
        actions.append((item["mac"], item["src"], item["when"],
                        f"{'possible C2 beaconing' if is_c2 else 'periodic beaconing'}: "
                        f"{item['bursts']} {item['protocol']} bursts to "
                        f"{item['dst']}:{item['port']} every "
                        f"~{item['median_interval']:.0f} s",
                        Confidence.MEDIUM))
        if is_c2:
            attack_events.append(("Possible C2 beaconing", item["src"],
                                  item["dst"]))
    fleet_groups = defaultdict(list)
    for item in candidates:
        if item.get("jittered") or item["port"] in AUTH_PORTS:
            continue
        fleet_groups[(item["dst"], item["protocol"], item["port"])].append(item)
    for (dst, protocol, port), group in fleet_groups.items():
        hosts = {item["src"] for item in group}
        periods = sorted(item["median_interval"] for item in group)
        if len(hosts) >= 3 and periods[-1] <= periods[0] * 1.5 + 1:
            host_list = ", ".join(sorted(hosts))
            when = min(item["when"] for item in group)
            findings.append(Finding(
                title=(f"Possible botnet/C2 beaconing: {len(hosts)} "
                       f"devices -> {dst}:{port}"),
                description=(
                    f"{len(hosts)} distinct devices ({host_list}) send "
                    f"periodic {protocol} bursts to {dst}:{port} with "
                    f"similar periods ({periods[0]:.0f}-"
                    f"{periods[-1]:.0f} s). Shared destination plus "
                    "shared clock is the botnet shape. A managed fleet "
                    "with a common telemetry endpoint is the "
                    "legitimate alternative."),
                severity="high", confidence=Confidence.MEDIUM,
                module=MODULE_ID,
                evidence=(f"{host_list} -> {dst}:{port} {protocol}, "
                          f"periods {periods[0]:.1f}-{periods[-1]:.1f} s"),
                pattern="botnet_beacon", timestamp=_stamp(when),
                interpretation=("Botnet/C2 beaconing | several hosts, "
                                "one destination, one clock | managed "
                                "fleet telemetry, common update server")))
            attack_events.append(("Possible botnet/C2 beaconing",
                                  host_list, dst))
    hosts = defaultdict(lambda: {
        "mac": "", "destinations": set(), "syn_pairs": set(),
        "syn_attempts": 0, "smtp_destinations": set(),
        "smtp_attempts": 0, "submission_destinations": set(),
        "dns_queries": 0, "dns_names": set(), "first": None,
        "irc_commands": Counter(), "irc_destinations": set(),
        "http_nonstandard": Counter(), "http_encoded": 0,
    })
    synack_pairs = set()
    for frame in frames:
        src = frame.ip_src or frame.ip6_src
        dst = frame.ip_dst or frame.ip6_dst
        if frame.tcp_sport >= 0 and frame.tcp_flags & 0x12 == 0x12:
            synack_pairs.add((dst, src, frame.tcp_sport))
        if not src or not dst:
            continue
        host = hosts[src]
        if frame.eth_src and not host["mac"]:
            host["mac"] = frame.eth_src
        if host["first"] is None or frame.time < host["first"]:
            host["first"] = frame.time
        host["destinations"].add(dst)
        if frame.tcp_sport >= 0 and frame.tcp_flags == 0x02:
            host["syn_attempts"] += 1
            host["syn_pairs"].add((dst, frame.tcp_dport))
            if frame.tcp_dport == 25:
                host["smtp_attempts"] += 1
                host["smtp_destinations"].add(dst)
        if frame.tcp_dport == 587 and frame.payload_len:
            host["submission_destinations"].add(dst)
        if frame.udp_dport == 53 and frame.dns_qname:
            host["dns_queries"] += 1
            host["dns_names"].add(frame.dns_qname.lower())
        if frame.tcp_sport >= 0 and frame.payload:
            payload = bytes(frame.payload)
            for command, _rest in IRC_LINE.findall(payload):
                host["irc_commands"][command.decode("ascii")] += 1
                host["irc_destinations"].add(dst)
            match = HTTP_REQUEST.search(payload)
            if match:
                if frame.tcp_dport not in (80, 8000, 8080, 8888, 3128):
                    host["http_nonstandard"][(dst, frame.tcp_dport)] += 1
                target = match.group(2)
                query = target.split(b"?", 1)[1] if b"?" in target else b""
                if len(query) >= 64 and re.fullmatch(
                        rb"[0-9a-fA-F%._~!$&'()*+,;=:@/-]+", query):
                    host["http_encoded"] += 1
    beacon_hosts = Counter(item["src"] for item in candidates
                           if len(item["signals"]) >= 3
                           and not item.get("jittered")
                           and item["port"] not in AUTH_PORTS)
    for src, host in hosts.items():
        signals = []
        strong = []
        if len(host["destinations"]) >= 100:
            signals.append(f"fan-out to {len(host['destinations'])} "
                           "destinations")
        failed_pairs = {(dst, port) for dst, port in host["syn_pairs"]
                        if (src, dst, port) not in synack_pairs}
        failed_fraction = (len(failed_pairs) / len(host["syn_pairs"])
                           if host["syn_pairs"] else 0)
        if host["syn_attempts"] >= 500 and len(failed_pairs) >= 50 \
                and failed_fraction >= 0.70:
            text = (f"{host['syn_attempts']} TCP connection attempts, "
                    f"{len(failed_pairs)} destination ports with no "
                    f"SYN-ACK ({failed_fraction:.0%} of attempted "
                    "destination ports)")
            signals.append(text)
            strong.append(text)
        smtp_fanout = (len(host["smtp_destinations"]) >= 50
                       or host["smtp_attempts"] >= 1000)
        if smtp_fanout:
            text = (f"SMTP fan-out: {host['smtp_attempts']} connection "
                    f"attempts to {len(host['smtp_destinations'])} "
                    "destinations on port 25")
            signals.append(text)
            strong.append(text)
            findings.append(Finding(
                title=f"Possible spam-bot SMTP fan-out: {src}",
                description=(
                    f"{src} attempts SMTP delivery at bot scale: "
                    f"{host['smtp_attempts']} SYN attempts to "
                    f"{len(host['smtp_destinations'])} destinations on "
                    "port 25. A normal workstation submits through a "
                    "small number of configured servers; direct "
                    "fan-out to many MX-style destinations is the "
                    "spam-bot shape. A legitimate mail relay is the "
                    "alternative."),
                severity="high", confidence=Confidence.MEDIUM,
                module=MODULE_ID,
                evidence=(f"{src} -> port 25 x{host['smtp_attempts']}, "
                          f"{len(host['smtp_destinations'])} destinations"),
                pattern="smtp_spam_fanout",
                timestamp=_stamp(host["first"] or 0),
                interpretation=("Spam bot | direct SMTP fan-out to many "
                                "destinations | legitimate mail relay, "
                                "mailing-list server")))
            attack_events.append(("Possible spam-bot SMTP fan-out", src,
                                  "many SMTP destinations"))
            actions.append((host["mac"], src, host["first"] or 0,
                            "possible spam-bot SMTP fan-out: "
                            f"{host['smtp_attempts']} attempts to "
                            f"{len(host['smtp_destinations'])} "
                            "destinations on port 25",
                            Confidence.MEDIUM))
        if host["dns_queries"] >= 5000 and len(host["dns_names"]) >= 500:
            signals.append(f"DNS volume: {host['dns_queries']} queries "
                           f"for {len(host['dns_names'])} distinct names")
        if beacon_hosts[src] >= 2:
            text = (f"{beacon_hosts[src]} independent possible C2 "
                    "beacon destinations")
            signals.append(text)
            strong.append(text)
        elif beacon_hosts[src] == 1:
            signals.append("one possible C2 beacon destination")
        irc_shape = (host["irc_commands"].get("JOIN", 0) >= 1
                     and (host["irc_commands"].get("NICK", 0) >= 1
                          or host["irc_commands"].get("PRIVMSG", 0) >= 1))
        if irc_shape:
            text = ("readable IRC session commands "
                    f"({', '.join(sorted(host['irc_commands']))}) to "
                    f"{len(host['irc_destinations'])} destination(s)")
            signals.append(text)
            strong.append(text)
            findings.append(Finding(
                title=f"Possible IRC C2 session: {src}",
                description=(
                    f"{src} speaks readable IRC with session commands "
                    f"({', '.join(sorted(host['irc_commands']))}). IRC "
                    "is a classic botnet control channel, and also a "
                    "legitimate chat protocol; the finding names the "
                    "shape, not the intent."),
                severity="medium", confidence=Confidence.MEDIUM,
                module=MODULE_ID,
                evidence=(f"{src} IRC commands "
                          f"{dict(host['irc_commands'])}"),
                pattern="irc_c2", timestamp=_stamp(host["first"] or 0),
                interpretation=("IRC C2 shape | NICK/JOIN/PRIVMSG "
                                "session commands | legitimate IRC "
                                "chat client")))
            attack_events.append(("Possible IRC C2 session", src,
                                  ", ".join(sorted(
                                      host["irc_destinations"])[:4])))
        http_nonstandard_total = sum(host["http_nonstandard"].values())
        if http_nonstandard_total >= 10 and host["http_encoded"] >= 10:
            destinations = ", ".join(
                f"{dst}:{port}" for (dst, port), _count
                in host["http_nonstandard"].most_common(4))
            text = (f"HTTP requests on non-standard ports "
                    f"({destinations}) with long encoded query strings "
                    f"x{host['http_encoded']}")
            signals.append(text)
            strong.append(text)
        if len(signals) >= 3 and strong:
            confidence = Confidence.HIGH if len(signals) >= 5 \
                else Confidence.MEDIUM
            findings.append(Finding(
                title=f"Possible botnet host: {src}",
                description=(
                    f"{src} combines {len(signals)} independent "
                    "botnet-host signals: " + "; ".join(signals)
                    + ". One signal can be a busy workstation or a "
                    "server; the combination is the infected-host "
                    "shape. A mail relay, resolver, scanner or "
                    "managed telemetry agent is the legitimate "
                    "alternative to rule out first."),
                severity="high", confidence=confidence,
                module=MODULE_ID,
                evidence=f"{src}: " + "; ".join(signals),
                pattern="botnet_host",
                timestamp=_stamp(host["first"] or 0),
                interpretation=("Botnet host | fan-out, failed "
                                "connections, beaconing and protocol "
                                "abuse combined | mail relay, "
                                "resolver, scanner, telemetry agent")))
            attack_events.append(("Possible botnet host", src,
                                  "many destinations"))
            actions.append((host["mac"], src, host["first"] or 0,
                            "possible botnet host: "
                            + "; ".join(signals[:3]),
                            confidence))
    return {"findings": findings, "attack_events": attack_events,
            "actions": actions, "candidates": candidates}
