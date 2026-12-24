"""
modules/behavior_heuristics.py — Heuristics Module (--deep).

Detects port scanning, beaconing, mass transfers, and behavioral anomalies.
"""

from collections import defaultdict
import ipaddress
from typing import List
from datetime import datetime

from rich.console import Console

from modules import (
    Finding, aggregate_findings, Confidence, safe_get_attr, safe_int,
    format_bytes, is_private_ip,
)
from ui.theme import module_header, module_footer, severity_style


MODULE_NUM  = 10
MODULE_NAME = "Heuristics (--deep)"
MODULE_ID   = "heuristics"


def _is_multicast_or_broadcast(ip_str: str) -> bool:
    """Return True if *ip_str* is multicast, unspecified, or broadcast."""
    if not ip_str:
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_multicast or ip.is_unspecified or ip_str == "255.255.255.255"
    except ValueError:
        return False


def _parse_time(sniff_time):
    """Converts sniff_time to datetime or returns None."""
    try:
        return datetime.fromisoformat(str(sniff_time).replace("Z", "+00:00"))
    except Exception:
        return None


def detect_portscan(packets, window_seconds: float = 2.0, port_threshold: int = 15) -> List[Finding]:
    """Detects port scanning: multiple distinct destination ports from one source in a short window.

    Filters out TCP server replies (non-SYN/stealth packets and well-known
    server ports replying to ephemeral client ports) as well as multicast/broadcast
    traffic to avoid false positives on busy servers or NAT gateways.
    """
    findings = []

    # src_ip -> {"events": [(ts_float, dst_ip, dst_port)], "ports": set(), "targets": set()}
    scans = defaultdict(lambda: {"events": [], "ports": set(), "targets": set()})

    for pkt in packets:
        src = safe_get_attr(pkt, "ip", "src") or safe_get_attr(pkt, "ipv6", "src")
        dst = safe_get_attr(pkt, "ip", "dst") or safe_get_attr(pkt, "ipv6", "dst")
        if not src or not dst or _is_multicast_or_broadcast(dst):
            continue

        dst_port = None
        src_port = None
        if hasattr(pkt, "tcp"):
            dst_port = safe_int(safe_get_attr(pkt, "tcp", "dstport"), None)
            src_port = safe_int(safe_get_attr(pkt, "tcp", "srcport"), None)
            flags_raw = safe_get_attr(pkt, "tcp", "flags")
            if flags_raw:
                try:
                    flags_int = int(flags_raw, 16)
                except ValueError:
                    flags_int = safe_int(flags_raw, None)
                if flags_int is not None:
                    # Only count connection initiations (SYN without ACK) or stealth probes (FIN/NULL/XMAS)
                    is_syn = (flags_int & 0x02) and not (flags_int & 0x10)
                    is_stealth = (flags_int & 0x3F) in (0x00, 0x01, 0x29)
                    if not (is_syn or is_stealth):
                        continue
            # Ignore server-to-ephemeral responses when flags are unavailable
            if src_port is not None and dst_port is not None and src_port <= 1024 and dst_port >= 32768:
                continue
        elif hasattr(pkt, "udp"):
            dst_port = safe_int(safe_get_attr(pkt, "udp", "dstport"), None)
            src_port = safe_int(safe_get_attr(pkt, "udp", "srcport"), None)
            if src_port is not None and dst_port is not None and src_port <= 1024 and dst_port >= 32768:
                continue

        if dst_port is not None and dst_port > 0:
            ts = _parse_time(getattr(pkt, "sniff_time", ""))
            ts_sec = ts.timestamp() if ts else getattr(pkt, "time", None)

            s = scans[src]
            s["ports"].add(dst_port)
            s["targets"].add(dst)
            s["events"].append((ts_sec, dst, dst_port))

    for src, data in scans.items():
        if len(data["ports"]) < port_threshold:
            continue

        # Sliding window check when timestamps are available
        timed = [(t, d, p) for t, d, p in data["events"] if t is not None]
        if timed:
            timed.sort(key=lambda x: x[0])
            left = 0
            best_ports = 0
            best_span = 0.0
            port_counts = defaultdict(int)
            for right in range(len(timed)):
                t_r, _, p_r = timed[right]
                port_counts[p_r] += 1
                while t_r - timed[left][0] > window_seconds:
                    p_l = timed[left][2]
                    port_counts[p_l] -= 1
                    if port_counts[p_l] <= 0:
                        del port_counts[p_l]
                    left += 1
                if len(port_counts) > best_ports:
                    best_ports = len(port_counts)
                    best_span = t_r - timed[left][0]
            overall_span = max(0.0, timed[-1][0] - timed[0][0])
            rate_ok = (
                overall_span > 0 and window_seconds > 0
                and (len(data["ports"]) / overall_span) > (port_threshold / window_seconds)
            )
            if best_ports < port_threshold and not rate_ok:
                continue
            duration = best_span if best_ports >= port_threshold else overall_span
            port_count = best_ports if best_ports >= port_threshold else len(data["ports"])
        else:
            duration = 0.0
            port_count = len(data["ports"])

        findings.append(Finding(
            title=f"Possible port scan from {src}",
            description=(
                f"Detected connection probes to {port_count} distinct ports "
                f"across {len(data['targets'])} destination host(s) in {duration:.1f} seconds. "
                f"Review manually to distinguish reconnaissance from authorized scanning."
            ),
            severity="high",
            confidence=Confidence.MEDIUM if duration > 5 else Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"Source: {src}, {port_count} distinct ports, {len(data['targets'])} target(s)",
            pattern="portscan",
            interpretation=(
                "Network Service Discovery / Port Scanning | "
                "Rapid SYN/UDP connection probes to multiple distinct destination ports from a single source host | "
                "Legitimate vulnerability scanning tools (Nessus/OpenVAS), asset inventory discovery, or monitoring services"
            ),
            recommendation=(
                f"Verify whether {src} is an authorized scanner or monitoring host; "
                "if unexpected, block/quarantine the source and inspect firewall/IDS logs."
            ),
        ))

    return findings


def detect_beaconing(packets, max_variance: float = 0.2, min_connections: int = 10) -> List[Finding]:
    findings = []
    conns = defaultdict(list)
    seen = set()
    tcp_initiators = set()
    for pkt in packets:
        src = getattr(pkt, "ip_src", "") or safe_get_attr(pkt, "ip", "src")
        dst = getattr(pkt, "ip_dst", "") or safe_get_attr(pkt, "ip", "dst")
        if not src or not dst or _is_multicast_or_broadcast(dst):
            continue
        if getattr(pkt, "tcp_sport", -1) >= 0 and (getattr(pkt, "tcp_flags", 0) or 0) == 0x02:
            tcp_initiators.add((src, pkt.tcp_sport, dst, pkt.tcp_dport))
        elif hasattr(pkt, "tcp"):
            flags = safe_get_attr(pkt, "tcp", "flags")
            try:
                if int(flags, 16) == 2:
                    sp = safe_int(safe_get_attr(pkt, "tcp", "srcport"), -1)
                    dp = safe_int(safe_get_attr(pkt, "tcp", "dstport"), -1)
                    if sp >= 0 and dp >= 0:
                        tcp_initiators.add((src, sp, dst, dp))
            except Exception:
                pass

    for pkt in packets:
        src = getattr(pkt, "ip_src", "") or safe_get_attr(pkt, "ip", "src")
        dst = getattr(pkt, "ip_dst", "") or safe_get_attr(pkt, "ip", "dst")
        if not src or not dst or _is_multicast_or_broadcast(dst):
            continue
        when = getattr(pkt, "time", None)
        if when is None:
            parsed = _parse_time(getattr(pkt, "sniff_time", ""))
            when = parsed.timestamp() if parsed else None
        if when is None:
            continue
        protocol = ""
        dport = None
        if getattr(pkt, "tcp_sport", -1) >= 0:
            flags = getattr(pkt, "tcp_flags", 0) or 0
            if (dst, pkt.tcp_dport, src, pkt.tcp_sport) in tcp_initiators:
                continue
            if flags == 0x02 or getattr(pkt, "payload_len", 0):
                protocol = "TCP"
                dport = pkt.tcp_dport
        elif getattr(pkt, "udp_sport", -1) >= 0:
            if getattr(pkt, "payload_len", 0) and pkt.udp_dport not in (
                    53, 67, 68, 123, 137, 138, 1900, 5353, 5355):
                protocol = "UDP"
                dport = pkt.udp_dport
        elif hasattr(pkt, "tcp"):
            flags = safe_get_attr(pkt, "tcp", "flags")
            try:
                if int(flags, 16) != 2:
                    continue
            except Exception:
                continue
            protocol = "TCP"
            dport = safe_get_attr(pkt, "tcp", "dstport")
        if not protocol or dport is None:
            continue
        identity = (src, dst, protocol, dport, round(float(when), 2),
                    getattr(pkt, "tcp_seq", 0),
                    getattr(pkt, "payload_len", 0))
        if identity in seen:
            continue
        seen.add(identity)
        conns[(src, dst, protocol, dport)].append(float(when))
    for (src, dst, protocol, dport), times in conns.items():
        times = sorted(set(times))
        bursts = []
        for when in times:
            if not bursts or when - bursts[-1] > 2.0:
                bursts.append(when)
        if len(bursts) < min_connections:
            continue
        intervals = [later - earlier
                     for earlier, later in zip(bursts, bursts[1:])
                     if later - earlier > 1.0]
        if len(intervals) < min_connections - 1:
            continue
        ordered = sorted(intervals)
        median_interval = ordered[len(ordered) // 2] if len(ordered) % 2 \
            else (ordered[len(ordered) // 2 - 1]
                  + ordered[len(ordered) // 2]) / 2
        if median_interval < 2.0:
            continue
        deviations = sorted(abs(value - median_interval)
                            for value in intervals)
        mad = deviations[len(deviations) // 2] if len(deviations) % 2 \
            else (deviations[len(deviations) // 2 - 1]
                  + deviations[len(deviations) // 2]) / 2
        tolerance = max(1.0, median_interval * max_variance)
        regular_count = sum(1 for value in intervals
                            if abs(value - median_interval) <= tolerance)
        if mad / median_interval > 0.30 and \
                regular_count / len(intervals) < 0.75:
            continue
        findings.append(Finding(
            title=f"Periodic {protocol} connections towards {dst}:{dport} (beacon shape, C2 not claimed)",
            description=(
                f"Detected {len(bursts)} regular {protocol} bursts "
                f"every ~{median_interval:.1f} seconds "
                f"({regular_count}/{len(intervals)} intervals within "
                f"{tolerance:.1f} s of the median, jitter tolerated). "
                "That is a beacon shape; legitimate update checks, "
                "telemetry and sync do the same, so C2 is not claimed "
                "from regularity alone. Review manually."),
            severity="medium", confidence=Confidence.MEDIUM,
            module=MODULE_ID,
            evidence=f"{src} -> {dst}:{dport} {protocol} ({len(bursts)} bursts)",
            pattern="beaconing",
            interpretation=(
                "Command and Control (C2) Beaconing | "
                "Periodic heartbeat connections with low time variance to a fixed destination IP and port | "
                "Legitimate NTP synchronization, cloud telemetry, software update checks, or monitoring agents")))
    return findings


def detect_exfiltration(packets, bytes_threshold: int = 10 * 1024 * 1024) -> List[Finding]:
    """Detects exfiltration or massive asymmetric outbound transfers (>10MB).

    Computes sent/received ratio per endpoint pair and distinguishes external
    destinations from internal-to-internal transfers (e.g. local NAS backups)
    to reduce false positives on symmetric downloads and LAN traffic.
    """
    findings = []

    # pair (src, dst) -> bytes_sent
    flows = defaultdict(int)

    for pkt in packets:
        src = safe_get_attr(pkt, "ip", "src") or safe_get_attr(pkt, "ipv6", "src")
        dst = safe_get_attr(pkt, "ip", "dst") or safe_get_attr(pkt, "ipv6", "dst")
        length = safe_int(safe_get_attr(pkt, "ip", "len")) or safe_int(safe_get_attr(pkt, "ipv6", "plen"))
        if src and dst and not _is_multicast_or_broadcast(dst):
            flows[(src, dst)] += length

    for (src, dst), total_bytes in flows.items():
        if total_bytes <= bytes_threshold:
            continue

        received_bytes = flows.get((dst, src), 0)
        ratio = total_bytes / max(1, received_bytes)
        src_priv = is_private_ip(src)
        dst_priv = is_private_ip(dst)

        # Inbound download from external host to internal host is not outbound exfiltration
        if not src_priv and dst_priv:
            continue

        # Require asymmetric outbound ratio (>= 3:1) for external exfiltration
        if not dst_priv and ratio < 3.0:
            continue

        if src_priv and dst_priv:
            title = f"Large internal data transfer: {src} -> {dst}"
            severity = "low"
            confidence = Confidence.LOW
            desc = (
                f"Transferred {format_bytes(total_bytes)} internally ({ratio:.1f}:1 send/receive ratio). "
                "Both endpoints are private IPs; likely a local backup, SMB/NFS copy, or lateral staging."
            )
            rec = f"Confirm whether {src} -> {dst} is an expected internal backup or file share transfer."
        else:
            title = f"Massive outbound data transfer: {src} -> {dst}"
            severity = "medium"
            confidence = Confidence.HIGH
            desc = (
                f"Transferred {format_bytes(total_bytes)} outbound to external host {dst} "
                f"(received {format_bytes(received_bytes)}, {ratio:.1f}:1 ratio). "
                "If unexpected, this could indicate data exfiltration."
            )
            rec = (
                f"Inspect {src} process/network logs and verify destination {dst} reputation "
                "to rule out cloud backup or software upload."
            )

        findings.append(Finding(
            title=title,
            description=desc,
            severity=severity,
            confidence=confidence,
            module=MODULE_ID,
            evidence=f"{format_bytes(total_bytes)} sent, {format_bytes(received_bytes)} received ({ratio:.1f}:1)",
            pattern="exfiltration",
            interpretation=(
                "Data Exfiltration Over Alternative Protocol | "
                "Asymmetric outbound data volume exceeding 10MB threshold between two endpoints | "
                "Legitimate file backups, cloud sync, OS updates, media streaming, or large software uploads"
            ),
            recommendation=rec,
        ))

    return findings


def run(packets, config: dict, console: Console) -> List[Finding]:
    """Executes behavioral heuristics."""
    findings = []
    console.print(module_header(MODULE_NUM, MODULE_NAME))

    if not config.get("deep_mode", False):
        console.print("  [dim]Advanced heuristics are disabled.[/]")
        console.print("  [dim]Run with --deep to enable them.[/]")
        console.print(module_footer())
        return findings

    # Whitelist
    whitelist = set(config.get("whitelist_ips", []))
    
    heuristic_packets = []
    for pkt in packets:
        src = safe_get_attr(pkt, "ip", "src") or safe_get_attr(pkt, "ipv6", "src")
        if src not in whitelist:
            heuristic_packets.append(pkt)

    console.print("  [dim]Analyzing network behavior...[/]")
    
    portscan = detect_portscan(heuristic_packets)
    beaconing = detect_beaconing(heuristic_packets)
    exfil = detect_exfiltration(heuristic_packets)
    
    findings.extend(portscan)
    findings.extend(beaconing)
    findings.extend(exfil)
    
    if findings:
        findings = aggregate_findings(findings)
        for f in findings:
            console.print(f"  {severity_style(f.severity)}  {f.title}")
            console.print(f"      [dim]{f.description}[/]")
        console.print()
    else:
        console.print("  [bold bright_green][OK][/] [dim]No anomalous behaviors detected (scans, beaconing, exfil).[/]")
        console.print()

    console.print(module_footer())
    return findings
