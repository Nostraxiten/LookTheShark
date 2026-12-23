"""
modules/behavior_heuristics.py — Heuristics Module (--deep).

Detects port scanning, beaconing, mass transfers, and behavioral anomalies.
"""

from collections import defaultdict
from typing import List
from datetime import datetime

from rich.console import Console

from modules import Finding, aggregate_findings, Confidence, safe_get_attr, safe_int, format_bytes
from ui.theme import module_header, module_footer, severity_style


MODULE_NUM  = 10
MODULE_NAME = "Heuristics (--deep)"
MODULE_ID   = "heuristics"


def _parse_time(sniff_time):
    """Converts sniff_time to datetime or returns None."""
    try:
        return datetime.fromisoformat(str(sniff_time).replace("Z", "+00:00"))
    except Exception:
        return None


def detect_portscan(packets, window_seconds: float = 2.0, port_threshold: int = 15) -> List[Finding]:
    """Detects port scanning: multiple distinct destination IP:port from one source in short time."""
    findings = []
    
    # src_ip -> { dst_ip -> set(dst_ports) }
    scans = defaultdict(lambda: {"ports": set(), "first": None, "last": None, "targets": set()})
    
    for pkt in packets:
        src = safe_get_attr(pkt, "ip", "src") or safe_get_attr(pkt, "ipv6", "src")
        dst = safe_get_attr(pkt, "ip", "dst") or safe_get_attr(pkt, "ipv6", "dst")
        if not src or not dst:
            continue
            
        dst_port = None
        if hasattr(pkt, "tcp"):
            dst_port = safe_int(safe_get_attr(pkt, "tcp", "dstport"))
        elif hasattr(pkt, "udp"):
            dst_port = safe_int(safe_get_attr(pkt, "udp", "dstport"))
            
        if dst_port is not None:
            ts = _parse_time(getattr(pkt, "sniff_time", ""))
            
            s = scans[src]
            s["ports"].add(dst_port)
            s["targets"].add(dst)
            if ts:
                if not s["first"] or ts < s["first"]: s["first"] = ts
                if not s["last"] or ts > s["last"]: s["last"] = ts

    for src, data in scans.items():
        if len(data["ports"]) >= port_threshold:
            duration = (data["last"] - data["first"]).total_seconds() if data["last"] and data["first"] else 0.0
            if duration <= window_seconds or (duration > 0 and window_seconds > 0 and len(data["ports"]) / (duration or 1.0) > (port_threshold / (window_seconds or 1.0))):
                findings.append(Finding(
                    title=f"Possible port scan from {src}",
                    description=(
                        f"Detected connections to {len(data['ports'])} distinct ports "
                        f"across {len(data['targets'])} destination host(s) in {duration:.1f} seconds. "
                        f"Review manually."
                    ),
                    severity="high",
                    confidence=Confidence.MEDIUM if duration > 5 else Confidence.HIGH,
                    module=MODULE_ID,
                    evidence=f"Source: {src}, {len(data['ports'])} ports",
                    pattern="portscan",
                    interpretation=(
                        "Network Service Discovery / Port Scanning | "
                        "Rapid SYN/UDP connection attempts to multiple distinct destination ports from a single source host | "
                        "Legitimate vulnerability scanning tools, network inventory discovery, or monitoring services"
                    )
                ))
                
    return findings


def detect_beaconing(packets, max_variance: float = 0.2, min_connections: int = 10) -> List[Finding]:
    findings = []
    conns = defaultdict(list)
    seen = set()
    for pkt in packets:
        src = getattr(pkt, "ip_src", "") or safe_get_attr(pkt, "ip", "src")
        dst = getattr(pkt, "ip_dst", "") or safe_get_attr(pkt, "ip", "dst")
        if not src or not dst:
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
            if flags == 0x02 or getattr(pkt, "payload_len", 0):
                protocol = "TCP"
                dport = pkt.tcp_dport
        elif getattr(pkt, "udp_sport", -1) >= 0:
            if getattr(pkt, "payload_len", 0) and pkt.udp_dport not in (
                    53, 67, 68, 137, 138, 1900, 5353, 5355):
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
    """Detects exfiltration or massive transfers (>10MB)."""
    findings = []
    
    # pair (src, dst) -> bytes_sent
    flows = defaultdict(int)
    
    for pkt in packets:
        src = safe_get_attr(pkt, "ip", "src") or safe_get_attr(pkt, "ipv6", "src")
        dst = safe_get_attr(pkt, "ip", "dst") or safe_get_attr(pkt, "ipv6", "dst")
        length = safe_int(safe_get_attr(pkt, "ip", "len")) or safe_int(safe_get_attr(pkt, "ipv6", "plen"))
        if src and dst:
            flows[(src, dst)] += length
            
    for (src, dst), total_bytes in flows.items():
        if total_bytes > bytes_threshold:
            findings.append(Finding(
                title=f"Massive data transfer: {src} -> {dst}",
                description=(
                    f"Transferred {format_bytes(total_bytes)} between these hosts. "
                    f"If the destination is external or unexpected, this could indicate data exfiltration. "
                    f"Review manually."
                ),
                severity="medium",
                confidence=Confidence.HIGH,
                module=MODULE_ID,
                evidence=f"{format_bytes(total_bytes)} sent",
                pattern="exfiltration",
                interpretation=(
                    "Data Exfiltration Over Alternative Protocol | "
                    "Outbound data volume exceeding 10MB threshold between two endpoints | "
                    "Legitimate file backups, OS updates, media streaming, or large software downloads"
                )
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
