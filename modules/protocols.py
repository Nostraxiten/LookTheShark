"""
modules/protocols.py — Protocols Module.

Breakdown of observed protocols, most frequent destination ports and services,
and detection of deprecated/insecure protocols on the network.
"""

from collections import defaultdict
from typing import List

from rich.console import Console
from rich.table import Table
from rich import box

from modules import Finding, aggregate_findings, Confidence, safe_get_attr, safe_int
from ui.theme import module_header, module_footer, severity_style


MODULE_NUM  = 2
MODULE_NAME = "Protocols"
MODULE_ID   = "protocols"

# ──────────────────────────────────────────────────────
# Ports -> known service
# ──────────────────────────────────────────────────────
KNOWN_SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP-S", 68: "DHCP-C", 69: "TFTP", 80: "HTTP",
    110: "POP3", 119: "NNTP", 123: "NTP", 135: "RPC", 137: "NetBIOS-NS",
    138: "NetBIOS-DGM", 139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP",
    162: "SNMP-Trap", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "Syslog", 515: "LPD", 587: "SMTP-Sub",
    636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "Oracle", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt2", 9200: "Elasticsearch",
    27017: "MongoDB",
}

# Protocols considered deprecated or risky
DEPRECATED_PROTOCOLS = {
    "telnet": {"severity": "high",   "reason": "Plaintext protocol, replaced by SSH"},
    "ftp":    {"severity": "medium", "reason": "Plaintext credentials, prefer SFTP/SCP"},
    "tftp":   {"severity": "medium", "reason": "No authentication or encryption"},
    "snmp":   {"severity": "medium", "reason": "SNMPv1/v2c transmits community strings in cleartext"},
    "http":   {"severity": "low",    "reason": "Unencrypted traffic, prefer HTTPS"},
    "pop3":   {"severity": "medium", "reason": "Plaintext credentials without TLS"},
    "nntp":   {"severity": "low",    "reason": "Obsolete protocol"},
}

# Ports mapped to deprecated protocols
DEPRECATED_PORTS = {
    23:  "telnet",
    21:  "ftp",
    69:  "tftp",
    161: "snmp",
    80:  "http",
    110: "pop3",
    119: "nntp",
}

# For each deprecated protocol, the pyshark layer name we expect to see when
# the traffic is actually that protocol (not just a port match).
# This prevents false positives from custom apps that reuse well-known ports.
_PROTO_LAYER_CHECK = {
    "telnet": "telnet",
    "ftp":    "ftp",
    "tftp":   "tftp",
    "snmp":   "snmp",
    "http":   "http",
    "pop3":   "pop",
    "nntp":   "nntp",
}


def _confirmed_by_dissector(pkt, proto_name: str) -> bool:
    """Return True if pyshark actually dissected this packet as *proto_name*.

    Root cause of the original bug: detect_uncommon_protocols() fired on
    port number alone, so any TCP/UDP traffic to port 23 would be labelled
    "Telnet" even if tshark never identified a Telnet layer (e.g. a custom
    app, a port scan SYN that never completed, or a reassigned port).  We
    now cross-check the port match against the dissected protocol layer so
    we only flag traffic where tshark actually decoded the deprecated protocol.
    """
    layer_name = _PROTO_LAYER_CHECK.get(proto_name, "")
    if not layer_name:
        return False

    # Primary: pyshark layer presence
    if hasattr(pkt, layer_name):
        return True

    # Secondary: highest_layer string comparison (case-insensitive)
    try:
        highest = pkt.highest_layer.lower()
        if highest == proto_name or highest == layer_name:
            return True
    except Exception:
        pass

    return False


def protocol_breakdown(packets) -> dict:
    """Counts packets by highest layer protocol."""
    counter = defaultdict(int)
    for pkt in packets:
        try:
            highest = pkt.highest_layer
            counter[highest] += 1
        except Exception:
            counter["UNKNOWN"] += 1
    return dict(sorted(counter.items(), key=lambda x: x[1], reverse=True))


def port_breakdown(packets) -> dict:
    """Counts packets by destination TCP/UDP port."""
    counter = defaultdict(int)

    for pkt in packets:
        dst_port = None
        if hasattr(pkt, "tcp"):
            dst_port = safe_int(safe_get_attr(pkt, "tcp", "dstport"), None)
        elif hasattr(pkt, "udp"):
            dst_port = safe_int(safe_get_attr(pkt, "udp", "dstport"), None)

        if dst_port is not None:
            counter[dst_port] += 1

    return dict(sorted(counter.items(), key=lambda x: x[1], reverse=True))


def detect_uncommon_protocols(packets, baseline_profile: dict = None) -> List[Finding]:
    """Detects deprecated or insecure protocols.

    A finding is only emitted when BOTH conditions are met:
      1. Traffic targets a port in DEPRECATED_PORTS.
      2. The pyshark dissector actually identified the corresponding protocol
         layer (i.e. _confirmed_by_dissector() returns True).

    This prevents false positives from custom applications or incomplete TCP
    connections that merely happen to use a well-known port number.
    """
    findings = []
    ports_seen = set()

    for pkt in packets:
        dst_port = None
        if hasattr(pkt, "tcp"):
            dst_port = safe_int(safe_get_attr(pkt, "tcp", "dstport"), None)
        elif hasattr(pkt, "udp"):
            dst_port = safe_int(safe_get_attr(pkt, "udp", "dstport"), None)

        if dst_port is not None and dst_port in DEPRECATED_PORTS:
            proto = DEPRECATED_PORTS[dst_port]

            # Only flag if the dissector confirmed the protocol
            if not _confirmed_by_dissector(pkt, proto):
                continue

            if dst_port not in ports_seen:
                ports_seen.add(dst_port)
                info = DEPRECATED_PROTOCOLS.get(proto, {})

                if baseline_profile:
                    expected = baseline_profile.get("expected_protocols", [])
                    if proto.lower() in [p.lower() for p in expected]:
                        continue

                findings.append(Finding(
                    title=f"Deprecated protocol detected: {proto.upper()} (port {dst_port})",
                    description=info.get("reason", "Potentially insecure protocol"),
                    severity=info.get("severity", "low"),
                    confidence=Confidence.MEDIUM,
                    module=MODULE_ID,
                    evidence=f"Destination port {dst_port} observed in capture",
                    pattern="cleartext_protocol",
                    interpretation=(
                        "Insecure / Cleartext Protocol Usage (Network Sniffing) | "
                        "Unencrypted or deprecated protocol communication observed on standard port | "
                        "Legacy network management, embedded systems, local debugging, or lab test environment"
                    )
                ))

    return findings


def run(packets, config: dict, console: Console) -> List[Finding]:
    """Executes protocol analysis."""
    findings = []

    console.print(module_header(MODULE_NUM, MODULE_NAME))

    proto_stats = protocol_breakdown(packets)
    port_stats  = port_breakdown(packets)

    # ── Protocol Breakdown Table ───────────────────────
    console.print("  [bold white]Protocol Breakdown:[/]")
    console.print()

    table = Table(
        show_header=True,
        header_style="table_header",
        box=box.SIMPLE_HEAVY,
        border_style="table_border",
        padding=(0, 1),
    )
    table.add_column("Protocol", style="bold cyan", width=20)
    table.add_column("Packets", justify="right", width=12)
    table.add_column("% of Total", justify="right", width=12)

    total_pkts = sum(proto_stats.values())
    for proto, count in list(proto_stats.items())[:15]:
        pct = (count / total_pkts * 100) if total_pkts > 0 else 0
        table.add_row(proto, f"{count:,}", f"{pct:.1f}%")
    console.print(table)
    console.print()

    # ── Port Table ─────────────────────────────────────
    if port_stats:
        console.print("  [bold white]Most Frequent Ports:[/]")
        console.print()

        table_p = Table(
            show_header=True,
            header_style="table_header",
            box=box.SIMPLE_HEAVY,
            border_style="table_border",
            padding=(0, 1),
        )
        table_p.add_column("Port", style="bold cyan", width=10)
        table_p.add_column("Service", width=18)
        table_p.add_column("Packets", justify="right", width=12)

        for port, count in list(port_stats.items())[:12]:
            svc = KNOWN_SERVICES.get(port, f"port/{port}")
            table_p.add_row(str(port), svc, f"{count:,}")
        console.print(table_p)
        console.print()

    # ── Deprecated Protocols ───────────────────────────
    baseline = config.get("baseline_profile")
    deprecated_findings = detect_uncommon_protocols(packets, baseline)
    findings.extend(deprecated_findings)

    if deprecated_findings:
        console.print("  [bold yellow]Deprecated/Insecure protocols detected:[/]")
        for f in deprecated_findings:
            console.print(f"  {severity_style(f.severity)}  {f.title}")
            console.print(f"      [dim]{f.description}[/]")
            console.print(f"      [dim]Review manually.[/]")
        console.print()
    else:
        console.print("  [bold bright_green][OK][/] [dim]No deprecated protocols detected.[/]")
        console.print()

    console.print(module_footer())

    return findings
