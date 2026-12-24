"""
modules/reputation_offline.py — Offline Reputation Module.

Matches IPs and domains in the capture against local threat intelligence feeds.
Never performs live queries to external APIs.
"""

import ipaddress
import os
from collections import defaultdict
from typing import List

from rich.console import Console

from modules import Finding, aggregate_findings, Confidence, safe_get_attr, is_private_ip
from ui.theme import module_header, module_footer, severity_style


MODULE_NUM  = 9
MODULE_NAME = "Offline Reputation"
MODULE_ID   = "reputation"

_FEEDS = {"ips": set(), "domains": set()}
_FEEDS_LOADED = False

def _load_feeds():
    global _FEEDS_LOADED
    if _FEEDS_LOADED:
        return
        
    feeds_dir = os.path.join(os.path.dirname(__file__), "..", "data", "reputation_feeds")
    if not os.path.isdir(feeds_dir):
        _FEEDS_LOADED = True
        return
        
    for fname in os.listdir(feeds_dir):
        if not fname.endswith(".txt"):
            continue
            
        fpath = os.path.join(feeds_dir, fname)
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue

                    try:
                        ipaddress.ip_address(line)
                        _FEEDS["ips"].add(line)
                    except ValueError:
                        _FEEDS["domains"].add(line.lower())
        except Exception:
            pass
            
    _FEEDS_LOADED = True


def extract_entities(packets) -> tuple:
    """Extracts all unique public IPs (IPv4/IPv6) and domains from capture."""
    ips = set()
    domains = set()

    for pkt in packets:
        src = safe_get_attr(pkt, "ip", "src") or safe_get_attr(pkt, "ipv6", "src")
        dst = safe_get_attr(pkt, "ip", "dst") or safe_get_attr(pkt, "ipv6", "dst")
        if src and not is_private_ip(src):
            ips.add(src)
        if dst and not is_private_ip(dst):
            ips.add(dst)
        
        if hasattr(pkt, "dns"):
            query_name = safe_get_attr(pkt, "dns", "qry_name", "")
            if query_name:
                domains.add(query_name.lower().rstrip("."))
                
        if hasattr(pkt, "http"):
            host = safe_get_attr(pkt, "http", "host", "")
            if host: domains.add(host.lower().split(":")[0])
        if hasattr(pkt, "tls"):
            try:
                sni = pkt.tls.handshake_extensions_server_name
                if sni: domains.add(sni.lower())
            except AttributeError:
                pass
                
    return ips, domains


def run(packets, config: dict, console: Console) -> List[Finding]:
    findings = []
    console.print(module_header(MODULE_NUM, MODULE_NAME))

    _load_feeds()
    
    if not _FEEDS["ips"] and not _FEEDS["domains"]:
        console.print("  [dim]No local reputation feeds found in data/reputation_feeds/.[/]")
        console.print("  [dim]Offline cross-check will not report findings.[/]")
        console.print(module_footer())
        return findings
        
    ips_seen, domains_seen = extract_entities(packets)
    
    malicious_ips = ips_seen.intersection(_FEEDS["ips"])
    malicious_domains = domains_seen.intersection(_FEEDS["domains"])
    
    console.print(f"  Feeds loaded: [bold white]{len(_FEEDS['ips']):,}[/] IPs, [bold white]{len(_FEEDS['domains']):,}[/] domains.")
    console.print(f"  Entities in capture: {len(ips_seen):,} IPs, {len(domains_seen):,} domains.")
    console.print()

    # Generate findings
    for ip in malicious_ips:
        findings.append(Finding(
            title=f"Malicious IP contacted: {ip}",
            description="This IP matches entries in local reputation feeds. Could indicate C2, malware, or scanners.",
            severity="high",
            confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"Destination/Source IP: {ip}",
            pattern="malicious_ip",
            interpretation=(
                "Threat Intelligence IP Match | "
                "Public IP matched a local offline reputation feed | "
                "Shared CDN/cloud hosting IP previously abused, sinkholed domain, or stale reputation feed entry"
            ),
            recommendation=(
                f"Check which local host communicated with {ip}, inspect payload/SNI context, "
                "and verify whether the feed entry is still active."
            ),
        ))

    for dom in malicious_domains:
        findings.append(Finding(
            title=f"Malicious domain contacted: {dom}",
            description="This domain matches entries in local reputation feeds. Could indicate phishing, C2, or malware.",
            severity="high",
            confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"Queried domain / SNI: {dom}",
            pattern="malicious_domain",
            interpretation=(
                "Threat Intelligence Domain Match | "
                "DNS query, HTTP Host, or TLS SNI matched a local offline reputation feed | "
                "Security researcher/sandbox lookup, browser prefetch, or outdated blocklist entry"
            ),
            recommendation=(
                f"Confirm whether the DNS/TLS request for {dom} succeeded and isolate the initiating "
                "endpoint if unexpected."
            ),
        ))

    if findings:
        console.print(f"  [bold bright_red][!] Matches found in local reputation feeds![/]")
        console.print()
        findings = aggregate_findings(findings)
        for f in findings[:10]:
            console.print(f"  {severity_style(f.severity)}  {f.title}")
            console.print(f"      [dim]{f.description}[/]")
        if len(findings) > 10:
            console.print(f"  [dim]... and {len(findings)-10} more matches.[/]")
        console.print()
    else:
        console.print("  [bold bright_green][OK][/] [dim]No captured IP or domain matched local reputation feeds.[/]")
        console.print()

    console.print(module_footer())
    return findings
