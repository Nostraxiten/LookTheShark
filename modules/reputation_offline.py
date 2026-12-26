"""
modules/reputation_offline.py — Offline Reputation Module.

Matches IPs, CIDRs, and domains (including subdomains) observed in the capture
against local threat intelligence feeds in data/reputation_feeds/.
Never performs live queries to external APIs.

Supported feed formats (.txt, .csv, .tsv, .list, .hosts, .data):
  - Bare IPv4/IPv6 addresses (e.g. 203.0.113.10)
  - CIDR subnets (e.g. 198.51.100.0/24, Spamhaus DROP "1.2.3.0/24 ; SBL123")
  - Domains (e.g. evil.example — also matches subdomains like c2.evil.example)
  - Hosts-file format (e.g. "0.0.0.0 bad.example" / "127.0.0.1 bad.example")
  - URLs and defanged IOCs (e.g. "hxxp://evil[.]com/path", "http://1.2.3.4:8080/x")
  - Inline comments (# or ;) and AlienVault/CSV metadata preserved as context
"""

import csv
import ipaddress
import os
import re
from collections import defaultdict
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from rich import box
from rich.console import Console
from rich.table import Table

from modules import Finding, aggregate_findings, Confidence, safe_get_attr
from ui.theme import module_header, module_footer, severity_style


MODULE_NUM  = 9
MODULE_NAME = "Offline Reputation"
MODULE_ID   = "reputation"

_FEED_EXTS = (".txt", ".csv", ".tsv", ".list", ".hosts", ".data")
_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I
)

_FEEDS_CACHE: Dict[str, dict] = {}


def _empty_feeds() -> dict:
    return {
        "ips": {},       # ip_str -> (source_file, note)
        "cidrs": [],     # [(ip_network, source_file, note)]
        "domains": {},   # domain_str -> (source_file, note)
        "files": [],     # list of loaded feed filenames
        "errors": [],    # list of (filename, error_str)
    }


def _refang(text: str) -> str:
    s = text.strip()
    s = re.sub(r"^hxxps?://", lambda m: "https://" if "s" in m.group(0).lower() else "http://", s, flags=re.I)
    s = s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    return s


def _strip_port(token: str) -> str:
    t = token.strip()
    if t.startswith("[") and "]" in t:
        return t[1:t.index("]")]
    if t.count(":") == 1 and not t.startswith("http"):
        host, port = t.rsplit(":", 1)
        if port.isdigit():
            return host
    return t


def _parse_feed_line(raw_line: str) -> Tuple[Optional[str], Optional[str], str]:
    """Parse one line into (kind, value, note).

    kind is one of: 'ip', 'cidr', 'domain', or None.
    """
    line = raw_line.strip()
    if not line or line.startswith("#") or line.startswith(";"):
        return None, None, ""

    note = ""
    # AlienVault OTX reputation.data: "1.2.3.4#4#2#Scanning Host#US#..."
    if "#" in line:
        parts = line.split("#", 1)
        line = parts[0].strip()
        note = parts[1].strip()[:80]
    # Spamhaus DROP style: "1.2.3.0/24 ; SBL123456"
    elif ";" in line:
        parts = line.split(";", 1)
        line = parts[0].strip()
        note = parts[1].strip()[:80]

    if not line:
        return None, None, ""

    # Hosts-file format: "0.0.0.0 evil.com" / "127.0.0.1 evil.com"
    ws = line.split()
    if len(ws) >= 2 and ws[0] in ("0.0.0.0", "127.0.0.1", "::1", "::"):
        line = ws[1].strip()
        if not note and len(ws) > 2:
            note = " ".join(ws[2:])[:80]
    elif len(ws) > 1 and not line.startswith(("http://", "https://", "hxxp")):
        # Take first whitespace-separated token, keep rest as note
        line = ws[0]
        if not note:
            note = " ".join(ws[1:])[:80]

    line = _refang(line)

    # URL -> extract host
    if "://" in line:
        try:
            parsed = urlparse(line)
            if parsed.hostname:
                line = parsed.hostname
        except Exception:
            return None, None, ""

    line = _strip_port(line).rstrip(".").lower()
    if not line:
        return None, None, ""

    # CIDR
    if "/" in line:
        try:
            net = ipaddress.ip_network(line, strict=False)
            return "cidr", str(net), note
        except ValueError:
            return None, None, ""

    # IP address
    try:
        ip = ipaddress.ip_address(line)
        return "ip", str(ip), note
    except ValueError:
        pass

    # Domain
    if _DOMAIN_RE.match(line):
        return "domain", line, note

    return None, None, ""


def _parse_csv_line(row: List[str]) -> Tuple[Optional[str], Optional[str], str]:
    """Extract first IP/CIDR/URL/domain column from a CSV/TSV row."""
    if not row:
        return None, None, ""
    first = (row[0] or "").strip()
    if not first or first.startswith("#"):
        return None, None, ""
    for idx, cell in enumerate(row):
        kind, val, note = _parse_feed_line(cell or "")
        if kind:
            if not note:
                extras = [c.strip() for i, c in enumerate(row) if i != idx and c and c.strip()]
                note = " | ".join(extras[:3])[:80]
            return kind, val, note
    return None, None, ""


def load_feeds(feeds_dir: Optional[str] = None, force_reload: bool = False) -> dict:
    """Load local offline threat intelligence feeds from `feeds_dir`."""
    target_dir = os.path.abspath(
        feeds_dir or os.path.join(os.path.dirname(__file__), "..", "data", "reputation_feeds")
    )
    if not force_reload and target_dir in _FEEDS_CACHE:
        return _FEEDS_CACHE[target_dir]

    feeds = _empty_feeds()
    if not os.path.isdir(target_dir):
        _FEEDS_CACHE[target_dir] = feeds
        return feeds

    for fname in sorted(os.listdir(target_dir)):
        low = fname.lower()
        if low == "readme.md" or not low.endswith(_FEED_EXTS):
            continue
        fpath = os.path.join(target_dir, fname)
        if not os.path.isfile(fpath):
            continue
        try:
            loaded_any = False
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                if low.endswith((".csv", ".tsv")):
                    delim = "\t" if low.endswith(".tsv") else ","
                    reader = csv.reader(f, delimiter=delim)
                    for row in reader:
                        kind, val, note = _parse_csv_line(row)
                        if not kind:
                            continue
                        loaded_any = True
                        if kind == "ip":
                            feeds["ips"].setdefault(val, (fname, note))
                        elif kind == "cidr":
                            feeds["cidrs"].append((ipaddress.ip_network(val, strict=False), fname, note))
                        elif kind == "domain":
                            feeds["domains"].setdefault(val, (fname, note))
                else:
                    for raw in f:
                        kind, val, note = _parse_feed_line(raw)
                        if not kind:
                            continue
                        loaded_any = True
                        if kind == "ip":
                            feeds["ips"].setdefault(val, (fname, note))
                        elif kind == "cidr":
                            feeds["cidrs"].append((ipaddress.ip_network(val, strict=False), fname, note))
                        elif kind == "domain":
                            feeds["domains"].setdefault(val, (fname, note))
            if loaded_any:
                feeds["files"].append(fname)
        except Exception as e:
            feeds["errors"].append((fname, str(e)))

    _FEEDS_CACHE[target_dir] = feeds
    return feeds


def _match_ip(ip_str: str, feeds: dict) -> Optional[Tuple[str, str, str]]:
    """Return (matched_indicator, source_file, note) or None."""
    if ip_str in feeds["ips"]:
        src, note = feeds["ips"][ip_str]
        return ip_str, src, note
    if feeds["cidrs"]:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return None
        for net, src, note in feeds["cidrs"]:
            if ip_obj.version == net.version and ip_obj in net:
                return str(net), src, note
    return None


def _match_domain(domain: str, feeds: dict) -> Optional[Tuple[str, str, str]]:
    """Exact and parent-domain suffix match (sub.evil.com matches evil.com)."""
    d = domain.lower().rstrip(".")
    if not d:
        return None
    if d in feeds["domains"]:
        src, note = feeds["domains"][d]
        return d, src, note
    parts = d.split(".")
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        if parent in feeds["domains"]:
            src, note = feeds["domains"][parent]
            return parent, src, note
    return None


def _split_multi(val) -> List[str]:
    if not val:
        return []
    return [x.strip() for x in str(val).split(",") if x.strip()]


def extract_entities_with_context(packets) -> Tuple[dict, dict]:
    """Return (ip_ctx, domain_ctx) mapping entity -> {hits, hosts, protos}."""
    ip_ctx = defaultdict(lambda: {"hits": 0, "hosts": set(), "protos": set()})
    dom_ctx = defaultdict(lambda: {"hits": 0, "hosts": set(), "protos": set()})

    for pkt in packets:
        src = safe_get_attr(pkt, "ip", "src") or safe_get_attr(pkt, "ipv6", "src") or ""
        dst = safe_get_attr(pkt, "ip", "dst") or safe_get_attr(pkt, "ipv6", "dst") or ""
        if src:
            ip_ctx[src]["hits"] += 1
            if dst:
                ip_ctx[src]["hosts"].add(dst)
            ip_ctx[src]["protos"].add("IP")
        if dst:
            ip_ctx[dst]["hits"] += 1
            if src:
                ip_ctx[dst]["hosts"].add(src)
            ip_ctx[dst]["protos"].add("IP")

        if hasattr(pkt, "dns"):
            qname = safe_get_attr(pkt, "dns", "qry_name", "")
            if qname:
                d = qname.lower().rstrip(".")
                dom_ctx[d]["hits"] += 1
                if src:
                    dom_ctx[d]["hosts"].add(src)
                dom_ctx[d]["protos"].add("DNS")
            for ans_field in ("a", "aaaa"):
                val = safe_get_attr(pkt, "dns", ans_field, "")
                for ans_ip in _split_multi(val):
                    try:
                        ipaddress.ip_address(ans_ip)
                        ip_ctx[ans_ip]["hits"] += 1
                        if dst:
                            ip_ctx[ans_ip]["hosts"].add(dst)
                        ip_ctx[ans_ip]["protos"].add("DNS-Answer")
                    except ValueError:
                        pass

        if hasattr(pkt, "http"):
            host = safe_get_attr(pkt, "http", "host", "")
            if host:
                d = _strip_port(host).lower().rstrip(".")
                dom_ctx[d]["hits"] += 1
                if src:
                    dom_ctx[d]["hosts"].add(src)
                dom_ctx[d]["protos"].add("HTTP")

        if hasattr(pkt, "tls"):
            sni = safe_get_attr(pkt, "tls", "handshake_extensions_server_name", "")
            if sni:
                d = sni.lower().rstrip(".")
                dom_ctx[d]["hits"] += 1
                if src:
                    dom_ctx[d]["hosts"].add(src)
                dom_ctx[d]["protos"].add("TLS")

    return ip_ctx, dom_ctx


def extract_entities(packets) -> tuple:
    """Backwards-compatible helper returning (ips_set, domains_set)."""
    ip_ctx, dom_ctx = extract_entities_with_context(packets)
    return set(ip_ctx.keys()), set(dom_ctx.keys())


def _build_findings(ip_ctx: dict, dom_ctx: dict, feeds: dict) -> Tuple[List[Finding], List[dict]]:
    findings = []
    rows = []

    for ip, ctx in sorted(ip_ctx.items()):
        match = _match_ip(ip, feeds)
        if not match:
            continue
        indicator, source_file, note = match
        hosts = ", ".join(sorted(ctx["hosts"])[:5]) or "unknown"
        protos = ", ".join(sorted(ctx["protos"]))
        reason = f"feed: {source_file}" + (f" ({note})" if note else "")
        match_lbl = ip if indicator == ip else f"{ip} (in {indicator})"
        rows.append({
            "ioc": match_lbl,
            "kind": "IP" if indicator == ip else "CIDR",
            "hits": ctx["hits"],
            "source": reason,
            "hosts": hosts,
        })
        findings.append(Finding(
            title=f"Malicious IP matched: {match_lbl}",
            description=(
                f"Matched local offline feed ({reason}). "
                f"Observed {ctx['hits']} hit(s) via {protos}; peer(s): {hosts}."
            ),
            severity="high",
            confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"{match_lbl} <-> {hosts} ({reason}, {ctx['hits']} hits)",
            pattern="malicious_ip",
            interpretation=(
                "Threat Intelligence IP Match | "
                "IP matched a local offline reputation feed (exact or CIDR) | "
                "Shared CDN/cloud hosting IP previously abused, sinkholed domain, or stale feed entry"
            ),
            recommendation=(
                f"Investigate communication between {hosts} and {ip}, inspect payload/SNI context, "
                "and verify whether the feed entry is still active."
            ),
        ))

    for dom, ctx in sorted(dom_ctx.items()):
        match = _match_domain(dom, feeds)
        if not match:
            continue
        indicator, source_file, note = match
        hosts = ", ".join(sorted(ctx["hosts"])[:5]) or "unknown"
        protos = ", ".join(sorted(ctx["protos"]))
        reason = f"feed: {source_file}" + (f" ({note})" if note else "")
        match_lbl = dom if indicator == dom else f"{dom} (sub of {indicator})"
        rows.append({
            "ioc": match_lbl,
            "kind": "DOMAIN",
            "hits": ctx["hits"],
            "source": reason,
            "hosts": hosts,
        })
        findings.append(Finding(
            title=f"Malicious domain matched: {match_lbl}",
            description=(
                f"Matched local offline feed ({reason}). "
                f"Observed {ctx['hits']} hit(s) via {protos}; host(s): {hosts}."
            ),
            severity="high",
            confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"{match_lbl} from {hosts} ({reason}, {ctx['hits']} hits)",
            pattern="malicious_domain",
            interpretation=(
                "Threat Intelligence Domain Match | "
                "DNS query, HTTP Host, or TLS SNI matched a local offline reputation feed | "
                "Security researcher/sandbox lookup, browser prefetch, or outdated blocklist entry"
            ),
            recommendation=(
                f"Confirm whether requests for {dom} from {hosts} succeeded and isolate the endpoint if unexpected."
            ),
        ))

    return findings, rows


def analyze_frames_reputation(frames, config: Optional[dict] = None) -> List[Finding]:
    """Run offline reputation checks directly on native Frame objects."""
    cfg = config or {}
    feeds = load_feeds(
        feeds_dir=cfg.get("reputation_feeds_dir"),
        force_reload=bool(cfg.get("reputation_force_reload")),
    )
    if not feeds["ips"] and not feeds["cidrs"] and not feeds["domains"]:
        return []

    ip_ctx = defaultdict(lambda: {"hits": 0, "hosts": set(), "protos": set()})
    dom_ctx = defaultdict(lambda: {"hits": 0, "hosts": set(), "protos": set()})
    for fr in frames:
        src = fr.ip_src or fr.ip6_src or ""
        dst = fr.ip_dst or fr.ip6_dst or ""
        if src:
            ip_ctx[src]["hits"] += 1
            if dst:
                ip_ctx[src]["hosts"].add(dst)
            ip_ctx[src]["protos"].add("IP")
        if dst:
            ip_ctx[dst]["hits"] += 1
            if src:
                ip_ctx[dst]["hosts"].add(src)
            ip_ctx[dst]["protos"].add("IP")
        qname = getattr(fr, "dns_qname", "")
        if qname:
            d = qname.lower().rstrip(".")
            dom_ctx[d]["hits"] += 1
            if src:
                dom_ctx[d]["hosts"].add(src)
            dom_ctx[d]["protos"].add("DNS")
        for ans in getattr(fr, "dns_answers", ()) or ():
            try:
                ipaddress.ip_address(ans)
                ip_ctx[ans]["hits"] += 1
                if dst:
                    ip_ctx[ans]["hosts"].add(dst)
                ip_ctx[ans]["protos"].add("DNS-Answer")
            except ValueError:
                pass
        if getattr(fr, "payload", b"") and fr.tcp_dport in (80, 8080, 8000):
            m = re.search(rb"(?im)^Host:\s*([^\r\n:]+)", fr.payload)
            if m:
                d = m.group(1).decode("utf-8", "replace").strip().lower().rstrip(".")
                if d:
                    dom_ctx[d]["hits"] += 1
                    if src:
                        dom_ctx[d]["hosts"].add(src)
                    dom_ctx[d]["protos"].add("HTTP")

    findings, _ = _build_findings(ip_ctx, dom_ctx, feeds)
    return aggregate_findings(findings)


def run(packets, config: dict, console: Console) -> List[Finding]:
    findings = []
    console.print(module_header(MODULE_NUM, MODULE_NAME))

    feeds = load_feeds(
        feeds_dir=config.get("reputation_feeds_dir"),
        force_reload=bool(config.get("reputation_force_reload")),
    )

    if feeds["errors"]:
        for fname, err in feeds["errors"]:
            console.print(f"  [bold yellow][!][/] Could not read feed {fname}: {err}")

    if not feeds["ips"] and not feeds["cidrs"] and not feeds["domains"]:
        console.print("  [dim]No local reputation feeds found in data/reputation_feeds/.[/]")
        console.print("  [dim]Offline cross-check will not report findings.[/]")
        console.print(module_footer())
        return findings

    ip_ctx, dom_ctx = extract_entities_with_context(packets)
    findings, rows = _build_findings(ip_ctx, dom_ctx, feeds)

    console.print(
        f"  Feeds loaded: [bold white]{len(feeds['ips']):,}[/] IPs, "
        f"[bold white]{len(feeds['cidrs']):,}[/] CIDRs, "
        f"[bold white]{len(feeds['domains']):,}[/] domains "
        f"([dim]{len(feeds['files'])} file(s)[/])."
    )
    console.print(
        f"  Entities in capture: [bold white]{len(ip_ctx):,}[/] IPs, "
        f"[bold white]{len(dom_ctx):,}[/] domains."
    )
    console.print()

    if findings:
        console.print("  [bold bright_red][!] Matches found in local reputation feeds![/]")
        console.print()
        tbl = Table(
            box=box.ROUNDED,
            border_style="table_border",
            header_style="table_header",
            padding=(0, 1),
        )
        tbl.add_column("IOC", overflow="fold")
        tbl.add_column("Type", width=8)
        tbl.add_column("Hits", justify="right", width=6)
        tbl.add_column("Source / Note", overflow="fold")
        tbl.add_column("Peer(s)", overflow="fold")
        for r in rows[:25]:
            tbl.add_row(r["ioc"], r["kind"], str(r["hits"]), r["source"], r["hosts"])
        console.print(tbl)
        if len(rows) > 25:
            console.print(f"  [dim]... and {len(rows) - 25} more matches.[/]")
        console.print()
        findings = aggregate_findings(findings)
    else:
        console.print("  [bold bright_green][OK][/] [dim]No captured IP or domain matched local reputation feeds.[/]")
        console.print()

    console.print(module_footer())
    return findings
