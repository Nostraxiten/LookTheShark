"""
modules/dns_analysis.py — DNS Analysis Module.

Extracts DNS queries/responses (from both tshark/pyshark packets and native
Frame objects), calculates domain entropy to detect DGA/tunneling, and audits
NXDOMAIN bursts, unique-subdomain cardinality, TXT/NULL/ANY abuse, fast-flux,
DNS rebinding, and contradictory/spoofed responses.
"""

import ipaddress
import math
import re
from collections import defaultdict, Counter
from datetime import datetime, timezone
from typing import List, Optional

from rich.console import Console
from rich.table import Table
from rich import box

from modules import Finding, aggregate_findings, Confidence, safe_get_attr
from ui.theme import module_header, module_footer, severity_style


MODULE_NUM  = 3
MODULE_NAME = "DNS"
MODULE_ID   = "dns"

ENTROPY_THRESHOLD = 3.8
TUNNEL_LABEL_LEN  = 50
TUNNEL_UNIQUE_SUBS = 15
NXDOMAIN_MIN_COUNT = 5
FAST_FLUX_MIN_IPS  = 6
FAST_FLUX_MAX_TTL  = 300

# ── Tunneling QPS threshold ────────────────────────────────────────────────────
TUNNEL_QPS_THRESHOLD = 5.0   # queries/second sustained to a single resolver
TUNNEL_MIN_SPAN_S    = 2.0   # minimum observation window in seconds

_QTYPE_NAMES = {
    "1": "A", "2": "NS", "5": "CNAME", "6": "SOA", "10": "NULL",
    "12": "PTR", "15": "MX", "16": "TXT", "28": "AAAA", "33": "SRV",
    "46": "RRSIG", "48": "DNSKEY", "255": "ANY",
}

_TWO_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.es", "org.es", "nom.es",
    "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp", "com.br",
    "com.mx", "co.nz", "co.in", "com.cn", "co.za",
}

_BENIGN_INFRA_SUFFIXES = (
    ".in-addr.arpa",
    ".ip6.arpa",
    ".local",
    ".arpa",
)
_CDN_CLOUD_SUFFIXES = (
    "cloudfront.net",
    "amazonaws.com",
    "googleusercontent.com",
    "googleapis.com",
    "akamaiedge.net",
    "akadns.net",
    "edgekey.net",
    "azureedge.net",
    "fastly.net",
    "1e100.net",
)

_VOWELS = set("aeiou")


def _normalize_qtype(qtype) -> str:
    s = str(qtype or "").strip().upper()
    return _QTYPE_NAMES.get(s, s)


def _base_domain(domain: str) -> str:
    """Best-effort eTLD+1 extraction handling common two-part TLDs."""
    parts = [p for p in domain.lower().rstrip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    tail2 = ".".join(parts[-2:])
    if tail2 in _TWO_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def _target_label(domain: str) -> str:
    """Return the deepest/most indicative label (excluding eTLD) for entropy."""
    d = domain.lower().rstrip(".")
    base = _base_domain(d)
    if d.endswith("." + base):
        sub = d[:-(len(base) + 1)]
        # Pick the highest-entropy label if multiple subdomains exist
        labels = [lbl for lbl in sub.split(".") if lbl]
        if labels:
            return max(labels, key=lambda l: (len(l) >= 6, _shannon(l)))
    parts = base.split(".")
    return parts[0] if parts else d


def _shannon(text: str) -> float:
    if not text:
        return 0.0
    freq = Counter(text.lower())
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def entropy_score(domain: str) -> float:
    """Calculates Shannon entropy of a domain name without the TLD."""
    parts = domain.rstrip(".").split(".")
    if len(parts) > 1:
        label = ".".join(parts[:-1])
    else:
        label = domain
    return _shannon(label)


def _is_dns_response(qr_value: str) -> bool:
    """Return True if the pyshark dns.flags_response field indicates a response.

    Normalises both modern tshark string "True"/"False" and RFC "1"/"0".
    """
    return str(qr_value).strip().lower() in ("1", "true")


def _parse_rcode(val) -> int:
    s = str(val if val is not None else "").strip().lower()
    if s in ("", "-1"):
        return -1
    if s in ("nxdomain", "name error"):
        return 3
    if s in ("noerror", "ok"):
        return 0
    if s in ("servfail",):
        return 2
    if s in ("refused",):
        return 5
    try:
        return int(s, 0)
    except ValueError:
        return -1


def _parse_ttl(val) -> Optional[int]:
    s = str(val if val is not None else "").strip()
    if not s:
        return None
    # tshark may emit comma-separated TTLs for multi-answer packets
    first = s.split(",")[0].strip()
    try:
        return int(first)
    except ValueError:
        return None


def _parse_ts(raw) -> Optional[datetime]:
    if raw is None or raw == "":
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    if isinstance(raw, (int, float)):
        try:
            return datetime.fromtimestamp(float(raw), tz=timezone.utc)
        except Exception:
            return None
    s = str(raw).strip()
    if not s:
        return None
    try:
        # Handle pure numeric epoch strings
        return datetime.fromtimestamp(float(s), tz=timezone.utc)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _split_multi(val) -> List[str]:
    if not val:
        return []
    return [x.strip() for x in str(val).split(",") if x.strip()]


def extract_dns_queries(packets) -> list:
    """Extracts all DNS queries and responses from tshark/pyshark packets."""
    queries = []

    for pkt in packets:
        if not hasattr(pkt, "dns"):
            continue

        dns_layer = pkt.dns
        qr = safe_get_attr(pkt, "dns", "flags_response", "")
        query_name = safe_get_attr(pkt, "dns", "qry_name", "")
        query_type = _normalize_qtype(safe_get_attr(pkt, "dns", "qry_type", ""))

        if not query_name:
            continue

        # Support both IPv4 and IPv6
        src = safe_get_attr(pkt, "ip", "src", "") or safe_get_attr(pkt, "ipv6", "src", "")
        dst = safe_get_attr(pkt, "ip", "dst", "") or safe_get_attr(pkt, "ipv6", "dst", "")

        answers = []
        for field in ("a", "aaaa", "cname", "txt"):
            try:
                if hasattr(dns_layer, field):
                    val = getattr(dns_layer, field)
                    if val:
                        answers.extend(_split_multi(val))
            except Exception:
                pass

        rcode = _parse_rcode(safe_get_attr(pkt, "dns", "flags_rcode", ""))
        ttl = _parse_ttl(safe_get_attr(pkt, "dns", "resp_ttl", ""))
        txid = str(safe_get_attr(pkt, "dns", "id", "") or "")

        timestamp = ""
        try:
            timestamp = str(pkt.sniff_time)
        except Exception:
            pass

        queries.append({
            "name": query_name,
            "type": query_type,
            "src": src,
            "dst": dst,
            "answers": answers,
            "is_response": _is_dns_response(qr),
            "rcode": rcode,
            "ttl": ttl,
            "txid": txid,
            "timestamp": timestamp,
        })

    return queries


def queries_from_frames(frames) -> list:
    """Convert native LookTheShark Frame objects into DNS query dicts."""
    queries = []
    for fr in frames:
        if not getattr(fr, "dns_qname", ""):
            continue
        src = fr.ip_src or fr.ip6_src or ""
        dst = fr.ip_dst or fr.ip6_dst or ""
        ttls = getattr(fr, "dns_ttls", ()) or ()
        queries.append({
            "name": fr.dns_qname,
            "type": _normalize_qtype(getattr(fr, "dns_qtype", "")),
            "src": src,
            "dst": dst,
            "src_mac": getattr(fr, "eth_src", ""),
            "answers": list(getattr(fr, "dns_answers", ()) or ()),
            "is_response": getattr(fr, "dns_qr", -1) == 1,
            "rcode": getattr(fr, "dns_rcode", -1),
            "ttl": min(ttls) if ttls else None,
            "txid": str(getattr(fr, "dns_id", "")),
            "timestamp": str(getattr(fr, "time", "")),
        })
    return queries


def _is_benign_infra_domain(domain: str) -> bool:
    """Return True for reverse-DNS, mDNS/DNS-SD, or DKIM service labels."""
    d = domain.lower().rstrip(".")
    if d.endswith(_BENIGN_INFRA_SUFFIXES):
        return True
    if "._domainkey." in d or d.startswith("_") or "._tcp." in d or "._udp." in d:
        return True
    return False


def _looks_algorithmic_label(label: str) -> bool:
    """Heuristic for DGA-like consonant/digit density on a single label."""
    clean = re.sub(r"[^a-z0-9]", "", label.lower())
    if len(clean) < 10:
        return False
    digits = sum(c.isdigit() for c in clean)
    vowels = sum(c in _VOWELS for c in clean)
    if digits / len(clean) >= 0.35 and len(clean) >= 12:
        return True
    if vowels == 0 and len(clean) >= 10:
        return True
    return False


_INTERNAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _is_private_or_loopback(ip_str: str) -> bool:
    """True only for real RFC1918/loopback/link-local/ULA addresses.

    Note: Python 3.11+ ip.is_private also matches RFC5737/RFC3849
    documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
    2001:db8::/32), which would trigger false DNS rebinding alerts in labs.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in net for net in _INTERNAL_NETS)
    except ValueError:
        return False


def detect_dga(queries: list) -> List[Finding]:
    """Detects domains with high entropy, algorithmic labels, or NXDOMAIN bursts."""
    findings = []
    checked = set()
    nx_by_client = defaultdict(set)
    resp_by_client = Counter()

    for q in queries:
        domain = q["name"].lower().rstrip(".")
        if _is_benign_infra_domain(domain):
            continue

        if q.get("is_response"):
            client = q.get("dst", "")
            resp_by_client[client] += 1
            if q.get("rcode") == 3:
                nx_by_client[client].add(domain)

        if domain in checked:
            continue
        checked.add(domain)

        base = _base_domain(domain)
        label = _target_label(domain)
        ent = max(entropy_score(domain), _shannon(label))
        algo = _looks_algorithmic_label(label)

        # Skip genuinely tiny single-label domains like "a.io" / "go.co"
        if domain == base and len(label) <= 4 and not algo:
            continue

        if ent >= ENTROPY_THRESHOLD or algo:
            is_cdn = any(domain == s or domain.endswith("." + s) for s in _CDN_CLOUD_SUFFIXES)
            reason = (
                f"Shannon entropy: {ent:.2f} (threshold: {ENTROPY_THRESHOLD})"
                + ("; algorithmic consonant/digit pattern" if algo else "")
                + ". "
            )
            findings.append(Finding(
                title=f"High entropy domain: {domain}",
                description=(
                    reason
                    + ("Matches a known CDN/cloud provider suffix where randomized subdomains are common. "
                       if is_cdn else
                       "Could indicate an algorithmically generated domain (DGA). ")
                    + "Review manually."
                ),
                severity="low" if is_cdn else "medium",
                confidence=Confidence.LOW if is_cdn else Confidence.MEDIUM,
                module=MODULE_ID,
                evidence=f"Query from {q['src']} -> {q['dst']}",
                pattern="dga",
                timestamp=q.get("timestamp", ""),
                interpretation=(
                    "Domain Generation Algorithms (DGA) / C2 Communication | "
                    "High Shannon entropy or algorithmic label in query domain | "
                    "Legitimate CDNs, cloud load balancers, anti-spam lookups, or UUID-based API endpoints"
                ),
                recommendation=(
                    f"Check NXDOMAIN responses for {domain} and verify if {q['src']} "
                    "resolves legitimate cloud/CDN assets or unknown C2 infrastructure."
                ),
            ))

    # NXDOMAIN burst detection per client
    for client, nx_domains in nx_by_client.items():
        total_resp = resp_by_client.get(client, 0)
        if len(nx_domains) >= NXDOMAIN_MIN_COUNT and total_resp > 0:
            ratio = len(nx_domains) / max(1, total_resp)
            if ratio >= 0.30 or len(nx_domains) >= 15:
                sample = ", ".join(sorted(nx_domains)[:5])
                findings.append(Finding(
                    title=f"High NXDOMAIN burst: {client} ({len(nx_domains)} domains)",
                    description=(
                        f"{client} received NXDOMAIN for {len(nx_domains)} unique domain(s) "
                        f"({ratio * 100:.0f}% of DNS responses). Sample: {sample}. "
                        "Classic indicator of active DGA malware or misconfigured resolver."
                    ),
                    severity="high" if len(nx_domains) >= 15 or ratio >= 0.6 else "medium",
                    confidence=Confidence.HIGH if len(nx_domains) >= 15 else Confidence.MEDIUM,
                    module=MODULE_ID,
                    evidence=f"{client} NXDOMAIN x{len(nx_domains)} ({sample})",
                    pattern="dga_nxdomain_burst",
                    interpretation=(
                        "DGA NXDOMAIN Burst | Many non-existent domains resolved by one client | "
                        "Misconfigured search domain or aggressive browser/app telemetry"
                    ),
                ))

    return findings


def detect_tunneling(
    queries: list,
    threshold: float = TUNNEL_QPS_THRESHOLD,
    min_span: float = TUNNEL_MIN_SPAN_S,
) -> List[Finding]:
    """Detects potential DNS tunneling via long labels, unique-subdomain fan-out,
    suspicious record types (TXT/NULL/ANY), or sustained query rate.
    """
    findings = []

    # 1. Long subdomains
    checked_long = set()
    subs_by_base = defaultdict(set)
    clients_by_base = defaultdict(set)
    qtype_counts = defaultdict(Counter)  # (src, dst) -> Counter(qtype)

    for q in queries:
        domain = q["name"].lower().rstrip(".")
        if _is_benign_infra_domain(domain):
            continue
        parts = domain.split(".")

        for part in parts:
            if len(part) > TUNNEL_LABEL_LEN and domain not in checked_long:
                checked_long.add(domain)
                findings.append(Finding(
                    title=f"Unusually long subdomain: {domain[:60]}...",
                    description=(
                        f"Label with {len(part)} characters detected. "
                        "Long subdomains are typical of DNS tunneling (encoded payloads). "
                        "Review manually."
                    ),
                    severity="high",
                    confidence=Confidence.MEDIUM,
                    module=MODULE_ID,
                    evidence=f"Query from {q['src']} -> {q['dst']}",
                    pattern="dns_tunneling",
                    timestamp=q.get("timestamp", ""),
                    interpretation=(
                        "DNS Tunneling / Data Exfiltration | "
                        "Unusually long DNS label (>50 chars) containing encoded data payload | "
                        "Legitimate antivirus update queries, DKIM/SPF DNS records, or cryptographic handshake identifiers"
                    ),
                    recommendation=(
                        f"Inspect TXT/NULL/CNAME payloads for {domain[:40]} and check if {q['src']} "
                        "is running an authorized security agent or a DNS tunnel client."
                    ),
                ))

        if not q["is_response"]:
            base = _base_domain(domain)
            if domain != base and not any(base == s or base.endswith("." + s) for s in _CDN_CLOUD_SUFFIXES):
                subs_by_base[base].add(domain)
                clients_by_base[base].add(q["src"])
            qt = _normalize_qtype(q.get("type", ""))
            if qt:
                qtype_counts[(q["src"], q["dst"])][qt] += 1

    # 2. High unique-subdomain cardinality (catches short-label iodine/dnscat2 tunnels)
    for base, subs in subs_by_base.items():
        if len(subs) >= TUNNEL_UNIQUE_SUBS:
            avg_ent = sum(_shannon(_target_label(s)) for s in list(subs)[:50]) / min(len(subs), 50)
            if avg_ent >= 2.8:
                src_list = ", ".join(sorted(c for c in clients_by_base[base] if c)[:4])
                findings.append(Finding(
                    title=f"DNS tunneling shape (high subdomain cardinality): *.{base}",
                    description=(
                        f"{len(subs)} unique subdomains queried under {base} "
                        f"(avg label entropy {avg_ent:.2f}) from {src_list or 'unknown'}. "
                        "Matches encoded tunneling tools (iodine, dnscat2, dns2tcp)."
                    ),
                    severity="high",
                    confidence=Confidence.HIGH if avg_ent >= 3.4 else Confidence.MEDIUM,
                    module=MODULE_ID,
                    evidence=f"*.{base}: {len(subs)} unique subdomains, avg entropy {avg_ent:.2f}",
                    pattern="dns_tunneling_cardinality",
                    interpretation=(
                        "DNS Tunneling (Subdomain Cardinality) | Many unique high-entropy subdomains under one base domain | "
                        "CDN/anti-spam/RBL lookups or automated wildcard health checks"
                    ),
                ))

    # 3. Record-type abuse: NULL / TXT / ANY amplification
    for (src, dst), counts in qtype_counts.items():
        if counts["NULL"] >= 3:
            findings.append(Finding(
                title=f"Suspicious DNS NULL queries: {src} -> {dst}",
                description=f"{counts['NULL']} DNS NULL (type 10) queries observed — almost exclusively used by DNS tunneling (e.g. iodine).",
                severity="high",
                confidence=Confidence.HIGH,
                module=MODULE_ID,
                evidence=f"{src} -> {dst} NULL x{counts['NULL']}",
                pattern="dns_tunneling_null",
            ))
        if counts["TXT"] >= 15:
            findings.append(Finding(
                title=f"Heavy DNS TXT querying: {src} -> {dst}",
                description=f"{counts['TXT']} DNS TXT queries observed — commonly used for DNS C2 or exfiltration.",
                severity="medium",
                confidence=Confidence.MEDIUM,
                module=MODULE_ID,
                evidence=f"{src} -> {dst} TXT x{counts['TXT']}",
                pattern="dns_txt_heavy",
            ))
        if counts["ANY"] >= 5:
            findings.append(Finding(
                title=f"DNS ANY amplification/recon queries: {src} -> {dst}",
                description=f"{counts['ANY']} DNS ANY (type 255) queries observed — often used in amplification DDoS or reconnaissance.",
                severity="medium",
                confidence=Confidence.HIGH,
                module=MODULE_ID,
                evidence=f"{src} -> {dst} ANY x{counts['ANY']}",
                pattern="dns_any_abuse",
            ))

    # 4. Sustained query rate per (client_src, resolver_dst) — queries only
    queries_per_pair = defaultdict(list)
    for q in queries:
        if not q["is_response"]:
            queries_per_pair[(q["src"], q["dst"])].append(q)

    for (src, dst), qs in queries_per_pair.items():
        if len(qs) < 10:
            continue

        timestamps = [ts for q in qs if (ts := _parse_ts(q.get("timestamp"))) is not None]
        if len(timestamps) >= 2:
            timestamps.sort()
            span = (timestamps[-1] - timestamps[0]).total_seconds()
            if span >= min_span and span > 0:
                qps = len(timestamps) / span
                if qps >= threshold:
                    findings.append(Finding(
                        title=f"High DNS query rate: {src} -> {dst}",
                        description=(
                            f"{qps:.1f} queries/second sustained over {span:.0f}s "
                            f"(threshold: {threshold} qps, min window: {min_span}s). "
                            "Could indicate DNS tunneling or high-rate exfiltration. "
                            "Review manually."
                        ),
                        severity="high",
                        confidence=Confidence.MEDIUM,
                        module=MODULE_ID,
                        evidence=f"{src} -> {dst}: {len(qs)} queries in {span:.0f}s",
                        pattern="dns_tunneling",
                        interpretation=(
                            "DNS Tunneling / Exfiltration Rate Anomaly | "
                            f"DNS query rate exceeding {threshold} queries/second from a single client to a resolver "
                            f"sustained over at least {min_span}s | "
                            "Legitimate high-volume recursive resolver traffic, intense web browser prefetching, or local DNS cache misses"
                        ),
                        recommendation=(
                            f"Check queried domain diversity from {src}; a single base domain with many unique "
                            "subdomains strongly confirms DNS tunneling."
                        ),
                    ))

    return findings


def detect_dns_threats(queries: list) -> List[Finding]:
    """Detect fast-flux DNS, DNS rebinding, and contradictory/spoofed answers."""
    findings = []
    ips_by_domain = defaultdict(set)
    min_ttl_by_domain = {}
    ans_by_tx = defaultdict(list)

    for q in queries:
        if not q.get("is_response"):
            continue
        domain = q["name"].lower().rstrip(".")
        if _is_benign_infra_domain(domain):
            continue
        answers = [a for a in (q.get("answers") or []) if a]
        ip_answers = []
        for a in answers:
            try:
                ipaddress.ip_address(a)
                ip_answers.append(a)
            except ValueError:
                pass
        if ip_answers:
            ips_by_domain[domain].update(ip_answers)
            ttl = q.get("ttl")
            if ttl is not None:
                prev = min_ttl_by_domain.get(domain)
                min_ttl_by_domain[domain] = ttl if prev is None else min(prev, ttl)

            # DNS rebinding: public-looking domain resolving to private/loopback IP
            if "." in domain and not domain.endswith((".local", ".lan", ".corp", ".internal", ".home", ".arpa", ".test")):
                priv_hits = [ip for ip in ip_answers if _is_private_or_loopback(ip)]
                if priv_hits and domain not in ("localhost",):
                    findings.append(Finding(
                        title=f"Possible DNS rebinding: {domain} -> {', '.join(priv_hits[:3])}",
                        description=(
                            f"External-looking domain {domain} resolved to private/loopback address "
                            f"{', '.join(priv_hits[:3])}. Could be DNS rebinding or split-horizon internal DNS."
                        ),
                        severity="medium",
                        confidence=Confidence.LOW,
                        module=MODULE_ID,
                        evidence=f"{q['src']} -> {q['dst']}: {domain} -> {', '.join(priv_hits[:3])}",
                        pattern="dns_rebinding",
                        timestamp=q.get("timestamp", ""),
                    ))

        txid = q.get("txid", "")
        if txid and answers:
            qtype = _normalize_qtype(q.get("type", ""))
            responder = q.get("src_mac") or q.get("src", "")
            ans_by_tx[(q.get("dst", ""), txid, domain, qtype)].append(
                (frozenset(answers), responder))

    # Fast-flux detection
    for domain, ips in ips_by_domain.items():
        if any(domain == s or domain.endswith("." + s) for s in _CDN_CLOUD_SUFFIXES):
            continue
        min_ttl = min_ttl_by_domain.get(domain)
        if len(ips) >= FAST_FLUX_MIN_IPS and (min_ttl is None or min_ttl <= FAST_FLUX_MAX_TTL):
            findings.append(Finding(
                title=f"Possible Fast-Flux DNS: {domain} ({len(ips)} IPs)",
                description=(
                    f"{domain} resolved to {len(ips)} distinct IP addresses"
                    + (f" with low TTL ({min_ttl}s)" if min_ttl is not None else "")
                    + ". Common in resilient botnet/C2 hosting or large round-robin CDNs."
                ),
                severity="medium",
                confidence=Confidence.LOW if min_ttl is None else Confidence.MEDIUM,
                module=MODULE_ID,
                evidence=f"{domain}: {len(ips)} IPs, min_ttl={min_ttl}",
                pattern="dns_fast_flux",
            ))

    # Contradictory answers for same (client, txid, domain, qtype) from >= 2 responders
    for (client, txid, domain, qtype), items in ans_by_tx.items():
        unique_sets = {ans for ans, _ in items}
        responders = {resp for _, resp in items if resp}
        if len(unique_sets) >= 2 and len(responders) >= 2:
            disjoint = all(
                not (left & right)
                for i, left in enumerate(unique_sets)
                for right in list(unique_sets)[i + 1:]
            )
            if disjoint:
                preview = "; ".join(", ".join(sorted(s)[:3]) for s in list(unique_sets)[:3])
                findings.append(Finding(
                    title=f"Contradictory DNS answers (possible spoofing): {domain}",
                    description=(
                        f"Query id {txid} ({qtype or '?'}) to {client} received conflicting answers "
                        f"from {len(responders)} responders ({', '.join(sorted(responders)[:3])}): {preview}."
                    ),
                    severity="high",
                    confidence=Confidence.HIGH,
                    module=MODULE_ID,
                    evidence=f"txid={txid} {domain} ({qtype}): {preview}",
                    pattern="dns_spoofing",
                ))

    return findings


def analyze_frames_dns(frames, config: Optional[dict] = None) -> List[Finding]:
    """Run the full DNS analysis suite directly on native Frame objects."""
    cfg = config or {}
    queries = queries_from_frames(frames)
    if not queries:
        return []
    findings = []
    findings.extend(detect_dga(queries))
    findings.extend(detect_tunneling(
        queries,
        threshold=cfg.get("dns_tunnel_qps_threshold", TUNNEL_QPS_THRESHOLD),
        min_span=cfg.get("dns_tunnel_min_span_s", TUNNEL_MIN_SPAN_S),
    ))
    findings.extend(detect_dns_threats(queries))
    return aggregate_findings(findings)


def run(packets, config: dict, console: Console) -> List[Finding]:
    """Executes DNS analysis."""
    findings = []

    console.print(module_header(MODULE_NUM, MODULE_NAME))

    queries = extract_dns_queries(packets)

    if not queries:
        console.print("  [dim]No DNS packets found in capture.[/]")
        console.print(module_footer())
        return findings

    # ── Summary ────────────────────────────────────────
    unique_domains = set(q["name"].lower().rstrip(".") for q in queries)
    query_only     = [q for q in queries if not q["is_response"]]
    response_only  = [q for q in queries if q["is_response"]]
    nx_count       = sum(1 for q in response_only if q.get("rcode") == 3)

    console.print(f"  DNS Queries:       [bold white]{len(query_only)}[/]")
    console.print(f"  DNS Responses:     [bold white]{len(response_only)}[/]")
    console.print(f"  Unique Domains:    [bold white]{len(unique_domains)}[/]")
    if nx_count:
        console.print(f"  NXDOMAIN Replies:  [bold yellow]{nx_count}[/]")
    qtypes = Counter(q["type"] for q in query_only if q.get("type"))
    if qtypes:
        qtype_summary = ", ".join(f"{k}:{v}" for k, v in qtypes.most_common(6))
        console.print(f"  Query Types:       [dim]{qtype_summary}[/]")
    console.print()

    # ── Most queried domains ───────────────────────────
    domain_counts = Counter(q["name"].lower().rstrip(".") for q in query_only)

    table = Table(
        show_header=True,
        header_style="table_header",
        box=box.SIMPLE_HEAVY,
        border_style="table_border",
        padding=(0, 1),
        title="Most Queried Domains",
        title_style="bold white",
    )
    table.add_column("Domain", style="bold cyan", width=40)
    table.add_column("Queries", justify="right", width=10)
    table.add_column("Entropy", justify="right", width=10)

    for domain, count in domain_counts.most_common(15):
        ent = entropy_score(domain)
        ent_style = "bold yellow" if ent >= ENTROPY_THRESHOLD else "dim"
        table.add_row(
            domain[:40],
            f"{count:,}",
            f"[{ent_style}]{ent:.2f}[/]",
        )
    console.print(table)
    console.print()

    # ── Detection ──────────────────────────────────────
    findings.extend(detect_dga(queries))

    qps_threshold = config.get("dns_tunnel_qps_threshold", TUNNEL_QPS_THRESHOLD)
    min_span      = config.get("dns_tunnel_min_span_s", TUNNEL_MIN_SPAN_S)
    findings.extend(detect_tunneling(queries, threshold=qps_threshold, min_span=min_span))
    findings.extend(detect_dns_threats(queries))

    if findings:
        console.print()
        findings = aggregate_findings(findings)
        for f in findings:
            console.print(f"  {severity_style(f.severity)}  {f.title}")
            console.print(f"      [dim]{f.description}[/]")
            console.print(f"      [dim]-> {f.evidence}[/]")
            console.print(f"      [dim]Review manually.[/]")
        console.print()
    else:
        console.print("  [bold bright_green][OK][/] [dim]No DNS anomalies detected.[/]")
        console.print()

    console.print(module_footer())
    return findings
