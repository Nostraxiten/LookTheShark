"""
modules/synthetic.py — Heuristic "could this capture be synthetic?" check.

Deterministic signals with evidence and a suspicion score. This is a
heuristic, never proof: a lab capture can look real and a real capture
can look tidy. The module only says what it observed and how strongly
that pattern resembles generated traffic.
"""

import ipaddress
import re
from collections import Counter

MODULE_ID = "synthetic"
MODULE_NAME = "Possibly synthetic capture"

# Score at or above this asks the analyst before treating it as real.
SUSPECT_THRESHOLD = 35

# Near-total suspicion with many independent signals: audit automatically,
# without asking. Whoever tests the tool with a fully synthetic capture
# wants it audited anyway; the report stays marked as synthetic.
# Guard against a heuristic failure: a high score built from only a few
# heavy signals still asks. Both conditions must hold.
AUTO_AUDIT_THRESHOLD = 99
AUTO_AUDIT_MIN_SIGNALS = 5

DOCUMENTATION_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),    # TEST-NET-1, RFC 5737
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3
]
LAB_TLDS = (".example", ".test", ".invalid", ".example.com")
COMMON_TTLS = {63, 64, 127, 128, 254, 255}


def _signal(name, weight, evidence):
    return {"name": name, "weight": weight, "evidence": evidence}


def assess_packets(packets):
    """Assess an iterable of Scapy packets. Returns a plain dict."""
    from scapy.all import Ether, IP, TCP, UDP, DNS, Raw

    total = 0
    times = []
    ethertypes = Counter()
    ip_protos = Counter()
    doc_ips = Counter()
    lab_names = Counter()
    local_names = 0
    dns_names = 0
    windows = Counter()
    ttls = Counter()
    syn_isns = Counter()
    src_macs = Counter()
    payload_keys = set()
    payload_packets = 0
    retransmissions = 0
    zero_checksums = 0
    checksum_sampled = 0
    bad_ip_checksums = 0

    for pkt in packets:
        total += 1
        try:
            times.append(float(pkt.time))
        except Exception:
            pass
        if Ether in pkt:
            ethertypes[pkt[Ether].type] += 1
            src_macs[pkt[Ether].src.lower()] += 1
        if IP not in pkt:
            continue
        ip = pkt[IP]
        ip_protos[ip.proto] += 1
        ttls[ip.ttl] += 1
        for addr in (ip.src, ip.dst):
            try:
                parsed = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if any(parsed in net for net in DOCUMENTATION_NETS):
                doc_ips[addr] += 1
        if checksum_sampled < 2000:
            checksum_sampled += 1
            if ip.chksum == 0:
                zero_checksums += 1
            else:
                try:
                    probe = ip.copy()
                    original = probe.chksum
                    del probe.chksum
                    if IP(bytes(probe)).chksum != original:
                        bad_ip_checksums += 1
                except Exception:
                    pass
        if TCP in pkt:
            tcp = pkt[TCP]
            windows[tcp.window] += 1
            if tcp.flags & 0x02 and not tcp.flags & 0x10:
                syn_isns[tcp.seq] += 1
            if Raw in pkt:
                payload_packets += 1
                key = (ip.src, ip.dst, tcp.sport, tcp.dport, tcp.seq,
                       len(bytes(pkt[Raw].load)))
                if key in payload_keys:
                    retransmissions += 1
                payload_keys.add(key)
        if UDP in pkt and DNS in pkt and pkt[DNS].qd is not None:
            try:
                qname = pkt[DNS].qd.qname.decode("utf-8", errors="replace").rstrip(".").lower()
            except Exception:
                qname = ""
            if qname:
                dns_names += 1
                if qname.endswith(LAB_TLDS):
                    lab_names[qname] += 1
                elif qname.endswith((".lan", ".local", ".internal", ".home")):
                    local_names += 1

    signals = []

    if doc_ips:
        signals.append(_signal(
            "Documentation IPs (TEST-NET, RFC 5737)", 25,
            f"{sum(doc_ips.values())} packets with IPs that do not exist on the "
            f"real Internet: {', '.join(sorted(doc_ips)[:6])}"))

    if lab_names:
        signals.append(_signal(
            "Laboratory names in DNS", 20,
            f"{sum(lab_names.values())} queries to domains reserved for "
            f"examples: {', '.join(sorted(lab_names)[:5])}"))
    elif dns_names and local_names / dns_names > 0.8:
        signals.append(_signal(
            "Only internal laboratory names", 5,
            f"{local_names}/{dns_names} DNS queries are .lan/.local/.internal"))

    repeated_isn = [(isn, n) for isn, n in syn_isns.most_common(3) if n >= 5]
    if repeated_isn:
        isn, n = repeated_isn[0]
        round_note = " (round value)" if isn % 1000 == 0 else ""
        signals.append(_signal(
            "Repeated initial TCP sequence numbers", 15,
            f"ISN {isn}{round_note} repeats across {n} SYN; a real system "
            "chooses unpredictable ISNs per connection"))

    if len(times) >= 100:
        deltas = [round((b - a) * 1000) for a, b in zip(times, times[1:]) if b > a and round((b-a)*1000) > 0]
        if deltas:
            top_delta, top_count = Counter(deltas).most_common(1)[0]
            share = top_count / len(deltas)
            if share >= 0.25:
                signals.append(_signal(
                    "Overly regular timing", 15,
                    f"{share:.0%} of inter-packet intervals are "
                    f"exactly {top_delta} ms"))
        if times and abs(times[0] - round(times[0])) < 0.001:
            signals.append(_signal(
                "Starts on an exact second", 5,
                "the first packet lands on a round second, typical of a "
                "generator with a fixed start time"))

    tcp_total = sum(windows.values())
    if tcp_total >= 200 and windows:
        top_window, top_count = windows.most_common(1)[0]
        share = top_count / tcp_total
        if share >= 0.9 and len(src_macs) >= 5:
            signals.append(_signal(
                "Uniform TCP window across all devices", 10,
                f"{share:.0%} of TCP packets use window {top_window} "
                f"across {len(src_macs)} distinct MAC addresses; different systems "
                "and devices do not coincide like that"))

    ip_total = sum(ttls.values())
    if ip_total >= 200:
        odd = sum(n for ttl, n in ttls.items() if ttl not in COMMON_TTLS)
        odd_kinds = sum(1 for ttl in ttls if ttl not in COMMON_TTLS)
        if odd / ip_total >= 0.1 and odd_kinds <= 3:
            odd_values = ", ".join(str(t) for t, _ in ttls.most_common()
                                   if t not in COMMON_TTLS)
            signals.append(_signal(
                "Unusual TTL values en masse", 10,
                f"{odd / ip_total:.0%} of packets carry TTL "
                f"({odd_values}), not the typical initial 64/128/255 "
                "nor one hop less"))

    if total >= 500 and len(ethertypes) <= 2 and len(ip_protos) <= 3:
        signals.append(_signal(
            "No background noise from a real network", 10,
            f"only {len(ethertypes)} Ethernet type(s) and {len(ip_protos)} "
            "IP protocol(s) in the whole capture: no IPv6, service discovery "
            "or incidental traffic"))

    locally_administered = [mac for mac in src_macs
                            if int(mac.split(":")[0], 16) & 0x02]
    if src_macs and len(locally_administered) / len(src_macs) >= 0.5:
        signals.append(_signal(
            "Invented MAC addresses (locally administered)", 10,
            f"{len(locally_administered)}/{len(src_macs)} source MAC addresses "
            "belong to no vendor"))

    if payload_packets >= 500 and retransmissions == 0:
        signals.append(_signal(
            "Perfect TCP with no retransmissions", 5,
            f"{payload_packets} TCP data packets and zero retransmissions"))

    if checksum_sampled >= 200 and zero_checksums / checksum_sampled >= 0.5:
        signals.append(_signal(
            "Zero IP checksums en masse", 5,
            f"{zero_checksums}/{checksum_sampled} sampled packets with no "
            "computed IP checksum"))
    elif checksum_sampled >= 200 and bad_ip_checksums / checksum_sampled >= 0.2:
        signals.append(_signal(
            "Incorrect IP checksums en masse", 5,
            f"{bad_ip_checksums}/{checksum_sampled} sampled packets with an "
            "IP checksum that does not add up (capture offload can also cause this)"))

    score = min(100, sum(s["weight"] for s in signals))
    if score >= 65:
        level = "high"
    elif score >= SUSPECT_THRESHOLD:
        level = "medium"
    elif score >= 15:
        level = "low"
    else:
        level = "no relevant suspicion"

    weak = {"Overly regular timing", "Unusual TTL values en masse",
            "No background noise from a real network", "Starts on an exact second",
            "Only internal laboratory names"}
    strong = [x for x in signals if x["name"] not in weak]
    assessment = {
        "packets": total,
        "score": score,
        "level": level,
        "suspect": score >= SUSPECT_THRESHOLD and bool(strong),
        "threshold": SUSPECT_THRESHOLD,
        "signals": signals,
        "signal_count": len(signals),
        "note": "Heuristic, not proof: a laboratory capture can "
                "look real and a real one can look tidy.",
    }
    assessment["auto_audit"] = decision(assessment) == "auto"
    return assessment


def decision(assessment):
    """What to do with a synthetic-suspicion assessment.

    "proceed": no relevant suspicion, analyse normally.
    "ask":     suspect (35-98, or 99-100 from too few signals): ask the
               analyst in interactive mode before treating it as real.
    "auto":    99-100 with at least AUTO_AUDIT_MIN_SIGNALS independent
               signals coinciding: audit as if real without asking, report
               still marked. A near-total score from a handful of heavy
               signals could be a heuristic failure, so that still asks.
    """
    if not assessment.get("suspect"):
        return "proceed"
    if (assessment.get("score", 0) >= AUTO_AUDIT_THRESHOLD
            and len(assessment.get("signals", [])) >= AUTO_AUDIT_MIN_SIGNALS):
        return "auto"
    return "ask"


def assess_capture(pcap_path):
    """Stream a capture file and assess it without loading it all."""
    from scapy.all import PcapReader

    with PcapReader(str(pcap_path)) as reader:
        return assess_packets(reader)


def format_notice(assessment):
    """Human-readable warning block, shared by console and reports."""
    lines = [
        "POSSIBLY SYNTHETIC CAPTURE",
        f"{assessment['level'].capitalize()} suspicion ({assessment['score']}/100). "
        "This is a heuristic with evidence, not proof that it is fake.",
    ]
    for signal in assessment["signals"]:
        lines.append(f"- {signal['name']} (+{signal['weight']}): {signal['evidence']}")
    if decision(assessment) == "auto":
        lines.append(
            f"Near-total suspicion with {len(assessment['signals'])} independent "
            "signals coinciding: audited automatically as if "
            "it were real, without asking, with this warning in the report.")
    lines.append(assessment["note"])
    return "\n".join(lines)
