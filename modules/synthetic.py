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


def _ip_checksum_ok(header):
    if len(header) < 20 or len(header) % 2:
        return False
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) | header[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def assess_packets(packets):
    """Assess frames (or Scapy packets, converted). Returns a plain dict."""
    from modules.frames import iter_frames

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
    doc_nets = tuple(str(n.network_address).rsplit(".", 1)[0] + "."
                     for n in DOCUMENTATION_NETS)

    for fr in iter_frames(packets):
        total += 1
        times.append(fr.time)
        if fr.eth_type:
            ethertypes[fr.eth_type] += 1
        if fr.eth_src:
            src_macs[fr.eth_src] += 1
        if not fr.ip_src:
            continue
        ip_protos[fr.ip_proto] += 1
        ttls[fr.ip_ttl] += 1
        for addr in (fr.ip_src, fr.ip_dst):
            if addr.startswith(doc_nets):
                doc_ips[addr] += 1
        if checksum_sampled < 2000 and fr.ip_header:
            checksum_sampled += 1
            if fr.ip_chksum == 0:
                zero_checksums += 1
            elif not _ip_checksum_ok(fr.ip_header):
                bad_ip_checksums += 1
        if fr.tcp_sport >= 0:
            windows[fr.tcp_window] += 1
            if fr.tcp_flags & 0x02 and not fr.tcp_flags & 0x10:
                syn_isns[fr.tcp_seq] += 1
            if fr.payload_len:
                payload_packets += 1
                key = (fr.ip_src, fr.ip_dst, fr.tcp_sport, fr.tcp_dport,
                       fr.tcp_seq, fr.payload_len)
                if key in payload_keys:
                    retransmissions += 1
                payload_keys.add(key)
        if fr.udp_sport >= 0 and fr.dns_qname:
            qname = fr.dns_qname.lower()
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
    """Assess a capture file with the shared fast reader."""
    from modules.capture import read_once
    return assess_packets(read_once(pcap_path).packets)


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
