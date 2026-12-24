"""
modules/__init__.py — Shared core for all LookingTheShark modules.

Defines:
  - Finding: standard finding dataclass produced by every module
             and consumed by report_builder.
  - Common utilities shared across all modules.
"""

from dataclasses import dataclass, field
from typing import Optional, List
from datetime import datetime
import asyncio

# Python 3.14+ compatibility:
# In Python 3.14, asyncio child watchers (set_child_watcher, SafeChildWatcher, etc.)
# were removed. Current versions of pyshark (<=0.6) attempt to call
# asyncio.set_child_watcher(asyncio.SafeChildWatcher()) on POSIX systems (Linux/Kali).
# This shim provides no-op implementations so pyshark initializes cleanly.
if not hasattr(asyncio, "set_child_watcher"):
    class _CompatibilityChildWatcher:
        def attach_loop(self, loop):
            pass
        def close(self):
            pass
        def __getattr__(self, name):
            return lambda *args, **kwargs: None

    asyncio.set_child_watcher = lambda watcher: None
    asyncio.get_child_watcher = lambda: _CompatibilityChildWatcher()
    asyncio.SafeChildWatcher = _CompatibilityChildWatcher


# ──────────────────────────────────────────────────────
# Confidence levels
# ──────────────────────────────────────────────────────
class Confidence:
    HIGH   = "high"
    MEDIUM = "medium"
    LOW    = "low"


# ──────────────────────────────────────────────────────
# Generic security finding.
# Each module produces a list of these.
# ──────────────────────────────────────────────────────
@dataclass
class Finding:
    """Represents a security finding with a confidence level.

    Attributes:
        title:          Short summary of the finding.
        description:    Detailed explanation.
        severity:       'critical' | 'high' | 'medium' | 'low' | 'info'
        confidence:     Confidence.HIGH / MEDIUM / LOW
        module:         ID of the module that generated the finding.
        evidence:       Packets, time range, specific IPs.
        mitre_id:       MITRE ATT&CK technique (filled in by mitre_mapping).
        mitre_name:     Name of the MITRE technique.
        pattern:        Internal key for MITRE mapping (e.g. 'portscan').
        timestamp:      Moment of the finding in the capture (if applicable).
        interpretation: Pipe-separated context string (attack | pattern | legit).
    """
    title: str
    description: str
    severity: str
    confidence: str
    module: str
    evidence: str = ""
    mitre_id: str = ""
    mitre_name: str = ""
    pattern: str = ""
    timestamp: str = ""
    interpretation: str = ""
    count: int = 1
    devices: str = ""
    recommendation: str = ""


_CONFIDENCE_RANK = {
    Confidence.LOW: 0,
    Confidence.MEDIUM: 1,
    Confidence.HIGH: 2,
}


def filter_by_confidence(findings: List[Finding], threshold: str = "low") -> List[Finding]:
    """Filter findings to those meeting at least the given confidence threshold."""
    min_rank = _CONFIDENCE_RANK.get((threshold or "low").lower(), 0)
    if min_rank <= 0:
        return list(findings)
    return [
        f for f in findings
        if _CONFIDENCE_RANK.get((f.confidence or "low").lower(), 0) >= min_rank
    ]


# ──────────────────────────────────────────────────────
# Common utilities
# ──────────────────────────────────────────────────────
import ipaddress


def is_private_ip(ip_str: str) -> bool:
    """Returns True if the IP is private (RFC 1918 / link-local / loopback)."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private
    except ValueError:
        return False


def format_bytes(n: int) -> str:
    """Converts bytes to a human-readable string (KB, MB, GB)."""
    if n < 1024:
        return f"{n} B"
    elif n < 1024 ** 2:
        return f"{n / 1024:.1f} KB"
    elif n < 1024 ** 3:
        return f"{n / (1024 ** 2):.1f} MB"
    else:
        return f"{n / (1024 ** 3):.2f} GB"


def format_duration(seconds: float) -> str:
    """Converts seconds to HH:MM:SS format."""
    h = int(seconds // 3600)
    m = int((seconds % 3600) // 60)
    s = int(seconds % 60)
    if h > 0:
        return f"{h:02d}:{m:02d}:{s:02d}"
    return f"{m:02d}:{s:02d}"


def safe_get_attr(pkt, layer_name: str, attr_name: str, default=""):
    """Safely extracts an attribute from a pyshark packet layer."""
    try:
        layer = getattr(pkt, layer_name, None)
        if layer is None:
            return default
        val = getattr(layer, attr_name, default)
        return str(val) if val is not None else default
    except Exception:
        return default


def safe_int(value, default: int = 0) -> int:
    """Safely converts a value to int."""
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


def safe_float(value, default: float = 0.0) -> float:
    """Safely converts a value to float."""
    try:
        return float(value)
    except (ValueError, TypeError):
        return default


import re as _re
from copy import deepcopy as _deepcopy

_IP_RE = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MAC_RE = _re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")


def _finding_key(f):
    """Identity for aggregation: same technique/protocol and meaning.

    Titles/descriptions are normalised by removing IPs, MACs, numbers and
    quoted names, so 'POP3 credential intercepted' x31 collapses to one
    line while genuinely different findings stay separate.
    """
    def norm(text):
        text = _IP_RE.sub("<ip>", text or "")
        text = _MAC_RE.sub("<mac>", text)
        text = _re.sub(r"\d+(?:\.\d+)?", "<n>", text)
        text = _re.sub(r'"[^"]*"', '"<x>"', text)
        text = _re.sub(r"[A-Za-z0-9_-]{12,}", "<x>", text)
        return " ".join(text.lower().split())
    title_head = norm((f.title or "").split(":")[0])
    return (f.module, f.pattern, f.severity, f.confidence,
            title_head, norm(f.interpretation))


# Every finding that ever passes through aggregation is registered
# raw, once, so the full-data Markdown can carry 100% of the data
# (repeats included) even though modules aggregate internally.
_RAW_FINDINGS = []
_RAW_SEEN_IDS = set()


def reset_raw_findings():
    _RAW_FINDINGS.clear()
    _RAW_SEEN_IDS.clear()


def raw_findings():
    return list(_RAW_FINDINGS)


def aggregate_findings(findings):
    """Aggregate only when the same finding repeats more than 10 times.

    Up to 10, individual detail is fine: one device exposing credentials
    is worth naming. Beyond 10, one aggregated line with count and the
    device list replaces the spam, legitimate context once.
    """
    for f in findings:
        if id(f) not in _RAW_SEEN_IDS and not getattr(f, "_is_aggregate", False):
            _RAW_SEEN_IDS.add(id(f))
            _RAW_FINDINGS.append(f)
    groups = {}
    order = []
    for f in findings:
        key = _finding_key(f)
        if key not in groups:
            groups[key] = {"finding": _deepcopy(f), "items": [], "count": 0, "devices": []}
            order.append(key)
        group = groups[key]
        group["items"].append(f)
        group["count"] += getattr(f, "count", 1) or 1
        for dev in _IP_RE.findall(f"{f.title} {f.evidence} {f.description}") + \
                _MAC_RE.findall(f"{f.title} {f.evidence} {f.description}"):
            if dev not in group["devices"]:
                group["devices"].append(dev)
    aggregated = []
    for key in order:
        group = groups[key]
        if group["count"] <= 10:
            aggregated.extend(group["items"])
            continue
        f = group["finding"]
        f._is_aggregate = True
        f.count = group["count"]
        devices = group["devices"][:20]
        f.devices = ", ".join(devices)
        base_title = _re.sub(r" \(x\d+\)$", "", f.title)
        if "credential" in (f.pattern or "") or "credential" in base_title.lower():
            f.title = f"All these devices expose credentials (x{group['count']})"
        else:
            f.title = f"All these devices: {base_title} (x{group['count']})"
        extra = (f" Occurred {group['count']} times; aggregated above the "
                 "10-repeat threshold; there is more in the full-data "
                 "Markdown (100%, repeats included).")
        if devices:
            extra += f" Devices involved: {f.devices}"
            if len(group["devices"]) > 20:
                extra += f" and {len(group['devices']) - 20} more (there is more in the full-data Markdown)"
            extra += "."
        if "aggregated above the" not in f.description:
            f.description = (f.description.rstrip() + extra).strip()
        aggregated.append(f)
    return aggregated
