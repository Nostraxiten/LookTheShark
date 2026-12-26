"""Single shared capture read.

One Scapy pass classifies every packet into protocol/device buckets and
hands the same packet list to the story engine and the synthetic check,
instead of each re-reading the file. tshark is used once, in fields mode,
only for the evidence fields the analysis modules actually read; that
replaces a full pyshark dissection of every packet.
"""

import os
import shutil
import subprocess
import time
from collections import Counter
from types import SimpleNamespace

MODULE_ID = "capture"
MODULE_NAME = "Shared read"


class SharedCapture:
    def __init__(self, path, packets, buckets):
        self.path = path
        self.packets = packets
        self.buckets = buckets

    def verify(self):
        """Second contrast pass over the buckets: counts must add up."""
        total = len(self.packets)
        by_proto = sum(self.buckets["protocol"].values())
        return {"packets": total, "bucketed": by_proto,
                "ok": by_proto == total}


def eta_seconds(bytes_done, total_bytes, elapsed):
    """Honest ETA estimate from bytes read vs file size and speed.

    Packet bytes approximate file progress (headers/compression make it
    inexact), so callers must label it an estimate.
    """
    if bytes_done <= 0 or total_bytes <= 0 or elapsed <= 0:
        return None
    if bytes_done >= total_bytes:
        return 0.0
    rate = bytes_done / elapsed
    return (total_bytes - bytes_done) / rate if rate > 0 else None


def format_eta(bytes_done, total_bytes, elapsed, packets):
    eta = eta_seconds(bytes_done, total_bytes, elapsed)
    speed = packets / elapsed if elapsed > 0 else 0
    base = f"{packets} packets - {speed:.0f}/s"
    if eta is None:
        return base
    return f"{base} - ~{eta:.0f} s remaining (estimate)"


def read_once(path, progress_cb=None):
    """Read the capture once, classifying as we go.

    Native frame reader first (struct headers only, no per-packet
    dissection); Scapy fallback for link types it does not cover, so
    exotic captures keep working, just slower.
    progress_cb(packets, approx_bytes_done, total_bytes, elapsed) is
    called periodically for an honest ETA bar.
    """
    from modules.frames import read_frames, UnsupportedCapture
    try:
        frames, buckets = read_frames(path, progress_cb=progress_cb)
        return SharedCapture(path, frames, buckets)
    except UnsupportedCapture:
        pass
    from scapy.all import PcapReader, Ether, IP, TCP, UDP, ARP, ICMP

    packets = []
    buckets = {"protocol": Counter(), "device": Counter(),
               "tcp_port": Counter(), "udp_port": Counter(),
               "ethertype": Counter(), "ip_proto": Counter()}
    try:
        total_bytes = os.path.getsize(str(path))
    except OSError:
        total_bytes = 0
    approx_bytes = 0
    started = time.perf_counter()
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            packets.append(pkt)
            approx_bytes += len(pkt) + 16  # pcap record header
            if progress_cb and len(packets) % 500 == 0:
                progress_cb(len(packets), min(approx_bytes, total_bytes),
                            total_bytes, time.perf_counter() - started)
            if Ether in pkt:
                buckets["device"][pkt[Ether].src.lower()] += 1
            if ARP in pkt:
                buckets["protocol"]["arp"] += 1
            elif IP in pkt:
                proto = pkt[IP].proto
                if TCP in pkt:
                    buckets["protocol"]["tcp"] += 1
                    buckets["tcp_port"][pkt[TCP].dport] += 1
                elif UDP in pkt:
                    buckets["protocol"]["udp"] += 1
                    buckets["udp_port"][pkt[UDP].dport] += 1
                elif ICMP in pkt:
                    buckets["protocol"]["icmp"] += 1
                else:
                    buckets["protocol"][f"ip-{proto}"] += 1
            else:
                buckets["protocol"]["other"] += 1
    if not packets:
        raise ValueError("capture contains no packets")
    return SharedCapture(path, packets, buckets)


# tshark field -> (layer, attribute) as the modules expect them (pyshark style)
_FIELDS = [
    ("frame.time_epoch", None, "sniff_timestamp"),
    ("frame.protocols", None, "_protocols"),
    ("frame.len", "frame", "len"),
    ("eth.src", "eth", "src"), ("eth.dst", "eth", "dst"),
    ("ip.src", "ip", "src"), ("ip.dst", "ip", "dst"),
    ("ipv6.src", "ipv6", "src"), ("ipv6.dst", "ipv6", "dst"),
    ("ip.ttl", "ip", "ttl"), ("ip.len", "ip", "len"),
    ("ip.proto", "ip", "proto"),
    ("tcp.srcport", "tcp", "srcport"), ("tcp.dstport", "tcp", "dstport"),
    ("tcp.flags", "tcp", "flags"), ("tcp.window_size_value", "tcp", "window_size_value"),
    ("tcp.payload", "tcp", "payload"),
    ("tcp.options.mss_val", "tcp", "options_mss"),
    ("tcp.options.wscale.shift", "tcp", "options_wscale"),
    ("tcp.options.sack_perm", "tcp", "options_sack_perm"),
    ("tcp.options.timestamp.tsval", "tcp", "options_timestamp"),
    ("udp.srcport", "udp", "srcport"), ("udp.dstport", "udp", "dstport"),
    ("udp.payload", "udp", "payload"),
    ("dns.qry.name", "dns", "qry_name"), ("dns.qry.type", "dns", "qry_type"),
    ("dns.flags.response", "dns", "flags_response"),
    ("dns.flags.rcode", "dns", "flags_rcode"),
    ("dns.a", "dns", "a"), ("dns.aaaa", "dns", "aaaa"),
    ("dns.cname", "dns", "cname"), ("dns.txt", "dns", "txt"),
    ("dns.resp.ttl", "dns", "resp_ttl"), ("dns.id", "dns", "id"),
    ("http.host", "http", "host"), ("http.request.uri", "http", "request_uri"),
    ("http.request.full_uri", "http", "request_full_uri"),
    ("http.user_agent", "http", "user_agent"),
    ("http.authorization", "http", "authorization"),
    ("http.file_data", "http", "file_data"),
    ("http.request.method", "http", "request_method"),
    ("ftp.request.command", "ftp", "request_command"),
    ("ftp.request.arg", "ftp", "request_arg"),
    ("smtp.req.command", "smtp", "command_line"),
    ("smtp.req.parameter", "smtp", "req_parameter"),
    ("pop.request.command", "pop", "request_command"),
    ("pop.request.parameter", "pop", "request_parameter"),
    ("telnet.data", "telnet", "data"),
    ("tls.handshake.extensions_server_name", "tls", "handshake_extensions_server_name"),
    ("tls.handshake.ja3", "tls", "handshake_ja3"),
    ("tls.handshake.version", "tls", "handshake_version"),
    ("dhcp.id", "dhcp", "id"), ("dhcp.option.dhcp", "dhcp", "option_dhcp"),
    ("arp.src.proto_ipv4", "arp", "src_proto_ipv4"),
    ("arp.src.hw_mac", "arp", "src_hw_mac"),
    ("urlencoded-form.key", "urlencoded-form", "key"),
]


class _Layer:
    """Attribute bag for one tshark layer (slots, no per-packet dict)."""
    __slots__ = ("src", "dst", "ttl", "len", "proto", "srcport", "dstport",
                 "flags", "window_size_value", "payload", "options",
                 "options_mss", "options_wscale", "options_sack_perm",
                 "options_timestamp", "qry_name", "qry_type",
                 "flags_response", "flags_rcode", "a", "aaaa", "cname",
                 "txt", "resp_ttl", "host", "request_uri", "request_full_uri",
                 "user_agent", "authorization", "file_data", "request_method",
                 "request_command", "request_arg", "command_line",
                 "req_parameter", "request_parameter", "data", "handshake_extensions_server_name",
                 "handshake_ja3", "handshake_version", "id", "option_dhcp",
                 "src_proto_ipv4", "src_hw_mac", "key")



class _TsharkPacket:
    __slots__ = ("sniff_timestamp", "sniff_time", "highest_layer", "_protocols",
                 "frame", "eth", "ip", "ipv6", "tcp", "udp", "dns", "http", "ftp",
                 "smtp", "pop", "telnet", "tls", "dhcp", "arp", "bootp",
                 "urlencoded_form")

    def __getattr__(self, name):
        if name == "urlencoded-form":
            return object.__getattribute__(self, "urlencoded_form")
        raise AttributeError(name)



# Layers whose mere presence modules test with hasattr().
_PRESENCE_LAYERS = {"arp", "bootp", "dhcp", "dns", "ftp", "http", "ip", "ipv6",
                    "pop", "smtp", "tcp", "telnet", "tls", "udp",
                    "urlencoded-form"}


def tshark_packets(path):
    """One tshark fields pass; returns module-ready packet objects.

    Streamed line by line instead of capturing one giant string, and
    packet/layer objects use slots: at 500k packets the namespace
    construction was a measurable share of the runtime.
    Raises RuntimeError if tshark is missing or cannot read the capture.
    """
    from datetime import datetime, timezone
    if shutil.which("tshark") is None:
        raise RuntimeError("tshark not found (limited mode)")
    cmd = ["tshark", "-r", str(path), "-T", "fields",
           "-E", "separator=\t", "-E", "occurrence=f"]
    for field, _, _ in _FIELDS:
        cmd += ["-e", field]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    packets = []
    time_cache = {}
    n_fields = len(_FIELDS)
    try:
        for line in proc.stdout:
            values = line.rstrip("\n").split("\t")
            if len(values) < n_fields:
                values += [""] * (n_fields - len(values))
            pkt = _TsharkPacket()
            protocols = ""
            for value, (_, layer, attr) in zip(values, _FIELDS):
                if not value:
                    continue
                if attr == "_protocols":
                    protocols = value
                    continue
                if layer is None:
                    setattr(pkt, attr, value)
                else:
                    layer = layer.replace("-", "_")
                    obj = getattr(pkt, layer, None)
                    if obj is None:
                        obj = _Layer()
                        setattr(pkt, layer, obj)
                    setattr(obj, attr, value)
            layers = protocols.split(":") if protocols else []
            pkt.highest_layer = layers[-1].upper() if layers else "DATA"
            pkt._protocols = protocols
            for layer in layers:
                if layer in _PRESENCE_LAYERS:
                    name = layer.replace("-", "_")
                    if getattr(pkt, name, None) is None:
                        setattr(pkt, name, _Layer())
            tcp = getattr(pkt, "tcp", None)
            if tcp is not None and any(
                    hasattr(tcp, a) for a in
                    ("options_mss", "options_wscale", "options_sack_perm",
                     "options_timestamp")):
                tcp.options = "present"
            stamp = getattr(pkt, "sniff_timestamp", "")
            try:
                epoch = float(stamp)
                second = int(epoch)
                base = time_cache.get(second)
                if base is None:
                    base = datetime.fromtimestamp(second, tz=timezone.utc)
                    if len(time_cache) < 100000:
                        time_cache[second] = base
                pkt.sniff_time = base.replace(
                    microsecond=int((epoch - second) * 1_000_000))
            except Exception:
                pkt.sniff_time = None
            packets.append(pkt)
    finally:
        proc.stdout.close()
    stderr = proc.stderr.read()
    proc.wait(timeout=600)
    if not packets:
        raise RuntimeError(stderr.strip().splitlines()[-1]
                           if stderr.strip() else "tshark returned no packets")
    return packets
