"""VPN session reconstruction from lightweight frames.

WireGuard, OpenVPN, IKE/IPsec and ESP/AH are identified by structure,
not only by their usual ports.  Off-port traffic is accepted only when
the shape is unequivocal (exact WireGuard handshake sizes, an OpenVPN
hard reset, a length-consistent IKE header, NAT-T zero marker + ESP),
so random payloads do not become VPN sessions.  Content stays
encrypted: this module reports endpoints, handshake state, volume,
keepalives/rekeys, ESP sequence health, fragmentation and possible
cleartext/DNS leaks beside an active tunnel -- never invented inner
traffic.
"""

import ipaddress
import struct
from collections import Counter, defaultdict
from datetime import datetime, timezone

from modules import Confidence, Finding

MODULE_ID = "vpn"

_WG_SIZES = {1: 148, 2: 92, 3: 64}
_OVPN_OPS = {1: "hard-reset-client-v1", 2: "hard-reset-server-v1",
             3: "soft-reset", 4: "control-v1", 5: "ack-v1",
             6: "data-v1", 7: "hard-reset-client-v2",
             8: "hard-reset-server-v2", 9: "data-v2",
             10: "hard-reset-client-v3", 11: "control-wkc-v1",
             12: "control-v2", 13: "control-wkc-v2"}
_OVPN_HARD = {1, 2, 7, 8, 10}
_IKE_V1_EXCHANGES = {1, 2, 3, 4, 5, 32, 33}
_IKE_V2_EXCHANGES = {34, 35, 36, 37}
_CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP",
                    110: "POP3", 143: "IMAP"}


def _src(f):
    return f.ip_src or f.ip6_src


def _dst(f):
    return f.ip_dst or f.ip6_dst


def _is_private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _ts(when):
    try:
        return datetime.fromtimestamp(
            when, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def classify_wireguard(data):
    if len(data) < 4 or data[0] not in (1, 2, 3, 4) \
            or data[1:4] != b"\x00\x00\x00":
        return None
    kind = data[0]
    if kind in _WG_SIZES and len(data) != _WG_SIZES[kind]:
        return None
    if kind == 4 and len(data) < 32:
        return None
    info = {"proto": "WireGuard", "kind": kind}
    if kind == 1:
        info["sender_index"] = struct.unpack_from("<I", data, 4)[0]
    elif kind == 2:
        info["sender_index"], info["receiver_index"] = \
            struct.unpack_from("<II", data, 4)
    elif kind == 3:
        info["receiver_index"] = struct.unpack_from("<I", data, 4)[0]
    else:
        info["receiver_index"] = struct.unpack_from("<I", data, 4)[0]
        info["counter"] = struct.unpack_from("<Q", data, 8)[0]
        info["keepalive"] = len(data) == 32
    return info


def classify_openvpn(data, tcp=False):
    if tcp:
        if len(data) < 3:
            return None
        length = struct.unpack_from(">H", data, 0)[0]
        if length < 1 or length > len(data) - 2:
            return None
        data = data[2:2 + length]
    if not data:
        return None
    opcode, key_id = data[0] >> 3, data[0] & 0x07
    if opcode not in _OVPN_OPS:
        return None
    # A new session always starts at key_id 0; a hard reset carrying
    # any other key_id is not a hard reset.
    if opcode in _OVPN_HARD and key_id != 0:
        return None
    # Control/hard-reset packets carry an 8-byte session id; data-v2
    # carries a 3-byte peer id.  Anything shorter is not unequivocal.
    if opcode == 6 and len(data) < 2:
        return None
    if opcode == 9 and len(data) < 4:
        return None
    protection = None
    if opcode not in (6, 9):
        if len(data) < 10 or data[1:9] == b"\x00" * 8:
            return None
        # Plain / tls-auth control layout: opcode + session id (8) +
        # [tls-auth HMAC + replay packet-id] + ack-array length +
        # acks + [remote session id (8) if acks] + packet id (4,
        # absent on ACK_V1) + payload (control only).  HMAC length
        # follows --auth: MD5/SHA1/SHA224/SHA256/SHA384/SHA512.
        # Hard/soft resets and ACKs have no payload, so their total
        # length must match exactly; that rejects random/DNS/DTLS
        # payloads with a plausible opcode byte.
        ack_offsets = [9] + [9 + hmac + replay
                             for hmac in (16, 20, 28, 32, 48, 64)
                             for replay in (4, 8)]
        for ack_off in ack_offsets:
            if len(data) <= ack_off:
                continue
            acks = data[ack_off]
            if acks > 8:
                continue
            need = ack_off + 1 + acks * 4 + (8 if acks else 0) \
                + (0 if opcode == 5 else 4)
            if opcode in _OVPN_HARD or opcode in (3, 5):
                if need == len(data):
                    protection = "plain" if ack_off == 9 else "tls-auth"
                    break
            elif need < len(data):
                protection = "plain" if ack_off == 9 else "tls-auth"
                break
        if protection is None and opcode in _OVPN_HARD:
            # tls-crypt: opcode + session id (8) + replay id (8) +
            # auth tag (32) + encrypted ack array/packet id.  The
            # client's hard reset acks nothing (54 B); the server's
            # acks the client's message 0 (66 B).  tls-crypt-v2
            # (opcode 10) appends the wrapped client key, whose
            # length is repeated in the final two bytes.
            if opcode == 10:
                if len(data) >= 54 + 290:
                    wkc_len = struct.unpack_from(
                        ">H", data, len(data) - 2)[0]
                    if wkc_len == len(data) - 54:
                        protection = "tls-crypt-v2"
            elif opcode in (1, 7) and len(data) == 54:
                protection = "tls-crypt"
            elif opcode in (2, 8) and len(data) in (54, 66):
                protection = "tls-crypt"
        if protection is None and opcode not in _OVPN_HARD:
            # tls-crypt control/ack/soft-reset: 49-byte clear header
            # (above) + encrypted ack array, packet id and payload.
            # ACK and soft-reset lengths are exact for some ack
            # count; control carries a payload on top.
            for acks in range(9):
                need = 49 + 1 + acks * 4 + (8 if acks else 0) \
                    + (0 if opcode == 5 else 4)
                if opcode in (3, 5):
                    if need == len(data):
                        protection = "tls-crypt"
                        break
                elif need < len(data):
                    protection = "tls-crypt"
                    break
        if protection is None:
            return None
    info = {"proto": "OpenVPN", "opcode": opcode, "key_id": key_id,
            "kind": _OVPN_OPS[opcode]}
    if protection:
        info["protection"] = protection
    if opcode not in (6, 9):
        info["session_id"] = data[1:9].hex()
    if opcode == 9:
        info["peer_id"] = int.from_bytes(data[1:4], "big")
    return info

def classify_ike(data):
    if len(data) < 28:
        return None
    version = data[17]
    if version not in (0x10, 0x20):
        return None
    exchange = data[18]
    valid = _IKE_V1_EXCHANGES if version == 0x10 else _IKE_V2_EXCHANGES
    if exchange not in valid:
        return None
    length = struct.unpack_from(">I", data, 24)[0]
    if length != len(data):
        return None
    spi_i, spi_r = struct.unpack_from(">QQ", data, 0)
    if spi_i == 0:
        return None
    # IKEv2 flags: response 0x20, version 0x10, initiator 0x08.
    if version == 0x20 and data[19] & ~0x38:
        return None
    return {"proto": "IKE/IPsec", "version": 1 if version == 0x10 else 2,
            "exchange": exchange, "spi_initiator": spi_i,
            "spi_responder": spi_r, "next_payload": data[16],
            "message_id": struct.unpack_from(">I", data, 20)[0]}


def classify_esp(data):
    if len(data) < 16:
        return None
    spi, seq = struct.unpack_from(">II", data, 0)
    if spi == 0 or seq == 0:
        return None
    return {"proto": "IPsec ESP", "spi": spi, "sequence": seq}


def classify_ah(data):
    if len(data) < 12 or data[1] < 1 or data[2:4] != b"\x00\x00":
        return None
    if (data[1] + 2) * 4 > len(data):
        return None
    spi, seq = struct.unpack_from(">II", data, 4)
    if spi == 0:
        return None
    return {"proto": "IPsec AH", "spi": spi, "sequence": seq,
            "next_header": data[0]}


class _Session:
    def __init__(self, proto, a, b, transport):
        self.proto, self.a, self.b = proto, a, b
        self.transport = transport
        self.first = self.last = None
        self.packets = Counter()
        self.bytes = Counter()
        self.kinds = Counter()
        self.indices = set()
        self.handshake_init = self.handshake_response = 0
        self.hard_resets = self.control = self.data_packets = 0
        self.keepalives = self.cookies = 0
        self.rekeys = 0
        self.max_len = 0
        self.fragmented = 0
        self.esp_seq = defaultdict(list)   # (src, spi) -> [seq]
        self.ike_spis = set()
        self.standard_port = False
        self.session_ids = set()
        self.hard_reset_ids = defaultdict(set)
        self.protections = set()

    def add(self, f, info, nbytes=None):
        src = (_src(f), f.udp_sport if f.udp_sport >= 0 else f.tcp_sport)
        if self.first is None or f.time < self.first:
            self.first = f.time
        self.last = max(self.last or f.time, f.time)
        self.packets[src] += 1
        self.bytes[src] += f.payload_len if nbytes is None else nbytes
        self.max_len = max(self.max_len, f.length)
        if f.ip_frag_more or f.ip_frag_offset:
            self.fragmented += 1
        kind = info.get("kind")
        self.kinds[str(kind)] += 1
        if self.proto == "WireGuard":
            if kind == 1:
                self.handshake_init += 1
                if info["sender_index"] in self.indices:
                    pass
                elif self.indices:
                    self.rekeys += 1
                self.indices.add(info["sender_index"])
            elif kind == 2:
                self.handshake_response += 1
                self.indices.add(info["sender_index"])
            elif kind == 3:
                self.cookies += 1
            elif kind == 4:
                self.data_packets += 1
                if info.get("keepalive"):
                    self.keepalives += 1
        elif self.proto == "OpenVPN":
            if info.get("session_id"):
                self.session_ids.add(info["session_id"])
            if info.get("protection"):
                self.protections.add(info["protection"])
            if info["opcode"] in _OVPN_HARD:
                self.hard_resets += 1
                if info.get("session_id"):
                    self.hard_reset_ids[src].add(info["session_id"])
            elif info["opcode"] in (6, 9):
                self.data_packets += 1
            else:
                self.control += 1
        elif self.proto == "IKE/IPsec":
            self.ike_spis.add((info["spi_initiator"],
                               info["spi_responder"]))
            if info["exchange"] in (34, 2, 4):
                self.handshake_init += 1
            if info["spi_responder"]:
                self.handshake_response += 1
        if "spi" in info:
            self.esp_seq[(_src(f), info["spi"])].append(info["sequence"])
            self.data_packets += 1



def _openvpn_tcp_records(frames):
    """Reassemble OpenVPN-over-TCP streams into length-prefixed records.

    TCP segmentation is arbitrary: one segment may coalesce several
    OpenVPN packets and one packet may be split across segments (or
    retransmitted).  Counting segments therefore miscounts packets
    and can miss a split hard reset entirely.  Returns (records,
    consumed_frame_ids); a flow pair is accepted only when a hard
    reset record is present, so random TCP stays unclaimed.
    """
    flows = defaultdict(list)
    for f in frames:
        if f.tcp_sport >= 0 and f.tcp_dport >= 0 and f.payload:
            flows[(_src(f), f.tcp_sport, _dst(f), f.tcp_dport)].append(f)
    parsed = {}
    for key, segments in flows.items():
        # Cheap gate before reassembly: a segment starting with a
        # plausible length + OpenVPN opcode, or the standard port.
        gated = 1194 in (key[1], key[3]) or any(
            len(f.payload) >= 3
            and (f.payload[2] >> 3) in _OVPN_OPS
            and 1 <= struct.unpack_from(">H", f.payload, 0)[0] <= 65535
            for f in segments)
        if not gated:
            continue
        if any(f.tcp_seq for f in segments):
            segments = sorted(segments, key=lambda f: (f.tcp_seq, f.time))
            stream = bytearray()
            spans = []
            base = None
            for f in segments:
                if base is None:
                    base = f.tcp_seq
                offset = f.tcp_seq - base
                if offset < 0:
                    continue
                if offset > len(stream):
                    if offset - len(stream) > 65536:
                        break
                    stream += b"\x00" * (offset - len(stream))
                end = offset + len(f.payload)
                if end > len(stream):
                    spans.append((len(stream), end, f))
                    stream += f.payload[len(stream) - offset:]
                if len(stream) > 8 * 1024 * 1024:
                    break
        else:
            segments = sorted(segments, key=lambda f: f.time)
            stream = bytearray()
            spans = []
            for f in segments:
                spans.append((len(stream), len(stream) + len(f.payload), f))
                stream += f.payload
        records = []
        pos = 0
        while pos + 2 <= len(stream):
            length = struct.unpack_from(">H", stream, pos)[0]
            if length < 1 or pos + 2 + length > len(stream):
                break
            record = bytes(stream[pos + 2:pos + 2 + length])
            info = classify_openvpn(record)
            if info is None:
                break
            frame = next((f for a, b, f in spans if a <= pos < b),
                         segments[0])
            records.append((frame, info, length + 2))
            pos += 2 + length
        if records:
            parsed[key] = records
    accepted, consumed = [], set()
    pairs = defaultdict(list)
    for key in parsed:
        pairs[frozenset((key[:2], key[2:]))].append(key)
    for keys in pairs.values():
        records = [r for key in keys for r in parsed[key]]
        if not any(info["opcode"] in _OVPN_HARD
                   for _, info, _ in records):
            continue
        accepted.extend(records)
        for key in keys:
            consumed.update(id(f) for f in flows[key])
    accepted.sort(key=lambda r: r[0].time)
    return accepted, consumed


def analyze_frames(frames):
    frames = list(frames)
    sessions = {}

    def get_session(info, a, b, transport, f):
        candidates = [sess for key, sess in sessions.items()
                      if key[:4] == (info["proto"], a, b, transport)]
        if info["proto"] == "OpenVPN" and info.get("session_id"):
            for sess in candidates:
                if info["session_id"] in sess.session_ids:
                    return sess
            if info["opcode"] in _OVPN_HARD:
                src = (_src(f),
                       f.udp_sport if f.udp_sport >= 0 else f.tcp_sport)
                # The peer's hard reset joins a session that has no
                # hard reset from this endpoint yet.  A second hard
                # reset from the same endpoint with a new session id
                # is a reconnect, not the same session: do not merge
                # its volume/handshake.
                unpaired = [sess for sess in candidates
                            if not sess.hard_reset_ids.get(src)]
                if unpaired:
                    return unpaired[-1]
                if candidates:
                    key = (info["proto"], a, b, transport,
                           info["session_id"])
                    sess = sessions[key] = _Session(
                        info["proto"], a, b, transport)
                    return sess
        if candidates:
            return candidates[0]
        key = (info["proto"], a, b, transport, "")
        sess = sessions[key] = _Session(info["proto"], a, b, transport)
        return sess

    tcp_records, consumed = _openvpn_tcp_records(frames)
    for f, info, nbytes in tcp_records:
        a, b = sorted([(_src(f), f.tcp_sport), (_dst(f), f.tcp_dport)])
        sess = get_session(info, a, b, "TCP", f)
        sess.standard_port = sess.standard_port or \
            1194 in (f.tcp_sport, f.tcp_dport)
        sess.add(f, info, nbytes=nbytes)
    # First pass: unequivocal packets create sessions; ambiguous
    # transport/data packets join only a known flow afterwards.
    pending = []
    pending_esp = []
    for f in frames:
        if id(f) in consumed:
            continue
        src, dst, data = _src(f), _dst(f), f.payload or b""
        if not src or not dst or not data:
            continue
        udp = f.udp_sport >= 0 and f.udp_dport >= 0
        tcp = f.tcp_sport >= 0 and f.tcp_dport >= 0
        info = None
        standard = False
        if f.ip_proto == 50 or f.ip6_next == 50:
            info = classify_esp(data)
        elif f.ip_proto == 51 or f.ip6_next == 51:
            info = classify_ah(data)
        elif udp and 4500 in (f.udp_sport, f.udp_dport):
            # NAT-T (RFC 3948): IKE carries a 4-byte non-ESP marker,
            # ESP is sent bare.  The marker distinguishes the two.
            if data[:4] == b"\x00\x00\x00\x00":
                info = classify_ike(data[4:])
            else:
                # Bare ESP on 4500 is just SPI+sequence+ ciphertext:
                # any random datagram to 4500 fits.  Hold it pending
                # until the flow repeats or an IKE session confirms it.
                esp = classify_esp(data)
                if esp:
                    esp["nat_t"] = True
                    pending_esp.append((f, esp))
                    continue
            standard = bool(info)
        if info is None and udp:
            wg = classify_wireguard(data)
            if wg and (wg["kind"] in (1, 2, 3)
                       or 51820 in (f.udp_sport, f.udp_dport)):
                info, standard = wg, 51820 in (f.udp_sport, f.udp_dport)
            elif wg:
                pending.append((f, wg))
                continue
        if info is None and udp and (500 in (f.udp_sport, f.udp_dport)
                or 4500 in (f.udp_sport, f.udp_dport)):
            info = classify_ike(data)
            standard = bool(info)
        if info is None and udp:
            ike = classify_ike(data)
            if ike:
                info = ike
        if info is None and (udp or tcp):
            # DNS IDs and DTLS records can mimic an OpenVPN opcode;
            # both are identifiable, so never call them OpenVPN.
            if udp and (53 in (f.udp_sport, f.udp_dport)
                        or f.dns_qname or f.dns_qr >= 0):
                continue
            if udp and len(data) >= 3 and 20 <= data[0] <= 63 \
                    and data[1] == 0xFE and data[2] in (0xFC, 0xFD, 0xFF):
                continue
            ovpn = classify_openvpn(data, tcp=tcp)
            if ovpn:
                standard = 1194 in (f.udp_sport, f.udp_dport,
                                    f.tcp_sport, f.tcp_dport)
                if ovpn["opcode"] in _OVPN_HARD:
                    info = ovpn
                else:
                    pending.append((f, ovpn))
                    continue
        if info is None:
            continue
        sport = f.udp_sport if udp else f.tcp_sport if tcp else 0
        dport = f.udp_dport if udp else f.tcp_dport if tcp else 0
        a, b = sorted([(src, sport), (dst, dport)])
        transport = "UDP" if udp else "TCP" if tcp else f"IP/{f.ip_proto}"
        sess = get_session(info, a, b, transport, f)
        sess.standard_port = sess.standard_port or standard
        sess.add(f, info)
    for f, info in pending:
        src, dst = _src(f), _dst(f)
        udp = f.udp_sport >= 0
        sport = f.udp_sport if udp else f.tcp_sport
        dport = f.udp_dport if udp else f.tcp_dport
        a, b = sorted([(src, sport), (dst, dport)])
        transport = "UDP" if udp else "TCP"
        candidates = [sess for key, sess in sessions.items()
                      if key[:4] == (info["proto"], a, b, transport)]
        if info.get("session_id") and candidates:
            candidates = [sess for sess in candidates
                          if info["session_id"] in sess.session_ids]
        if candidates:
            started = [sess for sess in candidates
                       if sess.first is not None and sess.first <= f.time]
            sess = max(started, key=lambda sess: sess.first) \
                if started else candidates[0]
            sess.add(f, info)
    esp_flows = defaultdict(list)
    for f, info in pending_esp:
        a, b = sorted([(_src(f), f.udp_sport), (_dst(f), f.udp_dport)])
        esp_flows[(a, b)].append((f, info))
    ike_pairs = {frozenset((s.a[0], s.b[0])) for s in sessions.values()
                 if s.proto == "IKE/IPsec"}
    for (a, b), items in esp_flows.items():
        if len(items) < 2 and frozenset((a[0], b[0])) not in ike_pairs:
            continue
        sess = sessions.get(("IPsec ESP", a, b, "UDP", ""))
        if sess is None:
            sess = sessions[("IPsec ESP", a, b, "UDP", "")] = \
                _Session("IPsec ESP", a, b, "UDP")
        sess.standard_port = True
        for f, info in items:
            sess.add(f, info)

    findings, lines = [], ["VPN SESSIONS"]
    session_list = sorted(sessions.values(), key=lambda s: s.first or 0)
    if not session_list:
        lines = []
    for s in session_list:
        duration = max(0.0, (s.last or 0) - (s.first or 0))
        total_pkts = sum(s.packets.values())
        total_bytes = sum(s.bytes.values())
        dirs = "; ".join(
            f"{ip}:{port} sent {s.packets[(ip, port)]} packets/"
            f"{s.bytes[(ip, port)]} B"
            for ip, port in (s.a, s.b))
        handshake = "complete" if s.handshake_init and \
            s.handshake_response else \
            "incomplete" if s.handshake_init else "not observed"
        if s.proto == "OpenVPN":
            handshake = "hard reset observed" if s.hard_resets else \
                "not observed"
        if s.proto in ("IPsec ESP", "IPsec AH"):
            handshake = "data SA only (IKE not in capture)"
        detail = (f"{s.proto} over {s.transport} "
                  f"{s.a[0]}:{s.a[1]} <-> {s.b[0]}:{s.b[1]}, "
                  f"{duration:.1f}s, {total_pkts} packets, "
                  f"{total_bytes} payload bytes; {dirs}; "
                  f"handshake {handshake}; data {s.data_packets}, "
                  f"keepalives {s.keepalives}, cookie replies {s.cookies}, "
                  f"rekey handshakes {s.rekeys}, max frame {s.max_len} B"
                  + (f", fragmented {s.fragmented}" if s.fragmented else "")
                  + (f"; control protection "
                     f"{'/'.join(sorted(s.protections))}"
                     if s.protections else "")
                  + ("" if s.standard_port else
                     "; non-standard port, structure-confirmed"))
        lines.append("  " + detail)
        findings.append(Finding(
            title=f"VPN session: {s.proto} {s.a[0]} <-> {s.b[0]}",
            description=detail + ". Tunnel content is encrypted and "
                        "was not invented.",
            severity="info", confidence=Confidence.HIGH, module=MODULE_ID,
            evidence=f"{s.a[0]}:{s.a[1]} <-> {s.b[0]}:{s.b[1]} "
                     f"({s.transport}) x{total_pkts}",
            pattern="vpn_session", timestamp=_ts(s.first or 0),
            interpretation="VPN tunnel | encrypted session reconstructed "
                           "from handshake/transport structure | "
                           "authorized remote access, site-to-site link"))
        if s.handshake_init and not s.handshake_response \
                and not s.data_packets and s.proto in (
                        "WireGuard", "IKE/IPsec"):
            findings.append(Finding(
                title=f"Incomplete {s.proto} handshake: "
                      f"{s.a[0]} <-> {s.b[0]}",
                description=f"{s.handshake_init} initiation(s) with no "
                            "response and no data: the peer did not "
                            "answer, rejected the key, or the capture "
                            "missed the return path.",
                severity="medium", confidence=Confidence.MEDIUM,
                module=MODULE_ID,
                evidence=f"{s.a[0]}:{s.a[1]} <-> {s.b[0]}:{s.b[1]}",
                pattern="vpn_handshake_incomplete",
                timestamp=_ts(s.first or 0)))
        if s.data_packets and not s.handshake_init \
                and not s.hard_resets \
                and frozenset((s.a[0], s.b[0])) not in ike_pairs:
            findings.append(Finding(
                title=f"{s.proto} data without observed handshake: "
                      f"{s.a[0]} <-> {s.b[0]}",
                description="Transport/data packets are present but the "
                            "handshake is not in this capture (capture "
                            "started mid-session or handshake took "
                            "another path).",
                severity="low", confidence=Confidence.MEDIUM,
                module=MODULE_ID,
                evidence=f"{s.a[0]}:{s.a[1]} <-> {s.b[0]}:{s.b[1]} "
                         f"data x{s.data_packets}",
                pattern="vpn_data_without_handshake",
                timestamp=_ts(s.first or 0)))
        for (src, spi), seqs in sorted(s.esp_seq.items()):
            seen, replays, gaps = set(), 0, 0
            prev = None
            for seq in seqs:
                if seq in seen:
                    replays += 1
                seen.add(seq)
                if prev is not None and seq > prev + 1:
                    gaps += seq - prev - 1
                if prev is None or seq > prev:
                    prev = seq
            if replays or gaps:
                findings.append(Finding(
                    title=f"ESP sequence anomalies SPI {spi:#x} from {src}",
                    description=f"{replays} replayed/duplicate sequence "
                                f"number(s), {gaps} missing sequence(s): "
                                "packet loss, capture drops, or replay.",
                    severity="medium" if replays else "low",
                    confidence=Confidence.MEDIUM, module=MODULE_ID,
                    evidence=f"{src} SPI {spi:#x} packets x{len(seqs)}",
                    pattern="esp_sequence_anomaly",
                    timestamp=_ts(s.first or 0)))
        if s.fragmented:
            findings.append(Finding(
                title=f"VPN fragmentation: {s.proto} {s.a[0]} <-> {s.b[0]}",
                description=f"{s.fragmented} fragmented packet(s), max "
                            f"frame {s.max_len} B: tunnel MTU may exceed "
                            "the path MTU.",
                severity="low", confidence=Confidence.MEDIUM,
                module=MODULE_ID,
                evidence=f"{s.a[0]} <-> {s.b[0]} fragmented x{s.fragmented}",
                pattern="vpn_fragmentation", timestamp=_ts(s.first or 0)))

    # Possible leaks: private VPN endpoint talking cleartext/DNS
    # outside the tunnel while the session is active.
    leak_candidates = defaultdict(list)
    for f in frames:
        if (f.udp_dport == 53 and f.dns_qr == 0
                and not _is_private(_dst(f))) or (
                f.tcp_dport in _CLEARTEXT_PORTS and f.payload):
            leak_candidates[_src(f)].append(f)
    for s in session_list:
        endpoints = {s.a[0], s.b[0]}
        for host in endpoints:
            if not _is_private(host):
                continue
            dns, clear = [], []
            for f in leak_candidates.get(host, ()):
                if _dst(f) in endpoints:
                    continue
                if not (s.first <= f.time <= s.last):
                    continue
                if f.udp_dport == 53:
                    dns.append(f)
                else:
                    clear.append(f)
            if dns:
                findings.append(Finding(
                    title=f"Possible DNS leak beside {s.proto} VPN: {host}",
                    description=f"{len(dns)} DNS quer"
                                f"{'y' if len(dns) == 1 else 'ies'} from "
                                f"{host} to public resolver(s) "
                                f"{sorted({_dst(f) for f in dns})} while "
                                "the VPN session was active. Split-tunnel "
                                "or local resolution can explain it; a "
                                "full-tunnel client should not do this.",
                    severity="medium", confidence=Confidence.MEDIUM,
                    module=MODULE_ID,
                    evidence=f"{host} DNS x{len(dns)} during "
                             f"{s.proto} {s.a[0]} <-> {s.b[0]}",
                    pattern="vpn_dns_leak",
                    timestamp=_ts(dns[0].time)))
            if clear:
                protos = sorted({_CLEARTEXT_PORTS[f.tcp_dport]
                                 for f in clear})
                findings.append(Finding(
                    title=f"Possible cleartext leak beside {s.proto} "
                          f"VPN: {host}",
                    description=f"{len(clear)} cleartext packet(s) "
                                f"({', '.join(protos)}) from {host} "
                                "outside the tunnel while the VPN was "
                                "active. Split-tunnel/local services can "
                                "explain it.",
                    severity="medium", confidence=Confidence.LOW,
                    module=MODULE_ID,
                    evidence=f"{host} cleartext x{len(clear)} during "
                             f"{s.proto} {s.a[0]} <-> {s.b[0]}",
                    pattern="vpn_cleartext_leak",
                    timestamp=_ts(clear[0].time)))
    if lines:
        lines.append("")
    return {"findings": findings, "lines": lines,
            "sessions": session_list}
