"""Cleartext HTTP chat transcript reconstruction.

Web chats that still speak plain HTTP (a POST /send form here, a
GET /poll JSON answer there) leave the whole conversation readable in
the capture -- but scattered: the same message shows up in the send
request and again in every poll response, TCP retransmits repeat
bytes, and capture order is not conversation order when a packet is
delayed.  This module reassembles each TCP direction, parses form /
JSON / query bodies with chat-shaped fields (from/user, to/para,
msg/message/mensaje, seq/message_id, ts; gzip/deflate bodies decoded),
deduplicates repeats and reorders
by the application sequence/timestamp, so the story can print the
conversation the way the participants read it.

Only cleartext HTTP is read.  A message needs a text field plus a
sender or recipient field, so ordinary web forms and JSON APIs do
not become chats.
"""

import html
import json
import re
import zlib
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from modules import Confidence, Finding

MODULE_ID = "chat"

# Ordered by priority: the first non-empty key wins, so an explicit
# "from" beats a generic "user" when both are present.
_SENDER_KEYS = ("from", "sender", "remitente", "user", "username",
                "usuario", "nick", "author", "autor", "login")
_RECIPIENT_KEYS = ("to", "recipient", "destinatario", "para", "peer",
                   "target", "destino")
_TEXT_KEYS = ("msg", "message", "mensaje", "text", "texto", "body",
              "content", "contenido")
# Explicit sequence keys only.  A bare "id" is generic (every JSON API
# has one) and is handled separately in _messages_from_mapping.
_SEQ_KEYS = ("seq", "sequence", "secuencia", "messageid", "msgid",
             "orden", "num", "number", "n")
_TS_KEYS = ("ts", "timestamp", "sentat", "createdat", "time", "fecha",
            "hora", "date")
_ROOM_KEYS = ("room", "sala", "channel", "canal", "conversation",
              "thread", "grupo", "group", "chat")
_CHAT_PATH = re.compile(
    r"(chat|message|mensaje|send|poll|inbox|conversation)", re.I)
_HTTP_START = re.compile(
    rb"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) [^\r\n]* HTTP/1\.[01]\r\n"
    rb"|HTTP/1\.[01] \d{3}[^\r\n]*\r\n")
_MAX_TEXT = 2000
_MAX_BODY = 1_000_000  # decompressed HTTP body cap (anti zip-bomb)


def _norm_key(key):
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def _scalar(value):
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        return str(value).strip()
    return ""


def _clean(value, limit=_MAX_TEXT):
    text = _scalar(value)[:limit]
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    return re.sub(r"\s+", " ", text).strip()


def _escape(text):
    """Neutralise report markup in attacker-controlled chat text."""
    text = html.escape(text, quote=False)
    return re.sub(r"([\\`*_\[\]|])", r"\\\1", text)


def _parse_ts(value):
    raw = _scalar(value)
    if not raw:
        return None
    try:
        number = float(raw)
        if number > 1e12:            # milliseconds
            number /= 1000.0
        if 0 < number < 4102444800:  # before 2100
            return number
        return None
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except ValueError:
        return None


def _parse_seq(value):
    raw = _scalar(value)
    try:
        return int(float(raw)) if raw else None
    except ValueError:
        return None


def _first(fields, keys, parse):
    """First key in priority order whose value parses non-empty."""
    for key in keys:
        if key in fields:
            value = parse(fields[key])
            if value or value == 0:  # seq 0 is a real sequence
                return value
    return parse(None)


def _messages_from_mapping(data, context):
    """Yield chat messages from one decoded mapping, if chat-shaped."""
    fields = {}
    for key, value in data.items():
        fields.setdefault(_norm_key(key), value)
    text = _first(fields, _TEXT_KEYS, _clean)
    sender = _first(fields, _SENDER_KEYS, lambda v: _clean(v, 80))
    recipient = _first(fields, _RECIPIENT_KEYS, lambda v: _clean(v, 80))
    if not text or not (sender or recipient):
        return
    seq = _first(fields, _SEQ_KEYS, _parse_seq)
    ts = _first(fields, _TS_KEYS, _parse_ts)
    room = _first(fields, _ROOM_KEYS, lambda v: _clean(v, 80))
    chat_path = bool(_CHAT_PATH.search(context.get("path", "")))
    both_parties = bool(sender and recipient)
    if seq is None and "id" in fields:
        # A bare "id" is not chat evidence on its own; only trust it
        # as the sequence when something else already says "chat".
        if chat_path or room or both_parties:
            seq = _parse_seq(fields["id"])
    # Anti false-positive: a lone text+name form is a comment box, not
    # a chat.  Require ordering evidence, a chat-shaped path, both
    # parties, or a room before calling it a conversation.
    if not (seq is not None or ts is not None or room
            or both_parties or chat_path):
        return
    yield {"sender": sender, "recipient": recipient, "text": text,
           "seq": seq, "ts": ts, "room": room, **context}


def _messages_from_decoded(data, context, depth=0):
    if depth > 4:
        return
    if isinstance(data, dict):
        yield from _messages_from_mapping(data, context)
        for value in data.values():
            if isinstance(value, (dict, list)):
                yield from _messages_from_decoded(value, context, depth + 1)
    elif isinstance(data, list):
        for item in data:
            yield from _messages_from_decoded(item, context, depth + 1)


def _dechunk(body):
    out = b""
    while body:
        line, sep, rest = body.partition(b"\r\n")
        if not sep:
            return out or body
        try:
            size = int(line.split(b";")[0].strip(), 16)
        except ValueError:
            return out or body
        if size == 0:
            break
        out += rest[:size]
        body = rest[size + 2:]
    return out


def _decode_body(body, headers):
    """Undo Content-Encoding gzip/deflate, capped against zip-bombs.

    Returns b"" for unknown encodings, corrupt data, or bodies that
    decompress past _MAX_BODY -- a dropped chat beats a memory DoS.
    """
    encoding = headers.get("content-encoding", "").lower()
    if not encoding or encoding == "identity":
        return body
    for codec in reversed([c.strip() for c in encoding.split(",")]):
        if codec in ("", "identity"):
            continue
        if codec == "gzip":
            wbits_options = (31,)
        elif codec == "deflate":
            wbits_options = (15, -15)  # zlib-wrapped, then raw
        else:
            return b""
        decoded = None
        for wbits in wbits_options:
            try:
                inflater = zlib.decompressobj(wbits)
                decoded = inflater.decompress(body, _MAX_BODY + 1)
            except zlib.error:
                decoded = None
                continue
            if len(decoded) > _MAX_BODY or inflater.unconsumed_tail:
                return b""
            break
        if decoded is None:
            return b""
        body = decoded
    return body


def _http_messages(stream):
    """Split a reassembled stream into (start_line, headers, body)."""
    pos = 0
    while True:
        match = _HTTP_START.search(stream, pos)
        if not match:
            return
        start = match.start()
        head_end = stream.find(b"\r\n\r\n", start)
        if head_end < 0:
            return
        head = stream[start:head_end].decode("iso-8859-1", "replace")
        lines = head.split("\r\n")
        headers = {}
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if sep:
                headers[name.strip().lower()] = value.strip()
        body_start = head_end + 4
        if "chunked" in headers.get("transfer-encoding", "").lower():
            # Chunked body ends at the 0-chunk; bound the search by the
            # next HTTP start so pipelined messages stay separate.
            nxt = _HTTP_START.search(stream, body_start)
            end = nxt.start() if nxt else len(stream)
            body = _dechunk(stream[body_start:end])
            pos = end
        else:
            try:
                length = int(headers.get("content-length", "0"))
            except ValueError:
                length = 0
            body = stream[body_start:body_start + length]
            pos = body_start + max(length, 0)
            if length == 0:
                pos = body_start
        yield start, lines[0], headers, body
        if pos <= start:
            return


def _stream_segments(frames):
    """Group TCP payload segments by direction, merging retransmits."""
    flows = defaultdict(list)
    for frame in frames:
        if not frame.payload or frame.tcp_sport < 0:
            continue
        src = frame.ip_src or frame.ip6_src
        dst = frame.ip_dst or frame.ip6_dst
        if not src or not dst:
            continue
        flows[(src, frame.tcp_sport, dst, frame.tcp_dport)].append(frame)
    for (src, sport, dst, dport), segments in flows.items():
        segments.sort(key=lambda f: (f.tcp_seq, f.time))
        stream = b""
        spans = []  # (start, end, capture time) of newly added bytes
        base = None
        for frame in segments:
            if base is None or not frame.tcp_seq:
                if frame.payload not in stream:
                    spans.append((len(stream),
                                  len(stream) + len(frame.payload),
                                  frame.time))
                    stream += frame.payload
                base = frame.tcp_seq
                continue
            offset = frame.tcp_seq - base
            if offset < 0:
                added = frame.payload[: -offset] \
                    if -offset < len(frame.payload) else b""
                if added:
                    spans = [(a + len(added), b + len(added), t)
                             for a, b, t in spans]
                    spans.append((0, len(added), frame.time))
                    stream = added + stream
                base = frame.tcp_seq
            elif offset > len(stream):
                start = offset
                stream += b"\x00" * (offset - len(stream)) + frame.payload
                spans.append((start, len(stream), frame.time))
            elif offset + len(frame.payload) > len(stream):
                start = len(stream)
                stream += frame.payload[len(stream) - offset:]
                spans.append((start, len(stream), frame.time))
            # else: pure retransmit of bytes already held
        yield src, sport, dst, dport, stream, spans


def _extract(frames):
    messages = []
    user_ips = {}
    for src, sport, dst, dport, stream, spans in _stream_segments(frames):
        for offset, start_line, headers, body in _http_messages(stream):
            when = next((t for a, b, t in spans if a <= offset < b),
                        spans[0][2] if spans else 0.0)
            is_response = start_line.startswith("HTTP/")
            path = ""
            if not is_response:
                parts = start_line.split(" ")
                path = parts[1] if len(parts) > 1 else ""
            context = {"src_ip": src, "dst_ip": dst, "sport": sport,
                       "dport": dport, "capture_time": when,
                       "path": path, "via": "poll" if is_response else "send"}
            candidates = []
            if path and "?" in path:
                candidates.append(dict(parse_qsl(urlsplit(path).query,
                                                 keep_blank_values=True)))
            text_body = _decode_body(body, headers).decode(
                "utf-8", "replace").strip()
            if text_body:
                try:
                    candidates.append(json.loads(text_body))
                except ValueError:
                    if "=" in text_body:
                        candidates.append(dict(parse_qsl(
                            unquote_plus(text_body), keep_blank_values=True)))
            for candidate in candidates:
                for message in _messages_from_decoded(candidate, context):
                    messages.append(message)
                    if not is_response and message["sender"]:
                        user_ips.setdefault(message["sender"], src)
    return messages, user_ips


def _identity(message, user_ips, side):
    name = message[side]
    if name:
        return name
    return message["src_ip"] if side == "sender" else message["dst_ip"]


def _dedupe(messages, user_ips):
    kept = []
    seen = {}
    # (sender, text) -> {via: latest kept capture time}; messages are
    # processed in capture order, so the latest opposite-via entry is
    # the closest one and the no-seq check stays O(1).
    recent = {}
    for message in sorted(messages, key=lambda m: m["capture_time"]):
        sender = _identity(message, user_ips, "sender")
        recipient = _identity(message, user_ips, "recipient")
        pair = frozenset((sender, recipient))
        if message["seq"] is not None:
            key = (pair, message["room"], "seq", message["seq"],
                   sender, message["text"])
        elif message["ts"] is not None:
            key = (pair, message["room"], "ts", round(message["ts"], 3),
                   sender, message["text"])
        else:
            key = None
        if key is not None and key in seen:
            continue
        if key is None:
            # No application id: a send echoed by a poll seconds later
            # is one message; the same words sent again minutes later
            # are a new one.
            by_via = recent.get((sender, message["text"]), {})
            duplicate = any(
                via != message["via"]
                and message["capture_time"] - when < 30
                for via, when in by_via.items())
            if duplicate:
                continue
        if key is not None:
            seen[key] = message
        recent.setdefault((sender, message["text"]), {})[message["via"]] \
            = message["capture_time"]
        kept.append(message)
    return kept


def _order(messages):
    with_seq = [m for m in messages if m["seq"] is not None]
    if len(with_seq) >= max(1, len(messages) // 2):
        return sorted(messages, key=lambda m: (
            m["seq"] is None, m["seq"] or 0,
            m["ts"] or m["capture_time"], m["capture_time"]))
    return sorted(messages, key=lambda m: (
        m["ts"] or m["capture_time"], m["capture_time"]))


def _stamp(when):
    try:
        return datetime.fromtimestamp(
            when, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return ""


def analyze_frames(frames):
    """Return {findings, lines, conversations} for cleartext HTTP chat."""
    raw, user_ips = _extract(list(frames))
    messages = _dedupe(raw, user_ips)
    grouped = defaultdict(list)
    for message in messages:
        sender = _identity(message, user_ips, "sender")
        recipient = _identity(message, user_ips, "recipient")
        grouped[(message["room"], frozenset((sender, recipient)))].append(
            message)

    conversations = []
    lines = []
    findings = []
    for (room, pair), items in sorted(
            grouped.items(),
            key=lambda kv: min(m["capture_time"] for m in kv[1])):
        ordered = _order(items)
        if len(ordered) < 1:
            continue
        parties = sorted(pair)
        conversations.append({"room": room, "parties": parties,
                              "messages": ordered})
        title = " <-> ".join(_escape(p) for p in parties)
        if room:
            title += f" (room {_escape(room)})"
        lines.append(f"CHAT TRANSCRIPT (cleartext HTTP): {title}")
        lines.append(f"  {len(ordered)} message(s), ordered by "
                     "application sequence/timestamp; retransmits and "
                     "poll repeats removed.")
        transcript = []
        for message in ordered:
            sender = _identity(message, user_ips, "sender")
            recipient = _identity(message, user_ips, "recipient")
            when = message["ts"] or message["capture_time"]
            who = _escape(sender)
            ip = user_ips.get(sender)
            if ip and ip != sender:
                who += f" ({ip})"
            line = (f"  [{_stamp(when)}] {who} -> "
                    f"{_escape(recipient)}: {_escape(message['text'])}")
            lines.append(line)
            transcript.append(line.strip())
        lines.append("")
        ips = sorted({user_ips.get(p, p) for p in parties})
        findings.append(Finding(
            title=f"Cleartext HTTP chat transcript: {' <-> '.join(parties)}",
            description=(f"{len(ordered)} chat message(s) readable in "
                         "plain HTTP, reconstructed in conversation "
                         "order:\n" + "\n".join(transcript)),
            severity="medium", confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=(f"{' <-> '.join(ips)} via cleartext HTTP; "
                      f"{len(ordered)} message(s)"),
            pattern="cleartext_chat",
            timestamp=_stamp(ordered[0]["ts"]
                             or ordered[0]["capture_time"]),
            interpretation=(
                "Cleartext Application Data | HTTP chat readable by "
                "anyone on the path | local lab chat or legacy "
                "intranet service without TLS"),
            devices=", ".join(ips)))
    return {"findings": findings, "lines": lines,
            "conversations": conversations}
