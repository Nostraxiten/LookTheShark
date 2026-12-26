import json
from urllib.parse import urlencode

from modules.chat_transcript import analyze_frames
from modules.frames import Frame, read_frames
from tests.make_chat_pcap import MESSAGES, build_chat_pcap


def frame(src, dst, payload, sport=41001, dport=80, seq=1000, when=1000.0):
    f = Frame()
    f.time, f.length = when, len(payload) + 54
    f.ip_src, f.ip_dst = src, dst
    f.tcp_sport, f.tcp_dport, f.tcp_seq = sport, dport, seq
    f.payload, f.payload_len = payload, len(payload)
    f.ip_proto = 6
    return f


def post(path, fields):
    body = urlencode(fields).encode()
    return (f"POST {path} HTTP/1.1\r\nHost: chat.example\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode() + body


def test_synthetic_pcap_transcript_in_order(tmp_path):
    path = build_chat_pcap(str(tmp_path / "chat.pcap"))
    frames, _ = read_frames(path)
    result = analyze_frames(frames)
    assert len(result["conversations"]) == 1
    texts = [m["text"] for m in result["conversations"][0]["messages"]]
    assert texts == [text for _seq, _s, _r, text in MESSAGES]
    joined = "\n".join(result["lines"])
    assert "nox (192.168.1.10) -> paola: hola, me lees?" in joined
    assert "paola (192.168.1.11) -> nox: hecho, nos vemos alli" in joined
    assert result["findings"][0].pattern == "cleartext_chat"


def test_two_conversations_separated_and_direct_json():
    frames = []
    seq = 1000
    for i, (sender, recipient, text) in enumerate([
            ("ana", "luis", "uno"), ("luis", "ana", "dos"),
            ("ana", "luis", "tres")]):
        payload = post("/send", {"usuario": sender, "para": recipient,
                                 "mensaje": text, "seq": i + 1,
                                 "ts": 1700000000 + i})
        frames.append(frame("10.0.0.1", "203.0.113.20", payload,
                            seq=seq, when=1000 + i))
        seq += len(payload)
    # Direct IP -> IP JSON chat, no server in between.
    body = json.dumps({"from": "10.0.0.9", "to": "10.0.0.10",
                       "text": "directo <b>sin</b> servidor",
                       "id": 1, "ts": 1700000100}).encode()
    payload = (b"POST /message HTTP/1.1\r\nHost: 10.0.0.10\r\n"
               b"Content-Type: application/json\r\nContent-Length: "
               + str(len(body)).encode() + b"\r\n\r\n" + body)
    frames.append(frame("10.0.0.9", "10.0.0.10", payload, when=1010))
    result = analyze_frames(frames)
    assert len(result["conversations"]) == 2
    joined = "\n".join(result["lines"])
    assert "&lt;b&gt;sin&lt;/b&gt;" in joined  # markup escaped
    assert "<b>sin</b>" not in joined


def test_normal_http_is_not_a_chat():
    frames = [
        frame("10.0.0.1", "203.0.113.20",
              b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        frame("10.0.0.1", "203.0.113.20",
              post("/comment", {"user": "ana", "text": "nice post"}),
              sport=41002),
        frame("10.0.0.1", "203.0.113.20",
              post("/search", {"q": "chat", "page": "2"}), sport=41003),
    ]
    result = analyze_frames(frames)
    assert result["conversations"] == []
    assert result["findings"] == []


def json_post(path, fields, encoding=None, raw_body=None):
    import gzip
    import zlib
    body = raw_body if raw_body is not None else json.dumps(fields).encode()
    headers = b""
    if encoding == "gzip":
        body = gzip.compress(body)
    elif encoding == "deflate":
        body = zlib.compress(body)
    if encoding:
        headers = f"Content-Encoding: {encoding}\r\n".encode()
    return (f"POST {path} HTTP/1.1\r\nHost: chat.example\r\n"
            "Content-Type: application/json\r\n").encode() + headers + \
        f"Content-Length: {len(body)}\r\n\r\n".encode() + body


def test_key_priority_explicit_beats_generic():
    payload = json_post("/send", {
        "user": "generic", "from": "explicit", "para": "otro",
        "to": "destino", "text": "generico", "msg": "prioritario",
        "id": 99, "seq": 3, "ts": 1700000000})
    result = analyze_frames([frame("10.0.0.1", "203.0.113.20", payload)])
    msg = result["conversations"][0]["messages"][0]
    assert (msg["sender"], msg["recipient"], msg["text"], msg["seq"]) == \
        ("explicit", "destino", "prioritario", 3)
    # Empty explicit value falls back to the generic key.
    payload = json_post("/send", {"from": "", "user": "ana", "to": "luis",
                                  "msg": "hola", "seq": 0})
    result = analyze_frames([frame("10.0.0.1", "203.0.113.20", payload)])
    msg = result["conversations"][0]["messages"][0]
    assert msg["sender"] == "ana" and msg["seq"] == 0


def test_bare_id_is_not_chat_evidence():
    # Generic JSON API object: id + user + text, no chat signals.
    payload = json_post("/api/items", {"id": 7, "user": "ana",
                                       "text": "una nota"})
    result = analyze_frames([frame("10.0.0.1", "203.0.113.20", payload)])
    assert result["conversations"] == []
    # message_id is explicit sequence evidence on its own.
    payload = json_post("/api/items", {"message_id": 7, "user": "ana",
                                       "text": "una nota"})
    result = analyze_frames([frame("10.0.0.1", "203.0.113.20", payload)])
    assert result["conversations"][0]["messages"][0]["seq"] == 7
    # Bare id counts as seq when both parties are present.
    payload = json_post("/api/items", {"id": 7, "from": "ana",
                                       "to": "luis", "text": "hola"})
    result = analyze_frames([frame("10.0.0.1", "203.0.113.20", payload)])
    assert result["conversations"][0]["messages"][0]["seq"] == 7


def test_gzip_and_deflate_bodies():
    frames = [
        frame("10.0.0.1", "203.0.113.20",
              json_post("/send", {"from": "ana", "to": "luis",
                                  "msg": "comprimido", "seq": 1},
                        encoding="gzip")),
        frame("10.0.0.2", "203.0.113.20",
              json_post("/send", {"from": "luis", "to": "ana",
                                  "msg": "deflactado", "seq": 2},
                        encoding="deflate"),
              sport=41002, when=1001),
    ]
    result = analyze_frames(frames)
    texts = [m["text"] for m in result["conversations"][0]["messages"]]
    assert texts == ["comprimido", "deflactado"]


def test_zip_bomb_body_dropped():
    import gzip
    bomb = gzip.compress(b'{"from":"ana","to":"luis","msg":"' +
                         b"A" * 2_000_000 + b'","seq":1}')
    payload = (b"POST /send HTTP/1.1\r\nHost: chat.example\r\n"
               b"Content-Type: application/json\r\n"
               b"Content-Encoding: gzip\r\nContent-Length: " +
               str(len(bomb)).encode() + b"\r\n\r\n" + bomb)
    result = analyze_frames([frame("10.0.0.1", "203.0.113.20", payload)])
    assert result["conversations"] == []


def test_dedupe_no_seq_window_and_scale():
    from modules.chat_transcript import _dedupe

    def msg(text, via, when):
        return {"sender": "ana", "recipient": "luis", "text": text,
                "seq": None, "ts": None, "room": "", "via": via,
                "capture_time": when, "src_ip": "10.0.0.1",
                "dst_ip": "203.0.113.20"}

    messages = [msg(f"m{i}", "send", 1000.0 + i * 0.001)
                for i in range(8000)]
    messages += [msg(f"m{i}", "poll", 1005.0 + i * 0.001)
                 for i in range(8000)]  # echoes inside 30 s: dropped
    messages.append(msg("m0", "poll", 1040.0))  # repeat later: kept
    kept = _dedupe(messages, {})
    assert len(kept) == 8001
