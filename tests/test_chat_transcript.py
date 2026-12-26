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
