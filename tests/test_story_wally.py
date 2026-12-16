"""Regression: donde_esta_wally.pcap known truth + false positives."""
import os

import pytest

from modules.story import analyze, _parse_mail_stream, _decode_dns_payload
from ui.menu import filter_captures

WALLY = os.environ.get(
    "WALLY_PCAP",
    os.path.expanduser("~/workspace/user/files/donde_esta_wally.pcap"))


def test_parse_mail_stream():
    mail = _parse_mail_stream(
        "EHLO PC-1\r\nMAIL FROM:<a@x.lan>\r\nRCPT TO:<b@x.lan>\r\nDATA\r\n"
        "From: a@x.lan\r\nTo: b@x.lan\r\nSubject: Hola\r\n\r\nCuerpo del correo.\r\n.\r\n")
    assert mail["from"] == "a@x.lan"
    assert mail["to"] == ["b@x.lan"]
    assert mail["subject"] == "Hola"
    assert "Cuerpo del correo" in mail["body"]


def test_decode_dns_hex():
    encoding, text = _decode_dns_payload(["486f6c61206d756e646f"])
    assert encoding == "hexadecimal"
    assert text == "Hola mundo"


def test_filter_captures_by_fragment():
    caps = [f"/tmp/cap{i}.pcap" for i in range(40)] + ["/tmp/wally.pcap"]
    assert filter_captures(caps, "wally") == ["/tmp/wally.pcap"]


@pytest.mark.skipif(not os.path.isfile(WALLY), reason="Wally pcap not present")
def test_wally_story():
    text, findings, devices, mails = analyze(WALLY)

    # Intruder identity contradiction
    assert "IMPRESORA-02" in text
    assert "192.168.40.107" in text
    assert "b8:27:eb:f9:2f:04" in text
    assert "Raspberry Pi" in text
    assert "CONTRADICTION" in text

    # Attack chain
    assert "TCP reconnaissance" in text
    assert "ARP spoofing" in text
    assert "192.168.40.176" in text
    assert "cleartext Telnet to 192.168.40.2" in text
    assert "copy running-config" in text
    assert "downloads plan_ampliacion.txt" in text
    assert "exfiltrates data over DNS" in text
    assert "PROYECTO FARO" in text
    assert "WALLY{r4y4s_r0j4s_y_bl4nc4s}" in text

    # Three readable mails
    assert len(mails) == 3
    subjects = {m["subject"] for m in mails}
    assert subjects == {"Salas de hoy", "Cafe", "Plan"}
    assert any("sala de juntas queda libre" in m["body"] for m in mails)
    assert any("Soy Walter" in m["body"] for m in mails)
    assert any("plan de ampliacion" in m["body"] for m in mails)

    # False positives are not accused of the attack chain
    titles = " ".join(f.title for f in findings)
    assert "192.168.40.108" not in titles
    assert "192.168.40.150" not in titles
    assert "192.168.40.14" not in titles
    assert "monitoring" in text
    assert "do not, on their own" in text
