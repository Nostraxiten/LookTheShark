"""Numbered reports in reports/<pcap-name>/, simplified showing every
domain, and simplified screen never printing the full-data Markdown."""
import os

from modules import reset_raw_findings
from modules.frames import Frame
from modules.report_builder import build_reports, numbered_report_base
from modules.story import analyze_packets
from ui.presentation import render_story

MAC = "aa:bb:cc:dd:ee:01"


def _http_frame(host, when):
    fr = Frame()
    fr.time = when
    fr.eth_src, fr.eth_dst, fr.eth_type = MAC, "aa:bb:cc:dd:ee:02", 0x0800
    fr.ip_src, fr.ip_dst, fr.ip_proto = "10.0.0.5", "10.0.0.9", 6
    fr.tcp_sport, fr.tcp_dport, fr.tcp_flags = 40000, 80, 0x18
    fr.payload = (f"GET / HTTP/1.1\r\nHost: www.{host}\r\n\r\n"
                  .encode())
    fr.payload_len = len(fr.payload)
    return fr


def test_simplified_shows_every_domain_no_more_cut():
    hosts = [f"site{i:02d}.com" for i in range(25)]
    packets = [_http_frame(host, 1000 + i) for i, host in enumerate(hosts)]
    text, *_ = analyze_packets(packets)
    simplified = "\n".join(render_story(text, "simplified"))
    assert "Where each device goes:" in simplified
    for host in hosts:
        assert host in simplified
    assert "more" not in simplified.split("Where each device goes:")[1]
    assert "CAPTURE STORY" not in simplified
    assert "PROTOCOL COVERAGE" not in simplified


def test_reports_numbered_by_pcap_never_overwritten(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    reset_raw_findings()
    capture = {"name": "spoof.pcapng", "packets": 3, "duration": "0:02",
               "path": "spoof.pcapng"}
    for expected in ("001", "002"):
        config = {"format": "md", "full_report": True,
                  "output_base": "report_capture",
                  "story_text": "SIMPLIFIED\nshort\n\nCAPTURE STORY\nfull\n",
                  "story_full_text": "FULL CAPTURE STORY (nothing trimmed)\n",
                  "findings_raw": [], "extractable_files": []}
        build_reports([], config, capture)
        folder = tmp_path / "reports" / "spoof"
        assert (folder / f"spoof-{expected}.md").exists()
        assert (folder / f"spoof-{expected}-full.md").exists()
        assert config["full_report_path"].endswith(
            f"spoof-{expected}-full.md")
    # First proof still there, untouched by the second run.
    assert (tmp_path / "reports" / "spoof" / "spoof-001.md").exists()


def test_numbered_base_skips_existing_numbers(tmp_path):
    folder = tmp_path / "reports" / "wally"
    folder.mkdir(parents=True)
    (folder / "wally-007-full.md").write_text("old", encoding="utf-8")
    config = {"reports_dir": str(tmp_path / "reports")}
    base = numbered_report_base(config, {"name": "wally.pcap"})
    assert base.endswith(os.path.join("wally", "wally-008"))


def test_simplified_screen_does_not_print_full(tmp_path, monkeypatch,
                                              capsys):
    # End to end through the CLI entry pieces: simplified renders
    # only the simple view; the full story lives in the saved file.
    monkeypatch.chdir(tmp_path)
    reset_raw_findings()
    packets = [_http_frame(f"site{i:02d}.com", 1000 + i)
               for i in range(15)]
    from modules.story import analyze_packets_detailed
    result = analyze_packets_detailed(packets)
    shown = "\n".join(render_story(result["story_text"], "simplified"))
    assert "CAPTURE STORY" not in shown
    assert "site14.com" in shown

    class Shared:
        pass
    shared = Shared()
    shared.packets = packets
    config = {"format": "md", "full_report": True,
              "presentation": "simplified",
              "output_base": "report_capture",
              "shared_capture": shared,
              "story_text": result["story_text"],
              "story_full_text": result["full_text"],
              "findings_raw": result["findings"],
              "extractable_files": []}
    build_reports(result["findings"], config,
                  {"name": "simple.pcap", "packets": len(packets),
                   "duration": "0:14", "path": "simple.pcap"})
    out = capsys.readouterr().out
    # Only paths are announced; the giant is not vomited on screen.
    assert "CAPTURE STORY" not in out
    assert "Every packet" not in out
    full_path = tmp_path / "reports" / "simple" / "simple-001-full.md"
    full = full_path.read_text(encoding="utf-8")
    assert "Every packet (repeats included)" in full
    assert "FULL CAPTURE STORY" in full
    trimmed = (tmp_path / "reports" / "simple"
               / "simple-001.md").read_text(encoding="utf-8")
    assert "CAPTURE STORY" in trimmed


def test_report_version_metadata_is_current(tmp_path):
    import json
    from modules.report_builder import export_json, export_markdown
    from ui.banner import RELEASE, VERSION
    assert VERSION == "7.16.3"
    assert RELEASE == "LookTheShark 7.16.3"
    jp = tmp_path / "r.json"; mp = tmp_path / "r.md"
    export_json([], {"name": "x.pcap", "packets": 0}, str(jp))
    export_markdown([], {"name": "x.pcap", "packets": 0, "duration": "0s"}, str(mp))
    data = json.loads(jp.read_text())
    assert data["metadata"]["version"] == VERSION
    assert data["metadata"]["release"] == RELEASE
    assert RELEASE in mp.read_text()
    assert "v1.0" not in mp.read_text()


def test_anonymized_reports_share_labels_and_json_has_story(
        tmp_path, monkeypatch):
    import json
    import re
    from modules import Finding
    monkeypatch.chdir(tmp_path)
    reset_raw_findings()
    finding = Finding(
        title="Chat 192.168.1.10 -> 2001:db8::5",
        description="host 192.168.1.10 talked to [2001:db8::5]:80 "
                    "and fe80::1ff:fe23:4567",
        severity="medium", confidence="high", module="chat",
        evidence="192.168.1.10 <-> 2001:db8::5",
        devices="192.168.1.10, 2001:db8::5",
        interpretation="signal from 192.168.1.10 | x | y")
    config = {"format": "md,json,html", "full_report": True,
              "hyper_html": True, "anonymize": True,
              "output_base": "anon",
              "story_text": "192.168.1.10 met 2001:db8::5\n",
              "story_full_text": "FULL 2001:db8::5 then 192.168.1.10\n",
              "findings_raw": [finding], "extractable_files": []}
    build_reports([finding], config,
                  {"name": "anon.pcap", "packets": 2, "duration": "0:01",
                   "path": "anon.pcap"})
    folder = tmp_path / "reports" / "anon"
    texts = {}
    for suffix in (".md", ".json", ".html", "-full.md", "-hyper.html"):
        texts[suffix] = (folder / f"anon-001{suffix}").read_text(
            encoding="utf-8")
        for raw in ("192.168.1.10", "2001:db8::5",
                    "fe80::1ff:fe23:4567"):
            assert raw not in texts[suffix], (suffix, raw)
    # Same host, same label in every report of the run.
    label = re.search(r"Chat (host-[A-Z]+) -> (host-[A-Z]+)",
                      texts[".md"])
    assert label
    for suffix, text in texts.items():
        assert label.group(1) in text, suffix
        assert label.group(2) in text, suffix
    data = json.loads(texts[".json"])
    assert data["story"]
    assert label.group(1) in data["story"]
