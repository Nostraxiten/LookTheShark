"""Presentation modes: legacy separated sections vs new flowing
story, same data either way; short lines on narrow screens."""
import os

import pytest

from modules import Finding, Confidence
from modules.story import analyze
from ui.presentation import (normalize_presentation, render_story,
                             render_findings, render_files, wrap_lines,
                             split_story_sections)

WALLY = os.environ.get(
    "WALLY_PCAP",
    os.path.expanduser("~/workspace/user/files/donde_esta_wally.pcap"))

STORY = """SIMPLIFIED
The short version, in plain words. This version gives few, simplified data; the full detail is saved in the report file, not shown here.
Spoofing: yes. There is spoofing in this capture: a device pretends to be another device.

Attacks on the network:
  Attack       | From                         | To
  -------------+------------------------------+------------------
  ARP spoofing | 192.168.40.107 (IMPRESORA-02) | 192.168.40.2

Devices:
  Name         | IP             | MAC
  -------------+----------------+-------------------
  IMPRESORA-02 | 192.168.40.107 | b8:27:eb:f9:2f:04

Users and passwords in plain sight:
  User | Password | Service | From           | To
  -----+----------+---------+----------------+---------------
  demo | demo123  | FTP     | 192.168.40.107 | 192.168.40.12

Files sent in plain sight:
  From                         | Files
  -----------------------------+----------
  192.168.40.107 (IMPRESORA-02) | plan.txt

Where each device goes:
  IP             | Sites
  ---------------+----------
  192.168.40.107 | example.com

SUMMARY - DEVICES TO WATCH
One line per device.
[DANGEROUS] supposed IMPRESORA-02 (192.168.40.107): contradiction

CAPTURE STORY
What the capture shows.
This device, supposed IMPRESORA-02:
  [08:38:00 UTC] did: cleartext Telnet (confidence high)

FLAG CANDIDATES
  possible lab flags: 1
  real flag: FLAG{example_flag_here}

PROTOCOL COVERAGE
  DNS: 10 packets, 2 device(s), readable
"""


def test_normalize_presentation():
    assert normalize_presentation("legacy") == "legacy"
    assert normalize_presentation("LEGACY") == "legacy"
    assert normalize_presentation("new") == "new"
    assert normalize_presentation("simplified") == "simplified"
    assert normalize_presentation("SIMPLIFIED") == "simplified"
    assert normalize_presentation(None) == "new"
    assert normalize_presentation("whatever") == "new"


def test_legacy_separates_sections_without_losing_data():
    lines = render_story(STORY, "legacy")
    text = "\n".join(lines)
    for heading in ("SIMPLIFIED", "SUMMARY - DEVICES TO WATCH",
                    "CAPTURE STORY", "FLAG CANDIDATES",
                    "PROTOCOL COVERAGE"):
        assert heading in text
        # Each heading sits in its own ==== block.
        idx = lines.index(f"  {heading}")
        assert lines[idx - 1] == "=" * 64
        assert lines[idx + 1] == "=" * 64
    assert "IMPRESORA-02" in text
    assert "FLAG{example_flag_here}" in text
    assert "DNS: 10 packets" in text
    # Every original line survives.
    for line in STORY.splitlines():
        if line.strip() and line.strip() not in (
                "SIMPLIFIED", "SUMMARY - DEVICES TO WATCH",
                "CAPTURE STORY", "FLAG CANDIDATES",
                "PROTOCOL COVERAGE"):
            assert line in text


def test_new_presentation_is_segmented_in_numbered_parts():
    lines = render_story(STORY, "new")
    text = "\n".join(lines)
    # Super tech gives everything, but segmented in numbered parts,
    # in order, without losing a single original line.
    parts = [line for line in lines if "PART " in line]
    assert parts == [
        "  PART 1/8 - VERDICT IN PLAIN WORDS",
        "  PART 2/8 - DEVICES TO WATCH",
        "  PART 3/8 - THE STORY, DEVICE BY DEVICE",
        "  PART 4/8 - THE HUNT",
        "  PART 5/8 - COVERAGE: WHAT WAS READ, WHAT WAS NOT",
    ]
    for line in STORY.splitlines():
        if line.strip() and line.strip() not in (
                "SIMPLIFIED", "SUMMARY - DEVICES TO WATCH",
                "CAPTURE STORY", "FLAG CANDIDATES",
                "PROTOCOL COVERAGE"):
            assert line in text
    assert "[1] SIMPLIFIED" in text
    assert "[5] PROTOCOL COVERAGE" in text


def test_simplified_presentation_only_few_data():
    shown = "\n".join(render_story(STORY, "simplified"))
    assert shown.startswith("SIMPLIFIED")
    assert "1. Spoofing: yes" in shown
    assert "2. Attacks on the network:" in shown
    assert "3. Devices:" in shown
    assert "6. Where each device goes:" in shown
    assert "ARP spoofing" in shown
    assert "IMPRESORA-02 | 192.168.40.107 | b8:27:eb:f9:2f:04" in shown
    assert "demo | demo123" in shown
    assert "plan.txt" in shown
    assert "example.com" in shown
    # No auditor detail in the teacher version.
    for heading in ("SUMMARY - DEVICES TO WATCH", "CAPTURE STORY",
                    "FLAG CANDIDATES", "PROTOCOL COVERAGE"):
        assert heading not in shown
    finding = Finding(
        title="ARP spoofing", description="x", severity="high",
        confidence=Confidence.HIGH, module="story", evidence="y",
        pattern="arp_spoofing")
    assert render_findings([finding], "simplified") == []
    assert render_files("1. plan.txt", "simplified") == []


def test_split_story_sections_keeps_everything():
    sections = split_story_sections(STORY)
    assert [h for h, _b in sections] == [
        "SIMPLIFIED", "SUMMARY - DEVICES TO WATCH", "CAPTURE STORY",
        "FLAG CANDIDATES", "PROTOCOL COVERAGE"]


def test_narrow_screen_short_lines_flag_not_broken():
    long_line = ("  [DANGEROUS] supposed IMPRESORA-02 "
                 "(192.168.40.107, MAC b8:27:eb:f9:2f:04): it announces "
                 "itself as a printer but the MAC belongs to Raspberry Pi")
    lines = wrap_lines(long_line + "\n  real flag: "
                       "FLAG{0123456789abcdef0123456789abcdef}", 48)
    assert all(len(line) <= 48 for line in lines)
    assert any("FLAG{0123456789abcdef0123456789abcdef}" in line
               for line in lines)
    # Wide / piped output is untouched.
    assert wrap_lines(long_line, None) == [long_line]
    assert wrap_lines(long_line, 200) == [long_line]


def test_legacy_findings_and_files_sections():
    finding = Finding(
        title="ARP spoofing", description="Gateway claimed by 2 MACs",
        severity="high", confidence=Confidence.HIGH, module="story",
        evidence="172.18.0.1 x2164", pattern="arp_spoofing")
    legacy = "\n".join(render_findings([finding], "legacy"))
    assert "  FINDINGS" in legacy
    assert "[HIGH] ARP spoofing" in legacy
    assert "Evidence: 172.18.0.1 x2164" in legacy
    new = "\n".join(render_findings([finding], "new"))
    assert "[HIGH] ARP spoofing" in new
    files = "\n".join(render_files("1. plan.txt (10 bytes)", "legacy"))
    assert "  EXTRACTABLE FILES" in files
    assert "1. plan.txt" in files


@pytest.mark.skipif(not os.path.isfile(WALLY), reason="Wally pcap not present")
def test_wally_both_presentations_same_truth():
    text, _findings, _devices, _mails = analyze(
        WALLY, synthetic_suspect=True)
    for mode in ("new", "legacy"):
        shown = "\n".join(render_story(text, mode))
        assert "IMPRESORA-02" in shown
        assert "WALLY{r4y4s_r0j4s_y_bl4nc4s}" in shown
        assert "SUMMARY - DEVICES TO WATCH" in shown
        assert "CAPTURE STORY" in shown
        assert "PROTOCOL COVERAGE" in shown
    simplified = "\n".join(render_story(text, "simplified"))
    assert simplified.startswith("SIMPLIFIED")
    assert "Spoofing: yes" in simplified
    assert "Attacks on the network:" in simplified
    assert "ARP spoofing" in simplified
    assert "192.168.40.107 (IMPRESORA-02)" in simplified
    assert "IMPRESORA-02" in simplified
    assert "192.168.40.107" in simplified
    assert "b8:27:eb:f9:2f:04" in simplified
    assert "Users and passwords in plain sight:" in simplified
    assert "Files sent in plain sight:" in simplified
    assert "plan_ampliacion.txt" in simplified
    assert "Where each device goes:" in simplified
    assert "cdn-actualiza.example" in simplified
    assert "CAPTURE STORY" not in simplified
    assert "PROTOCOL COVERAGE" not in simplified
    legacy = render_story(text, "legacy", width=60)
    # Short lines, except single unbreakable tokens (flags, URLs).
    assert all(len(line) <= 62 or len(line.split()) <= 2
               for line in legacy)


def test_presentation_aliases_and_rich_console_renderers():
    import io
    from rich.console import Console
    from ui.presentation import print_story, print_findings, print_files

    assert normalize_presentation("simple") == "simplified"
    assert normalize_presentation("normal") == "legacy"
    assert normalize_presentation("expert") == "new"

    finding = Finding(
        title="ARP spoofing", description="Gateway claimed by 2 MACs",
        severity="high", confidence=Confidence.HIGH, module="story",
        evidence="172.18.0.1 x2164", pattern="arp_spoofing")

    for mode in ("simplified", "legacy", "new"):
        buf = io.StringIO()
        con = Console(file=buf, width=100, force_terminal=False, no_color=True)
        print_story(con, STORY, mode)
        print_findings(con, [finding], mode)
        print_files(con, "1. plan.txt (10 bytes)", mode)
        out = buf.getvalue()
        if mode == "simplified":
            assert "SIMPLIFIED VIEW" in out
            assert "IMPRESORA-02" in out
            assert "CAPTURE STORY" not in out
            assert "PART 7/8" not in out
        else:
            # Brackets must NEVER be mangled into parentheses
            assert "[08:38:00 UTC]" in out
            assert "[DANGEROUS]" in out
            assert "PART 7/8" in out
            assert "PART 8/8" in out
            assert "ARP spoofing" in out
            assert "1. plan.txt" in out
