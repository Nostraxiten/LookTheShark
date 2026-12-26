"""
modules/report_builder.py — Report Builder Module.

Exports findings to Markdown, JSON, and HTML using Jinja2 templates.
Supports IP anonymisation (substitution with host-A, host-B labels).
"""

import os
import re
import json
import dataclasses
import ipaddress
from collections import defaultdict
from typing import List

from jinja2 import Environment, FileSystemLoader, select_autoescape

from modules import Finding, aggregate_findings
from ui.banner import RELEASE, VERSION


MODULE_NUM  = 13
MODULE_NAME = "Report Builder"
MODULE_ID   = "report"


# ──────────────────────────────────────────────────────
# IP anonymisation
# ──────────────────────────────────────────────────────
# IPv4 and IPv6 (full, compressed and bracketed forms).  Candidates
# are validated with ipaddress before replacement, so MAC addresses,
# clock times and version strings are left alone.
_IP_PATTERN = re.compile(
    r"(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:\d{1,3}\.){3}\d{1,3}"
    r"|::(?:[0-9A-Fa-f]{1,4}:)*(?:\d{1,3}\.){3}\d{1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:[0-9A-Fa-f]{1,4}"
    r"(?::[0-9A-Fa-f]{1,4}){0,6}"
    r"|::[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6}"
    r"|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|::"
    r"|(?:\d{1,3}\.){3}\d{1,3}")


def _index_to_label(index: int) -> str:
    """Convert 0 -> host-A, ..., 25 -> host-Z, 26 -> host-AA, ..."""
    chars = []
    n = index
    while True:
        chars.append(chr(65 + (n % 26)))
        n = n // 26 - 1
        if n < 0:
            break
    return "host-" + "".join(reversed(chars))


def _anonymize_text(text: str, mapping: dict) -> str:
    if not text:
        return text

    def _repl(match):
        ip = match.group(0)
        try:
            canonical = str(ipaddress.ip_address(ip))
        except ValueError:
            return ip
        if canonical not in mapping:
            mapping[canonical] = _index_to_label(len(mapping))
        return mapping[canonical]

    return _IP_PATTERN.sub(_repl, str(text))


# Shared by the normal, full-data and hyper reports of one run, so a
# host keeps the same host-X label in every file.
anonymize_text = _anonymize_text


def anonymize_findings(findings: List[Finding], mapping: dict = None) -> List[Finding]:
    """Replaces IP addresses in findings without partial-substring collisions."""
    if mapping is None:
        mapping = {}

    anonymized = []
    for f in findings:
        f_copy = dataclasses.replace(f)
        for field_name in ("title", "description", "evidence",
                           "devices", "interpretation",
                           "recommendation", "mitre_name"):
            setattr(f_copy, field_name,
                    _anonymize_text(getattr(f_copy, field_name, ""),
                                    mapping))
        anonymized.append(f_copy)

    return anonymized


# ──────────────────────────────────────────────────────
# Exporters
# ──────────────────────────────────────────────────────
def get_jinja_env():
    """Configures and returns the Jinja2 environment."""
    template_dir = os.path.join(os.path.dirname(__file__), "..", "templates")
    os.makedirs(template_dir, exist_ok=True)
    return Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=lambda name: bool(name and name.endswith((".html", ".html.j2", ".xml"))),
    )


def export_markdown(findings: List[Finding], capture_info: dict, out_path: str, story_text: str = "", synthetic_notice: str = ""):
    env = get_jinja_env()
    try:
        template = env.get_template("report.md.j2")
    except Exception:
        # Fallback if template is missing
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(f"# {RELEASE} Report\n\n**Capture**: {capture_info.get('name')}\n\n")
            if synthetic_notice:
                f.write("> **" + synthetic_notice.replace("\n", "\n> ") + "\n\n")
            for fd in findings:
                f.write(f"### [{fd.severity.upper()}] {fd.title}\n")
                f.write(f"- **Description**: {fd.description}\n")
                f.write(f"- **Evidence**: {fd.evidence}\n")
                if fd.mitre_name:
                    f.write(f"- **MITRE**: {fd.mitre_name}\n")
                f.write("\n")
        return

    content = template.render(
        findings=findings,
        capture=capture_info,
        release=RELEASE,
        version=VERSION,
    )
    if synthetic_notice:
        content = ("> **" + synthetic_notice.replace("\n", "\n> ")
                   + "\n\n" + content)
    if story_text:
        content = content.rstrip() + "\n\n## Capture story\n\n```text\n" + story_text + "```\n"
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(content)


def export_html(findings: List[Finding], capture_info: dict, out_path: str, synthetic_notice: str = "", story_text: str = ""):
    env = get_jinja_env()
    try:
        template = env.get_template("report.html.j2")
    except Exception:
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(f"<html><body><h1>{RELEASE} Report</h1><p>Capture: {capture_info.get('name')}</p></body></html>")
        return

    content = template.render(
        findings=findings,
        capture=capture_info,
        release=RELEASE,
        version=VERSION,
        synthetic_notice=synthetic_notice,
        story_text=story_text,
    )
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(content)


def export_json(findings: List[Finding], capture_info: dict, out_path: str,
                story_text: str = ""):
    data = {
        "metadata": {
            "tool": "LookTheShark",
            "version": VERSION,
            "release": RELEASE,
            "capture_file": capture_info.get("name", ""),
            "packets": capture_info.get("packets", 0),
        },
        # The story lives in config, not capture_info; reading it
        # from capture_info shipped an empty story in every JSON.
        "story": story_text or capture_info.get("story_text", ""),
        "synthetic_assessment": capture_info.get("synthetic_assessment"),
        "findings": [dataclasses.asdict(f) for f in findings]
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)


def _safe_stem(name):
    stem = os.path.splitext(os.path.basename(str(name or "")))[0]
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", stem).strip("-._")
    return stem or "capture"


def numbered_report_base(config, capture_info):
    """Next free numbered report base, never overwriting an old run.

    Default layout: reports/<pcap-name>/<pcap-name>-001, -002, ...
    An explicit --output path keeps its folder and name, still
    numbered (<name>-001) so a rerun never eats the previous proof.
    The trimmed report, the full-data Markdown and any json/html of
    one run share the same number.
    """
    if config.get("report_base_resolved"):
        return config["report_base_resolved"]
    output_base = str(config.get("output_base") or "")
    explicit = bool(config.get("output_explicit")) or \
        os.path.dirname(output_base) not in ("", ".")
    if explicit and output_base:
        folder = os.path.dirname(output_base) or "."
        stem = _safe_stem(output_base)
    else:
        stem = _safe_stem(capture_info.get("name")
                          or capture_info.get("path") or "capture")
        folder = os.path.join(config.get("reports_dir", "reports"), stem)
    os.makedirs(folder, exist_ok=True)
    pattern = re.compile(r"^" + re.escape(stem) +
                         r"-(\d+)(?:-full|-hyper)?\.(?:md|json|html)$")
    highest = 0
    for entry in os.listdir(folder):
        match = pattern.match(entry)
        if match:
            highest = max(highest, int(match.group(1)))
    number = highest + 1
    while True:
        base = os.path.join(folder, f"{stem}-{number:03d}")
        if not any(os.path.exists(base + suffix)
                   for suffix in (".md", "-full.md", ".json", ".html",
                                  "-hyper.html")):
            break
        number += 1
    config["report_base_resolved"] = base
    config["report_number"] = number
    return base


def build_reports(findings: List[Finding], config: dict, capture_info: dict) -> None:
    """Generates all reports requested by the user."""

    # Anonymise if requested (one shared mapping per report run)
    story_text = config.get("story_text", "")
    synthetic_notice = config.get("synthetic_notice", "")
    capture_export = dict(capture_info or {})
    if config.get("anonymize", False):
        # One mapping for the whole run: full/hyper reports read it
        # from config, so labels match across every file.
        anon_map = config.setdefault("anon_map", {})
        findings_to_export = aggregate_findings(anonymize_findings(findings, anon_map))
        story_text = _anonymize_text(story_text, anon_map)
        synthetic_notice = _anonymize_text(synthetic_notice, anon_map)
        for key in ("name", "path"):
            if capture_export.get(key):
                capture_export[key] = _anonymize_text(
                    capture_export[key], anon_map)
    else:
        findings_to_export = aggregate_findings(findings)

    # Sort findings by severity for the templates
    findings_to_export.sort(
        key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(x.severity, 5)
    )

    fmt = str(config.get("format", "md") or "").lower()
    tokens = {token.strip() for token in fmt.replace(";", ",").split(",")
              if token.strip()}
    hyper_html = bool(config.get("hyper_html")) or bool(
        tokens & {"hyper", "hyper-html", "hyper_html"})
    # "hyper-html" alone means the hyper file only, not the normal one.
    normal_fmt = fmt.replace("hyper-html", "").replace("hyper_html", "")
    base_name = numbered_report_base(config, capture_info)

    if "md" in normal_fmt:
        path = f"{base_name}.md"
        export_markdown(findings_to_export, capture_export, path, story_text, synthetic_notice)
        print(f"[+] Markdown report generated: {path}")

    if "html" in normal_fmt:
        path = f"{base_name}.html"
        export_html(findings_to_export, capture_export, path, synthetic_notice, story_text)
        print(f"[+] HTML report generated: {path}")

    if "json" in normal_fmt:
        path = f"{base_name}.json"
        export_json(findings_to_export, capture_export, path, story_text)
        print(f"[+] JSON report generated: {path}")

    # The giant: 100% of the data, repeats included, by default.
    if config.get("full_report", True):
        from modules.full_report import build_full_markdown, full_report_path
        from modules import raw_findings
        raw = config.get("findings_raw") or raw_findings() or findings
        packets = None
        shared = config.get("shared_capture")
        if shared is not None:
            packets = shared.packets
        path = full_report_path(config, capture_info)
        try:
            _path, packet_lines = build_full_markdown(
                path, raw, config, capture_info,
                files=config.get("extractable_files") or [],
                packets=packets)
            config["full_report_path"] = path
            print(f"[+] Full data Markdown generated (100%, repeats "
                  f"included, {packet_lines} packet lines): {path}")
        except Exception as e:
            print(f"[!] Full data Markdown could not be generated: {e}")

    # Opt-in hyper HTML: same 100% data, never generated by default.
    if hyper_html:
        from modules.hyper_report import build_hyper_html, hyper_report_path
        from modules import raw_findings
        raw = config.get("findings_raw") or raw_findings() or findings
        packets = None
        shared = config.get("shared_capture")
        if shared is not None:
            packets = shared.packets
        path = hyper_report_path(config, capture_info)
        try:
            _path, packet_lines = build_hyper_html(
                path, raw, config, capture_info,
                files=config.get("extractable_files") or [],
                packets=packets)
            config["hyper_html_path"] = path
            print(f"[+] Hyper HTML generated (100%, repeats "
                  f"included, {packet_lines} packet lines): {path}")
        except Exception as e:
            print(f"[!] Hyper HTML could not be generated: {e}")
