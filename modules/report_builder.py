"""
modules/report_builder.py — Report Builder Module.

Exports findings to Markdown, JSON, and HTML using Jinja2 templates.
Supports IP anonymisation (substitution with host-A, host-B labels).
"""

import os
import re
import json
import dataclasses
from collections import defaultdict
from typing import List

from jinja2 import Environment, FileSystemLoader

from modules import Finding, aggregate_findings


MODULE_NUM  = 13
MODULE_NAME = "Report Builder"
MODULE_ID   = "report"


# ──────────────────────────────────────────────────────
# IP anonymisation
# ──────────────────────────────────────────────────────
_ANONYMIZE_MAP = {}
_ANON_COUNTER = 65  # 65 = 'A'

def _anonymize_ip(ip_str: str) -> str:
    global _ANON_COUNTER
    if ip_str not in _ANONYMIZE_MAP:
        _ANONYMIZE_MAP[ip_str] = f"host-{chr(_ANON_COUNTER)}"
        _ANON_COUNTER += 1
        if _ANON_COUNTER > 90:  # Z
            _ANON_COUNTER = 65
    return _ANONYMIZE_MAP[ip_str]

def anonymize_findings(findings: List[Finding]) -> List[Finding]:
    """Replaces IP addresses in findings when anonymisation is requested."""
    import re
    ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

    anonymized = []
    for f in findings:
        f_copy = dataclasses.replace(f)

        # Find all IPs in description and evidence
        ips = set(ip_pattern.findall(f_copy.description) + ip_pattern.findall(f_copy.evidence))

        for ip in ips:
            anon = _anonymize_ip(ip)
            f_copy.description = f_copy.description.replace(ip, anon)
            f_copy.evidence    = f_copy.evidence.replace(ip, anon)
            f_copy.title       = f_copy.title.replace(ip, anon)

        anonymized.append(f_copy)

    return anonymized


# ──────────────────────────────────────────────────────
# Exporters
# ──────────────────────────────────────────────────────
def get_jinja_env():
    """Configures and returns the Jinja2 environment."""
    template_dir = os.path.join(os.path.dirname(__file__), "..", "templates")
    os.makedirs(template_dir, exist_ok=True)
    return Environment(loader=FileSystemLoader(template_dir))


def export_markdown(findings: List[Finding], capture_info: dict, out_path: str, story_text: str = "", synthetic_notice: str = ""):
    env = get_jinja_env()
    try:
        template = env.get_template("report.md.j2")
    except Exception:
        # Fallback if template is missing
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(f"# LookingTheShark Report\n\n**Capture**: {capture_info.get('name')}\n\n")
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
    )
    if synthetic_notice:
        content = ("> **" + synthetic_notice.replace("\n", "\n> ")
                   + "\n\n" + content)
    if story_text:
        content = content.rstrip() + "\n\n## Capture story\n\n```text\n" + story_text + "```\n"
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(content)


def export_html(findings: List[Finding], capture_info: dict, out_path: str, synthetic_notice: str = ""):
    env = get_jinja_env()
    try:
        template = env.get_template("report.html.j2")
    except Exception:
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(f"<html><body><h1>LookingTheShark Report</h1><p>Capture: {capture_info.get('name')}</p></body></html>")
        return

    content = template.render(
        findings=findings,
        capture=capture_info,
    )
    if synthetic_notice:
        import html as _html
        banner = ("<div style=\"border:2px solid #b58900;padding:1em;margin:1em 0\">"
                  "<pre>" + _html.escape(synthetic_notice) + "</pre></div>")
        if "<body" in content:
            head, sep, tail = content.partition(">")
            # insert after the opening body tag, not the first tag overall
            idx = content.lower().find("<body")
            end = content.find(">", idx)
            content = content[:end + 1] + banner + content[end + 1:]
        else:
            content = banner + content
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(content)


def export_json(findings: List[Finding], capture_info: dict, out_path: str):
    data = {
        "metadata": {
            "tool": "LookingTheShark",
            "version": "1.0",
            "capture_file": capture_info.get("name", ""),
            "packets": capture_info.get("packets", 0),
        },
        "story": capture_info.get("story_text", ""),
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
                         r"-(\d+)(?:-full)?\.(?:md|json|html)$")
    highest = 0
    for entry in os.listdir(folder):
        match = pattern.match(entry)
        if match:
            highest = max(highest, int(match.group(1)))
    number = highest + 1
    while True:
        base = os.path.join(folder, f"{stem}-{number:03d}")
        if not any(os.path.exists(base + suffix)
                   for suffix in (".md", "-full.md", ".json", ".html")):
            break
        number += 1
    config["report_base_resolved"] = base
    config["report_number"] = number
    return base


def build_reports(findings: List[Finding], config: dict, capture_info: dict) -> None:
    """Generates all reports requested by the user."""

    # Anonymise if requested
    if config.get("anonymize", False):
        findings_to_export = aggregate_findings(anonymize_findings(findings))
    else:
        findings_to_export = aggregate_findings(findings)

    # Sort findings by severity for the templates
    findings_to_export.sort(
        key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(x.severity, 5)
    )

    fmt = config.get("format", "md").lower()
    base_name = numbered_report_base(config, capture_info)

    if "md" in fmt:
        path = f"{base_name}.md"
        export_markdown(findings_to_export, capture_info, path, config.get("story_text", ""), config.get("synthetic_notice", ""))
        print(f"[+] Markdown report generated: {path}")

    if "html" in fmt:
        path = f"{base_name}.html"
        export_html(findings_to_export, capture_info, path, config.get("synthetic_notice", ""))
        print(f"[+] HTML report generated: {path}")

    if "json" in fmt:
        path = f"{base_name}.json"
        export_json(findings_to_export, capture_info, path)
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
