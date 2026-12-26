#!/usr/bin/env python3
"""
lookingtheshark.py — Entry point for LookingTheShark.

Forensic translator for network captures.
Flow: Banner → Parsing (pyshark) → Module execution → Report.
"""

import io
import os
import sys
import argparse
import time
import json
import asyncio
import shutil
from typing import List, Optional

# Python 3.14+ compatibility:
# In Python 3.14, asyncio child watchers (set_child_watcher, SafeChildWatcher, etc.)
# were removed. Current versions of pyshark (<=0.6) attempt to call
# asyncio.set_child_watcher(asyncio.SafeChildWatcher()) on POSIX systems (Linux/Kali).
# This shim provides no-op implementations so pyshark initializes cleanly.
if not hasattr(asyncio, "set_child_watcher"):
    class _CompatibilityChildWatcher:
        def attach_loop(self, loop):
            pass
        def close(self):
            pass
        def __getattr__(self, name):
            return lambda *args, **kwargs: None

    asyncio.set_child_watcher = lambda watcher: None
    asyncio.get_child_watcher = lambda: _CompatibilityChildWatcher()
    asyncio.SafeChildWatcher = _CompatibilityChildWatcher

try:
    import pyshark  # optional extra (requirements-full.txt)
except ImportError:
    pyshark = None  # core engine does not need it; tshark fields pass is used

try:
    from rich.console import Console
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
    from rich.prompt import Confirm
except ImportError:
    print("[ERROR] rich not installed. Run: pip install -r requirements.txt")
    sys.exit(1)

from ui.theme import SHARK_THEME, SEPARATOR
from ui.banner import show_banner
from ui.menu import (prompt_file, select_modules, prompt_export_format,
                     prompt_presentation, MENU_ITEMS)
from ui.presentation import (normalize_presentation, render_story,
                             render_findings, render_files, part_banner,
                             display_width, print_story, print_findings,
                             print_files)

# ── Import modules ────────────────────────────────────
from modules import (
    Finding, aggregate_findings, reset_raw_findings, raw_findings,
    filter_by_confidence,
)
import modules.ip_hosts
import modules.protocols
import modules.file_extraction
import modules.os_fingerprint
import modules.dns_analysis
import modules.behavior_heuristics
import modules.tls_analysis
import modules.credentials_plain
import modules.layer2_anomalies
import modules.reputation_offline
import modules.mitre_mapping
import modules.diff_engine
import modules.report_builder
import modules.story
import modules.synthetic
import modules.capture
import modules.extractable

# ──────────────────────────────────────────────────────
# Tool registry
# ──────────────────────────────────────────────────────
TOOLS = {
    "ip_hosts":   {"name": "IP / Hosts",            "fn": modules.ip_hosts.run},
    "protocols":  {"name": "Protocols",             "fn": modules.protocols.run},
    "dns":        {"name": "DNS",                   "fn": modules.dns_analysis.run},
    "files":      {"name": "Files / Objects",       "fn": modules.file_extraction.run},
    "os_fp":      {"name": "OS Fingerprint",        "fn": modules.os_fingerprint.run},
    "tls":        {"name": "TLS / Certificates",    "fn": modules.tls_analysis.run},
    "creds":      {"name": "Cleartext Credentials", "fn": modules.credentials_plain.run},
    "layer2":     {"name": "Layer 2 / Local Network","fn": modules.layer2_anomalies.run},
    "reputation": {"name": "Offline Reputation",    "fn": modules.reputation_offline.run},
    "heuristics": {"name": "Heuristics (--deep)",   "fn": modules.behavior_heuristics.run},
    "mitre":      {"name": "MITRE ATT&CK Mapping",  "fn": None}, # Executed at the end
    "diff":       {"name": "Diff Between Captures", "fn": None}, # Special execution
}

def load_capture(filepath: str, console: Console, progress=None, task_id=None) -> list:
    """Module evidence via one tshark fields pass (fast, C-side dissection
    of only the fields modules read). Returns a real list: the previous
    pyshark FileCapture reported len 0 after iteration, so modules were
    silently skipped."""
    if progress is None:
        console.print(f"  [dim]Parsing capture {filepath}... (this may take a while)[/]")
    started = time.perf_counter()
    try:
        packets = modules.capture.tshark_packets(filepath)
    except Exception as e:
        if "limited mode" not in str(e):
            console.print(f"  [bold red][FAIL] Error reading capture:[/] {e}")
        return []
    if progress is not None and task_id is not None:
        elapsed = max(time.perf_counter() - started, 0.001)
        progress.update(task_id, total=len(packets), completed=len(packets),
                        description="[green]Capture read (tshark evidence)[/]",
                        status=f"{len(packets)} packets - {len(packets)/elapsed:.0f}/s")
    return packets

def _quiet_console() -> Console:
    """A console that swallows output: simplified mode runs the full
    scan for the report file, but the screen shows only the simple
    version, never the technical modules vomiting findings."""
    return Console(file=io.StringIO(), width=120, theme=SHARK_THEME)


def load_json(filepath: str, console: Console) -> dict:
    if not filepath: return {}
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        console.print(f"  [bold red][!] Error loading {filepath}:[/] {e}")
        return {}


def run_analysis(
    pcap_path: str,
    selected_modules: List[str],
    config: dict,
    console: Console
) -> List[Finding]:

    all_findings = []
    capture_info = {}

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.fields[status]}"),
        TimeElapsedColumn(),
        console=console,
        disable=not console.is_terminal,
    ) as progress:

        story_task = progress.add_task("[cyan]Reading the story (built-in engine)...",
                                       total=None, status="")
        parse_task = progress.add_task(f"[cyan]Reading capture {os.path.basename(pcap_path)}",
                                       total=None, status="waiting")

        # Story engine first: works without tshark (Scapy) and never
        # pretends an empty report is an analysis.
        shared = config.get("shared_capture")
        if shared is not None:
            try:
                result = modules.story.analyze_packets_detailed(
                    shared.packets,
                    synthetic_suspect=bool(
                        (config.get("synthetic_assessment") or {})
                        .get("suspect")),
                    decrypt_cfg=config.get("decrypt_cfg"))
                story_text, story_findings = result["story_text"], result["findings"]
                config["story_text"] = story_text
                config["story_full_text"] = result["full_text"]
                print_story(
                    console,
                    story_text,
                    config.get("presentation", "new"),
                    printer=progress.print,
                )
            except Exception as e:
                config["story_error"] = str(e); story_findings = []
        else:
            story_findings = modules.story.run(pcap_path, config, console)
        progress.update(story_task, total=1, completed=1,
                        description="[green]Story read[/]", status="")
        all_findings.extend(story_findings)
        if config.get("story_error") and not story_findings:
            progress.print("  [bold red][FAIL] The capture could not be analysed. No empty report will be generated.[/]")
            return [], {}

        # Simplified is a screen presentation, not a smaller scan:
        # the full analysis still runs exactly as in super tech so
        # the saved reports are the complete original scan. Only
        # the screen is simple; module output goes to a quiet
        # console and the full-data Markdown is saved, not printed.
        _simplified = normalize_presentation(
            config.get("presentation", "new")) == "simplified"
        _module_console = _quiet_console() if _simplified else console

        packets = load_capture(pcap_path, _module_console, progress, parse_task)
        if not packets:
            if not _simplified:
                progress.print("  [bold yellow][!] Limited mode: tshark not found. "
                               "Story, synthetic check, covert hunt, flags and the "
                               "full-data Markdown still run on the built-in engine. "
                               "tshark-backed modules are skipped, not silent. "
                               "Install tshark (Wireshark) for better precision.[/]")
            shared = config.get("shared_capture")
            capture_info = {"name": os.path.basename(pcap_path),
                            "packets": len(shared.packets) if shared else "no tshark",
                            "duration": "Unknown", "path": pcap_path,
                            "synthetic_assessment": config.get("synthetic_assessment")}
            config["capture_info"] = capture_info
            config["findings_raw"] = raw_findings() or list(all_findings)
            if normalize_presentation(
                    config.get("presentation", "new")) != "simplified":
                print_findings(
                    console,
                    aggregate_findings(all_findings),
                    config.get("presentation", "new"),
                    printer=progress.print,
                )
            return all_findings, capture_info

        duration = "Unknown"
        try:
            if len(packets) > 0:
                t1 = float(packets[0].sniff_timestamp)
                t2 = float(packets[-1].sniff_timestamp)
                from modules import format_duration
                duration = format_duration(t2 - t1)
        except Exception:
            pass

        capture_info = {
            "name":     os.path.basename(pcap_path),
            "packets":  len(packets),
            "duration": duration,
            "path":     pcap_path,
            "synthetic_assessment": config.get("synthetic_assessment")
        }

        config["pcap_path"] = pcap_path  # For extraction
        if config.get("shared_capture") is not None:
            config["buckets"] = config["shared_capture"].buckets
        config["capture_info"] = capture_info

        if not _simplified:
            progress.print(f"  [bold cyan][~] Capture loaded:[/] {capture_info['name']} ({len(packets)} pkts, {duration})")
            progress.print(SEPARATOR)

        modules_to_run = [m for m in selected_modules if m not in ("mitre", "diff")]
        if modules_to_run and not _simplified:
            for line in part_banner(6, "TECHNICAL MODULES"):
                progress.print("  " + line if line else "")

        if modules_to_run:
            mod_task = progress.add_task("[cyan]Analysing modules...", total=len(modules_to_run), status=f"0/{len(modules_to_run)}")

            for mod_id in modules_to_run:
                tool = TOOLS.get(mod_id)
                if tool and tool["fn"]:
                    progress.update(mod_task, description=f"[cyan]Module: {tool['name']}", status=f"{modules_to_run.index(mod_id)}/{len(modules_to_run)}")
                    try:
                        findings = tool["fn"](packets, config, _module_console)
                        if findings:
                            all_findings.extend(findings)
                    except Exception as e:
                        progress.print(f"  [bold red][FAIL] Error in {tool['name']}:[/] {e}")
                progress.advance(mod_task)

            progress.update(mod_task, description="[green]Modules analysed[/]", status=f"{len(modules_to_run)}/{len(modules_to_run)}")

        all_findings = aggregate_findings(all_findings)
        all_findings = filter_by_confidence(
            all_findings, config.get("confidence_threshold", "low"))
        config["findings_raw"] = raw_findings() or list(all_findings)
        if normalize_presentation(
                config.get("presentation", "new")) != "simplified":
            print_findings(
                console,
                all_findings,
                config.get("presentation", "new"),
                printer=progress.print,
            )
        # MITRE Mapping at the end
        if "mitre" in selected_modules or config.get("mitre_mode"):
            mitre_task = progress.add_task("[cyan]Mapping MITRE ATT&CK...", total=None, status="")
            config["mitre_mode"] = True
            modules.mitre_mapping.run(all_findings, config, _module_console)
            progress.update(mitre_task, total=1, completed=1, description="[green]MITRE mapped[/]", status="")

    return all_findings, capture_info


def check_synthetic(pcap_path, config, console, treat_as_real=False):
    """Warn if the capture looks synthetic; ask before full analysis.

    Returns True to run the full analysis. Near-total suspicion (99-100)
    backed by many independent signals audits automatically without
    asking; the report stays marked. Otherwise, in interactive mode a
    "no" stops after this summary: no modules, no report. Non-interactive
    runs never block; they warn, mark the report and continue.
    """
    try:
        shared = config.get("shared_capture")
        assessment = (modules.synthetic.assess_packets(shared.packets)
                      if shared is not None else
                      modules.synthetic.assess_capture(pcap_path))
    except Exception as e:
        console.print(f"  [dim]Could not check whether the capture is synthetic: {e}[/]")
        return True
    config["synthetic_assessment"] = assessment
    if not assessment["suspect"]:
        return True
    config["synthetic_notice"] = modules.synthetic.format_notice(assessment)
    console.print()
    for line in config["synthetic_notice"].splitlines():
        console.print("  [bold yellow]" + line.replace("[", "\\[") + "[/]")
    console.print()
    if modules.synthetic.decision(assessment) == "auto":
        console.print("  [dim]Near-total suspicion with many independent signals: "
                      "auditing automatically as if it were real, without asking, "
                      "with this warning in the report.[/]")
        return True
    if treat_as_real:
        console.print("  [dim]--treat-as-real: running the tests as if it were a real pcap, "
                      "with this warning in the report.[/]")
        return True
    if console.is_terminal and sys.stdin.isatty():
        proceed = Confirm.ask(
            "  The pcap might be synthetic. "
            "Run the tests as if it were a real pcap?",
            console=console, default=True)
        if not proceed:
            console.print("  [dim]Understood: this summary only, no full analysis or report.[/]")
            return False
        console.print("  [dim]Analysing as real, marking the report as a possibly "
                      "synthetic capture.[/]")
    else:
        console.print("  [dim]Non-interactive mode: continuing without blocking, "
                      "with this warning in the output and report.[/]")
    return True


def main():
    parser = argparse.ArgumentParser(description="LookingTheShark — Forensic translator for network captures")
    parser.add_argument("--file", help=".pcap/.pcapng/.cap/.btsnoop file to analyze")
    parser.add_argument("--modules", help="Modules to execute (comma-separated)")
    parser.add_argument("--deep", action="store_true", help="Enable behavioral heuristics")
    parser.add_argument("--baseline", help="Normal network baseline profile in JSON")
    parser.add_argument("--whitelist-ips", help="Text file of IPs to exclude (one per line)")
    parser.add_argument("--time-range", help="Time window HH:MM-HH:MM (not implemented in this demo)")
    parser.add_argument("--confidence-threshold", choices=["low","medium","high"], default="low", help="Minimum confidence threshold")
    parser.add_argument("--anonymize", action="store_true", help="Replace IPs with host-A, host-B in the report")
    parser.add_argument("--format", default="md", help="md,json,html,hyper (comma-combinable; hyper = opt-in hyper HTML with 100%% of the data)")
    parser.add_argument("--mitre", action="store_true", help="Enable MITRE ATT&CK mapping")
    parser.add_argument("--diff", nargs=2, help="Compare two captures (pcap_before pcap_after)")
    parser.add_argument("--output", help="Base path for generated report (without extension); "
                                         "reports are numbered and never overwritten. "
                                         "Default: reports/<pcap-name>/<pcap-name>-001")
    parser.add_argument("--color", action="store_true", help="Force ANSI colors")
    parser.add_argument("--menu", action="store_true", help="Interactive menu mode")
    parser.add_argument("--treat-as-real", action="store_true",
                        help="If the capture looks synthetic, run the full analysis anyway "
                             "without asking (the report stays marked)")
    parser.add_argument("--list-files", action="store_true",
                        help="List extractable files in the capture (numbered, with hash)")
    parser.add_argument("--extract-files", nargs="?", const="all", default=None,
                        metavar="SELECTION",
                        help="Extract files by number (e.g. 1,3 or 2-4) or all")
    parser.add_argument("--extract-dir", default="looktheshark_extracted",
                        help="Folder for extracted files (nothing is executed)")
    parser.add_argument("--presentation",
                        choices=["new", "expert", "legacy", "normal",
                                 "simplified", "simple"],
                        default=None,
                        help="How to present the analysis: new/expert (super "
                             "tech, everything; default), legacy/normal "
                             "(ordered sections, less noise) or "
                             "simplified/simple (plain-language summary with "
                             "tables). Interactive mode asks before the scan")
    parser.add_argument("--hyper-html", action="store_true",
                        help="Also generate the hyper HTML (100%% of the "
                             "data, repeats included, every packet); "
                             "off by default, normal reports unchanged")
    parser.add_argument("--no-full-report", action="store_true",
                        help="Do not generate the full-data Markdown "
                             "(100%% of the data, repeats included); "
                             "it is generated by default")
    parser.add_argument("--keylog", metavar="FILE",
                        help="NSS SSLKEYLOGFILE for TLS 1.2/1.3 decryption")
    parser.add_argument("--rsa-key", metavar="PEM",
                        help="RSA private key (PEM) for non-PFS TLS 1.2 decryption")
    parser.add_argument("--esp-sa", metavar="SPEC_OR_FILE",
                        help="IPsec ESP SA (spi:algo:key_hex[:icv_len] or file)")
    parser.add_argument("--keys", metavar="JSON",
                        help="JSON keyfile for symmetric/VPN/ESP decryption")
    parser.add_argument("--no-auto-decrypt", action="store_true",
                        help="Disable automatic weak-cipher/encoding decryption")

    args = parser.parse_args()

    console = Console(theme=SHARK_THEME, force_terminal=args.color if args.color else None)

    show_banner(console)
    if shutil.which("tshark") is None:
        console.print("  [bold yellow][!] Limited mode: tshark not found. "
                      "Looktheshark still runs (story, synthetic, covert, flags, "
                      "full-data Markdown); tshark is recommended for better precision.[/]")

    # ── Global configuration ───────────────────────────
    whitelist = []
    if args.whitelist_ips and os.path.isfile(args.whitelist_ips):
        with open(args.whitelist_ips, "r") as f:
            whitelist = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    from modules.decryptor import load_config as _load_decrypt_config
    decrypt_cfg = _load_decrypt_config(
        keylog=args.keylog,
        rsa_key=args.rsa_key,
        esp_sa=args.esp_sa,
        keys_file=args.keys,
        auto_decrypt=not args.no_auto_decrypt,
    )

    config = {
        "deep_mode": args.deep,
        "mitre_mode": args.mitre,
        "baseline_profile": load_json(args.baseline, console),
        "whitelist_ips": whitelist,
        "confidence_threshold": args.confidence_threshold,
        "anonymize": args.anonymize,
        "format": args.format,
        "output_base": args.output or "report_capture",
        "output_explicit": bool(args.output),
        "full_report": not args.no_full_report,
        "hyper_html": args.hyper_html,
        "presentation": normalize_presentation(args.presentation),
        "decrypt_cfg": decrypt_cfg,
    }
    reset_raw_findings()

    # ── DIFF MODE ──────────────────────────────────────
    if args.diff:
        cap1, cap2 = args.diff
        console.print(f"  [bold white]Diff Mode:[/] {cap1} vs {cap2}")
        packets1 = load_capture(cap1, console)
        packets2 = load_capture(cap2, console)
        modules.diff_engine.run(packets1, packets2, config, console)
        sys.exit(0)

    # ── MENU MODE ──────────────────────────────────────
    if args.menu or (not args.file and not args.diff):
        pcap_path = prompt_file(console)
        if not pcap_path:
            console.print("\n  [dim]Exiting...[/]\n")
            sys.exit(0)

        mods = select_modules(console)
        if not mods:
            console.print("\n  [dim]Exiting...[/]\n")
            sys.exit(0)

        # If heuristics or mitre explicitly selected, activate flags
        if "heuristics" in mods: config["deep_mode"] = True
        if "mitre" in mods: config["mitre_mode"] = True

        if args.presentation is None:
            config["presentation"] = prompt_presentation(console)
        export_fmt = prompt_export_format(console)
        if export_fmt:
            config["format"] = export_fmt
            # In interactive mode, ask for report name
            from ui.menu import prompt_output_path
            config["output_base"] = prompt_output_path(console, export_fmt, os.path.splitext(os.path.basename(pcap_path))[0])
            config["output_explicit"] = True
        else:
            config["format"] = ""

    # ── CLI MODE ───────────────────────────────────────
    else:
        pcap_path = args.file
        if args.modules:
            mods = [m.strip() for m in args.modules.split(",")]
        else:
            # Default: read-only modules
            mods = ["ip_hosts", "protocols", "dns", "files", "os_fp", "tls", "creds", "layer2", "reputation"]
            if args.deep: mods.append("heuristics")
            if args.mitre: mods.append("mitre")

    try:
        total_bytes = os.path.getsize(pcap_path)
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                      BarColumn(), TextColumn("{task.fields[status]}"),
                      TimeElapsedColumn(), console=console,
                      disable=not console.is_terminal) as progress:
            read_task = progress.add_task(
                f"[cyan]Reading capture {os.path.basename(pcap_path)}",
                total=total_bytes or None, status="")

            def _cb(packets, done, total, elapsed):
                progress.update(
                    read_task, completed=min(done, total) if total else done,
                    status=modules.capture.format_eta(done, total, elapsed, packets))

            config["shared_capture"] = modules.capture.read_once(pcap_path, progress_cb=_cb)
            progress.update(read_task, completed=total_bytes,
                            description="[green]Capture read[/]",
                            status=f"{len(config['shared_capture'].packets)} packets")
        check = config["shared_capture"].verify()
        if not check["ok"]:
            console.print(f"  [bold yellow][!] Read cross-check: {check['bucketed']}/{check['packets']} packets classified[/]")
    except Exception as e:
        console.print(f"  [bold red][FAIL] Could not read the capture: {e}[/]")
        sys.exit(2)
    if not check_synthetic(pcap_path, config, console, treat_as_real=args.treat_as_real):
        sys.exit(0)

    console.print()
    console.print(SEPARATOR)

    # ── EXECUTION ──────────────────────────────────────
    start_time = time.perf_counter()

    findings, cap_info = run_analysis(pcap_path, mods, config, console)

    if not cap_info:
        console.print("  [bold red][FAIL] Analysis not performed: check the error above.[/]")
        sys.exit(2)

    # ── EXTRACTABLE FILES ──────────────────────────────
    try:
        files = modules.extractable.merge(
            modules.extractable.collect(config["shared_capture"].packets),
            modules.extractable.collect_tshark(
                pcap_path, config["shared_capture"].buckets))
    except Exception as e:
        files = []
        console.print(f"  [dim]Could not look for extractable files: {e}[/]")
    _simplified = normalize_presentation(
        config.get("presentation", "new")) == "simplified"
    if (files and not _simplified) or args.list_files:
        print_files(
            console,
            modules.extractable.format_list(files),
            "new" if args.list_files else config.get("presentation", "new"),
        )
    selection = args.extract_files
    if files and selection is None and not _simplified and \
            console.is_terminal and sys.stdin.isatty():
        from rich.prompt import Prompt
        answer = Prompt.ask("  Numbers to extract (e.g. 1,3 / all / Enter for none)",
                            console=console, default="")
        selection = answer.strip() or None
    if files and selection:
        try:
            indexes = modules.extractable.parse_selection(selection, len(files))
            written = modules.extractable.extract(files, indexes, args.extract_dir)
            for path in written:
                console.print(f"  [green]Extracted (not executed):[/] {path}")
        except ValueError as e:
            console.print(f"  [bold red][FAIL] {e}[/]")
    config["extractable_files"] = files

    # ── EXPORT ─────────────────────────────────────────
    # The full-data Markdown is generated by default even when no
    # trimmed report format was requested; --no-full-report opts out.
    if config.get("format") or config.get("full_report", True) or config.get("hyper_html"):
        console.print(SEPARATOR)
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                      TimeElapsedColumn(), console=console,
                      disable=not console.is_terminal) as progress:
            progress.add_task("[cyan]Generating report...", total=None)
            modules.report_builder.build_reports(findings, config, cap_info)

    elapsed_time = time.perf_counter() - start_time
    console.print(SEPARATOR)
    if config.get("hyper_html_path"):
        console.print(f"  [bold cyan][+] Hyper HTML (100%, repeats "
                      f"included):[/] {config['hyper_html_path']}")
    if config.get("full_report_path"):
        console.print(f"  [bold cyan][+] Full data Markdown (100%, repeats "
                      f"included):[/] {config['full_report_path']}")
    console.print(f"  [dim]Analysis completed in {elapsed_time:.1f} seconds.[/]")
    console.print()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        from rich import print as rprint
        rprint("\n\n  [bold yellow][!] Interrupted by user.[/]\n")
        sys.exit(0)
