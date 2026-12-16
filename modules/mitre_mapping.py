"""
modules/mitre_mapping.py — §3.12 MITRE ATT&CK Module.

Maps findings from all previous modules to MITRE ATT&CK
framework techniques using data/mitre_map.json.
This module does not generate new findings; it enriches existing ones.
"""

import os
import json
from typing import List

from rich.console import Console

from modules import Finding, aggregate_findings
from ui.theme import module_header, module_footer


MODULE_NUM  = 11
MODULE_NAME = "MITRE ATT&CK Mapping"
MODULE_ID   = "mitre"

_MITRE_MAP = {}

def _load_mitre_map():
    global _MITRE_MAP
    if _MITRE_MAP: return
    db_path = os.path.join(os.path.dirname(__file__), "..", "data", "mitre_map.json")
    try:
        with open(db_path, "r", encoding="utf-8") as f:
            _MITRE_MAP = json.load(f)
    except Exception:
        pass


def run(findings: List[Finding], config: dict, console: Console) -> None:
    """Enriches findings with MITRE ATT&CK information."""
    console.print(module_header(MODULE_NUM, MODULE_NAME))

    if not config.get("mitre_mode", False):
        console.print("  [dim]MITRE mapping disabled. Use --mitre to enable.[/]")
        console.print(module_footer())
        return

    _load_mitre_map()
    if not _MITRE_MAP:
        console.print("  [bold red][FAIL] Could not load data/mitre_map.json[/]")
        console.print(module_footer())
        return

    mapped_count = 0
    mapped_techniques = set()

    for f in findings:
        if f.pattern and f.pattern in _MITRE_MAP:
            t = _MITRE_MAP[f.pattern]
            f.mitre_id = t["id"]
            f.mitre_name = f"{t['id']} {t['name']}"
            mapped_count += 1
            mapped_techniques.add(f.mitre_name)

    if mapped_count > 0:
        console.print(f"  {mapped_count} finding(s) mapped to {len(mapped_techniques)} MITRE techniques:")
        console.print()
        for t in sorted(mapped_techniques):
            console.print(f"    [bold cyan]*[/] {t}")
        console.print()
        
        # One explanation per technique/protocol, with count and devices:
        # repeated identical findings are noise, not information.
        explanations = aggregate_findings(
            [f for f in findings if f.mitre_name and f.interpretation])
        if explanations:
            console.print("  [bold white]Attack Explanations & Context:[/]")
            console.print()
            for f in explanations:
                parts = [p.strip() for p in f.interpretation.split("|")]
                if len(parts) == 3:
                    attack_type, pattern_ev, legit_alt = parts
                    console.print(f"    [bold color(81)]* {f.mitre_name}[/] - [bold white]{attack_type}[/]"
                                  + (f" [dim](x{f.count})[/]" if f.count > 1 else ""))
                    console.print(f"      [dim]Evidence/Pattern:[/] {pattern_ev}")
                    if f.devices:
                        console.print(f"      [dim]Devices involved:[/] {f.devices}")
                    console.print(f"      [dim]Legitimate Context:[/] {legit_alt}")
                else:
                    console.print(f"    [bold color(81)]* {f.mitre_name}[/]: {f.interpretation}")
                console.print()
        if any(f.count > 10 for f in explanations):
            console.print("  [dim]Repeated findings were aggregated above "
                          "the threshold of 10; there is more in the "
                          "full-data Markdown (100%, repeats included).[/]")
            console.print()
    else:
        console.print("  [dim]No findings with patterns mappable to MITRE in this capture.[/]")
        console.print()

    console.print(module_footer())
