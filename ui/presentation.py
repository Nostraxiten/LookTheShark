"""
ui/presentation.py — How the analysis is presented on screen.

Three presentations, chosen before the scan:

- "new" (default, super tech): everything, full technical detail,
  segmented into numbered parts (verdict, devices to watch, story,
  hunt, coverage, modules, findings, files) so each order of data
  can be found without reading the whole flood.
- "legacy": the old separated-sections layout, ordered with less
  noise. Every part gets its own block between ==== rules, so each
  section can be found and read on its own.
- "simplified": for a user/teacher. This version gives few,
  simplified data: spoofing yes/no, names with IP and MAC, passwords
  in plain sight, and every domain each device goes to. Nothing
  else on screen.

Simplified is only the screen: the full scan still runs as in
super tech, and the full-data Markdown keeps 100% of the data in
every mode, saved to its numbered report file, never printed.
On narrow terminals (Termux) lines are wrapped short instead of
being cut by the screen; long tokens such as flags or hashes are
never broken.
"""

import re
import textwrap
from rich import box
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

PRESENTATIONS = ("new", "legacy", "simplified")

# Story headings, in the order the story engine emits them.
STORY_HEADINGS = (
    "SIMPLIFIED",
    "SUMMARY - DEVICES TO WATCH",
    "CAPTURE STORY",
    "EMAILS READ IN CLEARTEXT",
    "ANOMALOUS TEXT IN UNEXPECTED PLACES",
    "FLAG CANDIDATES",
    "COVERT CHANNEL HUNT",
    "DECRYPTED TRAFFIC & PAYLOADS",
    "PROTOCOL COVERAGE",
    "PRESENT BUT NOT TRANSLATED BY THE STORY ENGINE",
)

_RULE = "=" * 64
_CLOSE = "-" * 64

# Every heading belongs to one numbered part. The three modes show
# the same orders of data; only the amount of detail changes.
PART_OF = {
    "SIMPLIFIED": (1, "VERDICT IN PLAIN WORDS"),
    "SUMMARY - DEVICES TO WATCH": (2, "DEVICES TO WATCH"),
    "CAPTURE STORY": (3, "THE STORY, DEVICE BY DEVICE"),
    "EMAILS READ IN CLEARTEXT": (3, "THE STORY, DEVICE BY DEVICE"),
    "ANOMALOUS TEXT IN UNEXPECTED PLACES": (4, "THE HUNT"),
    "FLAG CANDIDATES": (4, "THE HUNT"),
    "COVERT CHANNEL HUNT": (4, "THE HUNT"),
    "DECRYPTED TRAFFIC & PAYLOADS": (4, "THE HUNT"),
    "PROTOCOL COVERAGE": (5, "COVERAGE: WHAT WAS READ, WHAT WAS NOT"),
    "PRESENT BUT NOT TRANSLATED BY THE STORY ENGINE":
        (5, "COVERAGE: WHAT WAS READ, WHAT WAS NOT"),
}
TOTAL_PARTS = 8  # + modules (6), findings (7), extractable files (8)


def part_banner(number, title):
    return ["", _RULE, f"  PART {number}/{TOTAL_PARTS} - {title}",
            _RULE, ""]


def normalize_presentation(value):
    """'new'/'legacy'/'simplified' (also accepts simple/normal/expert aliases)."""
    value = str(value or "").strip().lower()
    aliases = {
        "simple": "simplified",
        "simplified": "simplified",
        "normal": "legacy",
        "legacy": "legacy",
        "expert": "new",
        "super": "new",
        "supertech": "new",
        "new": "new",
    }
    return aliases.get(value, "new")


def wrap_lines(text, width):
    """Wrap text to `width` columns, preserving indentation.

    Long unbreakable tokens (flags, hashes, URLs) stay whole on
    their own line rather than being split mid-token.
    """
    if not width or width >= 120:
        return text.splitlines()
    width = max(32, width)
    out = []
    for line in text.splitlines():
        if len(line) <= width:
            out.append(line)
            continue
        indent = line[:len(line) - len(line.lstrip())]
        out.extend(textwrap.wrap(
            line, width=width, initial_indent="",
            subsequent_indent=indent + "  ",
            break_long_words=False, break_on_hyphens=False) or [""])
    return out


def split_story_sections(story_text):
    """[(heading, body_lines)] splitting the story on its headings.

    Text before the first known heading keeps heading '' so nothing
    is ever dropped by the split.
    """
    sections = []
    heading, body = "", []
    known = set(STORY_HEADINGS)
    for line in story_text.splitlines():
        if line.strip() in known:
            sections.append((heading, body))
            heading, body = line.strip(), []
        else:
            body.append(line)
    sections.append((heading, body))
    return [(h, b) for h, b in sections if h or any(x.strip() for x in b)]


def section_block(title, body_lines):
    """One legacy section: ==== rule, title, ==== rule, body, ----."""
    lines = [_RULE, f"  {title}", _RULE]
    lines.extend(body_lines)
    while lines and not lines[-1].strip():
        lines.pop()
    lines.append(_CLOSE)
    lines.append("")
    return lines


def _number_simplified(lines):
    """Number the simplified subsections 1-6, in reading order."""
    order = ("Spoofing:", "Attacks on the network:", "Devices:",
             "Users and passwords in plain sight:",
             "Files sent in plain sight:", "Where each device goes:")
    out, number = [], 0
    for line in lines:
        stripped = line.strip()
        if any(stripped.startswith(head) for head in order):
            number += 1
            indent = line[:len(line) - len(line.lstrip())]
            line = f"{indent}{number}. {stripped}"
        out.append(line)
    return out


def render_story(story_text, presentation="new", width=None):
    """Story text as display lines in the chosen presentation.

    New and legacy both segment the story into numbered parts;
    legacy additionally boxes every section between ==== rules.
    Simplified numbers its six subsections and shows nothing else.
    """
    presentation = normalize_presentation(presentation)
    sections = split_story_sections(story_text)
    if presentation == "simplified":
        lines = []
        for heading, body in sections:
            if heading == "SIMPLIFIED":
                lines = [heading] + _number_simplified(body)
                break
        text = "\n".join(lines).strip() + "\n"
    elif presentation == "legacy":
        lines, seen_parts = [], set()
        for heading, body in sections:
            if not heading:
                lines.extend(body)
                continue
            part, title = PART_OF.get(heading, (5, "COVERAGE"))
            if part > 4 and 4 not in seen_parts and seen_parts:
                # The hunt always appears, even empty: a jump from
                # part 3 to part 5 reads like something was hidden.
                seen_parts.add(4)
                lines.extend(part_banner(4, "THE HUNT"))
                lines.append("  No anomalous text, flag candidates or "
                             "covert-channel shapes were found.")
                lines.append("")
            if part not in seen_parts:
                seen_parts.add(part)
                lines.extend(part_banner(part, title))
            lines.extend(section_block(heading, body))
        text = "\n".join(lines)
    else:
        lines, seen_parts = [], set()
        for heading, body in sections:
            if not heading:
                lines.extend(body)
                continue
            part, title = PART_OF.get(heading, (5, "COVERAGE"))
            if part > 4 and 4 not in seen_parts and seen_parts:
                # The hunt always appears, even empty: a jump from
                # part 3 to part 5 reads like something was hidden.
                seen_parts.add(4)
                lines.extend(part_banner(4, "THE HUNT"))
                lines.append("  No anomalous text, flag candidates or "
                             "covert-channel shapes were found.")
                lines.append("")
            if part not in seen_parts:
                seen_parts.add(part)
                lines.extend(part_banner(part, title))
            lines.append(f"  [{part}] {heading}")
            lines.extend(body)
        text = "\n".join(lines)
    return wrap_lines(text, width)


def render_findings(findings, presentation="new", width=None):
    """Aggregated findings as display lines (legacy section / new list).

    Legacy wraps them in their own separated FINDINGS section.
    Simplified shows none: few, simplified data only.
    """
    if normalize_presentation(presentation) == "simplified":
        return []
    body = []
    if not findings:
        body.append("  No findings.")
    for f in findings:
        count = f" (x{f.count})" if getattr(f, "count", 1) > 1 else ""
        body.append(f"  [{f.severity.upper()}] {f.title}{count}")
        if f.description:
            body.append(f"      {f.description}")
        if f.evidence:
            body.append(f"      Evidence: {f.evidence}")
        if getattr(f, "mitre_name", ""):
            body.append(f"      MITRE: {f.mitre_name}")
        if getattr(f, "interpretation", ""):
            parts = [p.strip() for p in f.interpretation.split("|")]
            if len(parts) == 3:
                body.append(f"      Legitimate / FP context: {parts[2]}")
        if getattr(f, "recommendation", ""):
            body.append(f"      Next step: {f.recommendation}")
    if normalize_presentation(presentation) == "legacy":
        lines = part_banner(7, "FINDINGS") + section_block("FINDINGS", body)
    else:
        lines = part_banner(7, "FINDINGS") + ["  [7] FINDINGS"] + body + [""]
    return wrap_lines("\n".join(lines), width)


def render_files(files_text, presentation="new", width=None):
    """Extractable-files list; legacy gives it its own section.
    Simplified shows none unless explicitly requested elsewhere."""
    if normalize_presentation(presentation) == "simplified":
        return []
    if normalize_presentation(presentation) == "legacy":
        lines = part_banner(8, "EXTRACTABLE FILES") + section_block(
            "EXTRACTABLE FILES", files_text.splitlines())
    else:
        lines = part_banner(8, "EXTRACTABLE FILES") + \
            files_text.splitlines()
    return wrap_lines("\n".join(lines), width)


def display_width(console):
    """Wrap width for this console: short lines on narrow screens,
    untouched output when piped to a file."""
    if console is None or not getattr(console, "is_terminal", False):
        return None
    width = getattr(console, "width", 0) or 0
    return width - 2 if 0 < width < 100 else None


# ── Rich terminal rendering per presentation mode ────────────────────

_SEP_LINE_RE = re.compile(r"^\s*[-+]+\s*$")
_TS_RE = re.compile(r"\[\d{2}:\d{2}:\d{2} UTC\]")
_FLAG_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,30}\{[A-Za-z0-9_.\-!]{3,120}\}")


def _style_line(line: str) -> Text:
    """Build a Rich Text object with safe highlighting (never parses markup)."""
    t = Text(line)
    low = line.lower()
    if "[DANGEROUS]" in line or "[CRITICAL]" in line or "spoofing: yes" in low:
        t.stylize("bold bright_red")
        return t
    if "[HIGH]" in line:
        t.stylize("bold color(208)")
        return t
    if "[SUSPICIOUS]" in line or "[MEDIUM]" in line:
        t.stylize("bold yellow")
        return t
    if "[NORMAL]" in line or "[LOW]" in line:
        t.stylize("green")
    elif "spoofing: no" in low:
        t.stylize("bold bright_green")
    elif line.strip().startswith(("1. ", "2. ", "3. ", "4. ", "5. ", "6. ")):
        t.stylize("bold cyan")
    elif line.strip().startswith(("real flag:", "possible lab flags:")):
        t.stylize("bold bright_green")
    elif line.strip().startswith("Evidence:"):
        t.stylize("dim cyan")
    elif line.strip().startswith("[") and "]" in line[:8]:
        t.stylize("bold white")

    for m in _TS_RE.finditer(line):
        t.stylize("dim cyan", m.start(), m.end())
    for m in _FLAG_RE.finditer(line):
        t.stylize("bold bright_green", m.start(), m.end())
    return t


def _split_tables_and_text(lines):
    """Yield ('text', [lines]) or ('table', (headers, rows)) blocks."""
    i = 0
    buf = []
    n = len(lines)
    while i < n:
        if (
            i + 1 < n
            and "|" in lines[i]
            and _SEP_LINE_RE.match(lines[i + 1])
            and "+" in lines[i + 1]
        ):
            if buf:
                yield ("text", buf)
                buf = []
            headers = [c.strip() for c in lines[i].split("|")]
            i += 2
            rows = []
            while i < n and "|" in lines[i] and lines[i].strip():
                cols = [c.strip() for c in lines[i].split("|")]
                while len(cols) < len(headers):
                    cols.append("")
                rows.append(cols[:len(headers)])
                i += 1
            yield ("table", (headers, rows))
            continue
        buf.append(lines[i])
        i += 1
    if buf:
        yield ("text", buf)


def _build_rich_table(headers, rows, title=None):
    tbl = Table(
        title=title,
        box=box.ROUNDED,
        border_style="color(240)",
        header_style="bold color(81)",
        show_lines=False,
        expand=False,
        padding=(0, 1),
    )
    for h in headers:
        tbl.add_column(h, overflow="fold")
    for row in rows:
        styled_cells = [_style_line(c) for c in row]
        tbl.add_row(*styled_cells)
    return tbl


def _render_blocks_to_console(console, lines, printer=None):
    out = printer or console.print
    for kind, payload in _split_tables_and_text(lines):
        if kind == "table":
            headers, rows = payload
            out(_build_rich_table(headers, rows))
        else:
            for ln in payload:
                if not ln.strip():
                    out("")
                else:
                    out(_style_line("  " + ln.lstrip() if not ln.startswith("  ") else ln))


def print_story(console, story_text: str, presentation: str = "new", printer=None):
    """Render the story to Rich Console tailored to simple / normal / expert mode."""
    mode = normalize_presentation(presentation)
    width = display_width(console)
    sections = split_story_sections(story_text)
    out = printer or console.print

    if mode == "simplified":
        body = []
        for heading, sec_lines in sections:
            if heading == "SIMPLIFIED":
                body = _number_simplified(sec_lines)
                break
        out("")
        out(Panel(
            Text("SIMPLIFIED VIEW — Plain-language network summary (full data saved to report)", style="bold cyan"),
            box=box.ROUNDED,
            border_style="cyan",
            padding=(0, 1),
        ))
        wrapped = wrap_lines("\n".join(body), width)
        _render_blocks_to_console(console, wrapped, printer=out)
        out("")
        return

    if mode == "legacy":
        seen_parts = set()
        for heading, body in sections:
            if not heading:
                _render_blocks_to_console(console, wrap_lines("\n".join(body), width), printer=out)
                continue
            part, title = PART_OF.get(heading, (5, "COVERAGE"))
            if part > 4 and 4 not in seen_parts and seen_parts:
                seen_parts.add(4)
                out("")
                out(Rule(f"PART 4/{TOTAL_PARTS} — THE HUNT", style="yellow"))
                out("  [dim]No anomalous text, flag candidates or covert-channel shapes were found.[/]")
            if part not in seen_parts:
                seen_parts.add(part)
                out("")
                out(Rule(f"PART {part}/{TOTAL_PARTS} — {title}", style="cyan"))
            border = "yellow" if part == 4 else ("red" if heading == "SUMMARY - DEVICES TO WATCH" else "color(240)")
            out(Panel(
                Text(heading, style="bold white"),
                box=box.HEAVY_EDGE,
                border_style=border,
                padding=(0, 1),
            ))
            _render_blocks_to_console(console, wrap_lines("\n".join(body), width), printer=out)
        return

    # mode == "new" (Expert / Super tech)
    seen_parts = set()
    for heading, body in sections:
        if not heading:
            _render_blocks_to_console(console, wrap_lines("\n".join(body), width), printer=out)
            continue
        part, title = PART_OF.get(heading, (5, "COVERAGE"))
        if part > 4 and 4 not in seen_parts and seen_parts:
            seen_parts.add(4)
            out("")
            out(Rule(f"PART 4/{TOTAL_PARTS} — THE HUNT", style="bold yellow"))
            out("  [dim]No anomalous text, flag candidates or covert-channel shapes were found.[/]")
        if part not in seen_parts:
            seen_parts.add(part)
            out("")
            out(Rule(f"PART {part}/{TOTAL_PARTS} — {title}", style="bold cyan"))
        out(Text(f"  [{part}] {heading}", style="bold color(81)"))
        _render_blocks_to_console(console, wrap_lines("\n".join(body), width), printer=out)


def print_findings(console, findings, presentation: str = "new", printer=None):
    """Render aggregated findings cleanly for normal (legacy) or expert (new) mode."""
    mode = normalize_presentation(presentation)
    if mode == "simplified":
        return
    out = printer or console.print
    console.print()
    console.print(Rule(f"PART 7/{TOTAL_PARTS} — FINDINGS", style="bold cyan"))
    if not findings:
        out("  [dim]No findings.[/]")
        return

    if mode == "new":
        tbl = Table(
            box=box.ROUNDED,
            border_style="color(240)",
            header_style="bold color(81)",
            show_lines=True,
            padding=(0, 1),
        )
        tbl.add_column("Sev", style="bold", width=10)
        tbl.add_column("Cnt", justify="right", width=5)
        tbl.add_column("Finding", overflow="fold")
        tbl.add_column("Evidence / MITRE", overflow="fold")
        sev_colors = {
            "critical": "bold bright_red",
            "high": "bold color(208)",
            "medium": "bold yellow",
            "low": "bold bright_green",
            "info": "dim cyan",
        }
        for f in findings:
            sev = f.severity.lower()
            cnt = f"x{getattr(f, 'count', 1)}"
            title_blk = Text(f.title, style="bold white")
            if f.description:
                title_blk.append(f"\n{f.description}", style="dim")
            ev_parts = []
            if f.evidence:
                ev_parts.append(f.evidence)
            if getattr(f, "mitre_name", ""):
                ev_parts.append(f"MITRE: {f.mitre_name}")
            if getattr(f, "recommendation", ""):
                ev_parts.append(f"Next: {f.recommendation}")
            tbl.add_row(
                Text(f.severity.upper(), style=sev_colors.get(sev, "white")),
                cnt,
                title_blk,
                Text("\n".join(ev_parts) or "-", style="cyan"),
            )
        out(tbl)
        return

    # mode == "legacy"
    for line in render_findings(findings, mode, display_width(console)):
        if line.strip() in (_RULE, _CLOSE) or "PART 7/" in line:
            continue
        out(_style_line(line) if line.strip() else "")


def print_files(console, files_text: str, presentation: str = "new"):
    """Render extractable files cleanly for normal (legacy) or expert (new) mode."""
    mode = normalize_presentation(presentation)
    if mode == "simplified":
        return
    console.print()
    console.print(Rule(f"PART 8/{TOTAL_PARTS} — EXTRACTABLE FILES", style="bold cyan"))
    for line in wrap_lines(files_text, display_width(console)):
        console.print(_style_line("  " + line) if line.strip() else "")
