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

import textwrap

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
    "PROTOCOL COVERAGE": (5, "COVERAGE: WHAT WAS READ, WHAT WAS NOT"),
    "PRESENT BUT NOT TRANSLATED BY THE STORY ENGINE":
        (5, "COVERAGE: WHAT WAS READ, WHAT WAS NOT"),
}
TOTAL_PARTS = 8  # + modules (6), findings (7), extractable files (8)


def part_banner(number, title):
    return ["", _RULE, f"  PART {number}/{TOTAL_PARTS} - {title}",
            _RULE, ""]


def normalize_presentation(value):
    """'new'/'legacy'/'simplified'; anything else means 'new'."""
    value = str(value or "").strip().lower()
    return value if value in PRESENTATIONS else "new"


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
