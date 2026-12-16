"""
ui/presentation.py — How the analysis is presented on screen.

Three presentations, chosen before the scan:

- "new" (default, super tech): everything, full technical detail:
  simplified summary, blacklist, capture story device by device,
  coverage and the rest, as one flowing report.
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


def render_story(story_text, presentation="new", width=None):
    """Story text as display lines in the chosen presentation."""
    presentation = normalize_presentation(presentation)
    if presentation == "simplified":
        lines = []
        for heading, body in split_story_sections(story_text):
            if heading == "SIMPLIFIED":
                lines = [heading] + body
                break
        text = "\n".join(lines).strip() + "\n"
    elif presentation == "legacy":
        lines = []
        for heading, body in split_story_sections(story_text):
            if not heading:
                lines.extend(body)
                continue
            lines.extend(section_block(heading, body))
        text = "\n".join(lines)
    else:
        text = story_text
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
    if normalize_presentation(presentation) == "legacy":
        lines = section_block("FINDINGS", body)
    else:
        lines = ["FINDINGS"] + body + [""]
    return wrap_lines("\n".join(lines), width)


def render_files(files_text, presentation="new", width=None):
    """Extractable-files list; legacy gives it its own section.
    Simplified shows none unless explicitly requested elsewhere."""
    if normalize_presentation(presentation) == "simplified":
        return []
    if normalize_presentation(presentation) == "legacy":
        lines = section_block("EXTRACTABLE FILES",
                              files_text.splitlines())
    else:
        lines = files_text.splitlines()
    return wrap_lines("\n".join(lines), width)


def display_width(console):
    """Wrap width for this console: short lines on narrow screens,
    untouched output when piped to a file."""
    if console is None or not getattr(console, "is_terminal", False):
        return None
    width = getattr(console, "width", 0) or 0
    return width - 2 if 0 < width < 100 else None
