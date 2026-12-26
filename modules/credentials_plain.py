"""
modules/credentials_plain.py — Cleartext Credentials & Sensitive Data Module.

Detects passwords, usernames, authentication tokens, and exposed email addresses
transmitted in plain text over HTTP (Basic Auth, POST forms), FTP, Telnet, POP3, IMAP, and SMTP.
"""

import base64
import json
import re
import urllib.parse
from collections import defaultdict
from typing import List, Tuple, Dict, Any

from rich.console import Console
from rich.table import Table
from rich import box

from modules import Finding, aggregate_findings, Confidence, safe_get_attr
from ui.theme import module_header, module_footer, severity_style


MODULE_NUM  = 7
MODULE_NAME = "Cleartext Credentials & Sensitive Data"
MODULE_ID   = "creds"

# Case-insensitive field names that indicate a credential field in form data
_CRED_FIELDS = re.compile(
    r"\b(password|passwd|pwd|pass|login|user|username|email|correo|contrasena|clave)\s*=",
    re.IGNORECASE,
)

# Email address extraction regex
_EMAIL_REGEX = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,7}\b",
    re.IGNORECASE,
)

# File and resource extensions to filter out from email false positives
_EMAIL_EXCLUDE_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".css", ".js", ".woff", ".woff2", ".ttf", ".eot", ".zip", ".tar", ".gz"
)


def _decode_hex_payload(hex_str: str) -> str:
    """Decode a pyshark colon-separated hex payload string to UTF-8 text."""
    try:
        raw = bytes.fromhex(hex_str.replace(":", "").replace(" ", ""))
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return ""


def _extract_emails_from_text(text: str) -> List[str]:
    """Extract valid email addresses from text, avoiding common false positives."""
    if not text:
        return []
    matches = _EMAIL_REGEX.findall(text)
    valid_emails = []
    for m in matches:
        m_lower = m.lower()
        if any(m_lower.endswith(ext) for ext in _EMAIL_EXCLUDE_EXTS):
            continue
        if m_lower.startswith(("http:", "https:", "ftp:")):
            continue
        if m not in valid_emails:
            valid_emails.append(m)
    return valid_emails


def _extract_http_form_fields(pkt) -> str:
    """Return URL-decoded form body text from an HTTP packet, or empty string."""
    text_parts = []

    # Path 1: decode the hex payload from http.file_data
    if hasattr(pkt, "http"):
        if hasattr(pkt.http, "file_data"):
            try:
                hex_raw = str(pkt.http.file_data)
                decoded = _decode_hex_payload(hex_raw)
                if decoded:
                    text_parts.append(decoded)
            except Exception:
                pass

        if hasattr(pkt.http, "request_uri_query"):
            try:
                text_parts.append(str(pkt.http.request_uri_query))
            except Exception:
                pass

    # Path 2: urlencoded-form layer
    if hasattr(pkt, "urlencoded-form"):
        try:
            text_parts.append(str(getattr(pkt, "urlencoded-form")))
        except Exception:
            pass

    return " ".join(text_parts)


def _parse_credentials_from_text(text: str) -> Dict[str, Any]:
    """Parse username, password, and email fields from URL-encoded strings, JSON, or key-value pairs."""
    result: Dict[str, Any] = {"user": "", "pass": "", "emails": [], "all_fields": {}}
    if not text:
        return result

    result["emails"] = _extract_emails_from_text(text)

    # 1. Try parsing as JSON
    stripped = text.strip()
    if (stripped.startswith("{") and stripped.endswith("}")) or (stripped.startswith("[") and stripped.endswith("]")):
        try:
            data = json.loads(stripped)
            if isinstance(data, dict):
                for k, v in data.items():
                    k_str = str(k).strip()
                    v_str = str(v).strip()
                    result["all_fields"][k_str] = v_str
                    k_lower = k_str.lower()
                    if any(u in k_lower for u in ("user", "login", "account", "usuario", "usr")) and not result["user"]:
                        result["user"] = v_str
                    elif any(p in k_lower for p in ("password", "passwd", "pwd", "pass", "clave", "contrasena", "secret")) and not result["pass"]:
                        result["pass"] = v_str
                    elif any(e in k_lower for e in ("email", "mail", "correo")):
                        if not result["user"]:
                            result["user"] = v_str
        except Exception:
            pass

    # 2. Try parsing URL-encoded query pairs
    chunks = re.split(r'[&\r\n;]', text)
    for chunk in chunks:
        chunk = chunk.strip()
        if not chunk:
            continue
        if "=" in chunk:
            k, _, v = chunk.partition("=")
            k_clean = urllib.parse.unquote_plus(k.strip())
            v_clean = urllib.parse.unquote_plus(v.strip())
        elif ":" in chunk and not chunk.startswith(("http:", "https:")):
            k, _, v = chunk.partition(":")
            k_clean = k.strip()
            v_clean = v.strip()
        else:
            continue

        if not k_clean:
            continue

        result["all_fields"][k_clean] = v_clean
        k_lower = k_clean.lower()

        # Password matching
        if any(p == k_lower or k_lower.startswith(p) or k_lower.endswith(p) for p in ("password", "passwd", "pwd", "pass", "clave", "contrasena", "secret")):
            if not result["pass"] and v_clean:
                result["pass"] = v_clean
        # User matching
        elif any(u == k_lower or k_lower.startswith(u) or k_lower.endswith(u) for u in ("username", "user", "login", "usr", "usuario", "account", "uname")):
            if not result["user"] and v_clean:
                result["user"] = v_clean
        # Email matching
        elif any(e == k_lower or "email" in k_lower or "correo" in k_lower for e in ("email", "mail")):
            if not result["user"] and v_clean:
                result["user"] = v_clean
            if v_clean not in result["emails"] and _extract_emails_from_text(v_clean):
                result["emails"].append(v_clean)

    # Fallback: if username is empty but email was captured, use email
    if not result["user"] and result["emails"]:
        result["user"] = result["emails"][0]

    return result



_USER_TERMS = ("username", "usuario", "account", "cuenta", "login",
               "correo", "email", "user", "usr")
_SECRET_TERMS = ("contraseña", "contrasena", "password", "passwd",
                 "api_key", "apikey", "secret", "token", "clave",
                 "pass", "pwd")
_PLACEHOLDERS = {
    "", "null", "none", "nil", "undefined", "true", "false", "x", "xx",
    "xxx", "xxxx", "****", "********", "password", "passwd", "pass",
    "pwd", "secret", "token", "user", "username", "usuario", "admin1234",
    "changeme", "change-me", "example", "ejemplo", "placeholder",
    "your_password", "your-password", "tu_clave", "reset", "expired",
    "required", "invalid", "incorrect", "failed", "failure", "error",
    "guide", "policy", "field", "input", "form", "page", "recovery",
    "<password>", "<pass>", "<secret>", "<token>", "[password]",
    "{password}", "${password}", "%password%",
}
# admin1234 is a real-looking value in some labs; do not placeholder it.
_PLACEHOLDERS.discard("admin1234")

def _term_pattern(terms):
    alt = "|".join(re.escape(t) for t in terms)
    return re.compile(
        r"(?<![A-Za-z0-9_])['\"]?(?P<key>" + alt + r")['\"]?"
        r"\s*(?:[:=]\s*|\s+)"
        r"(?:\"(?P<dq>[^\"\r\n]{1,256})\"|'(?P<sq>[^'\r\n]{1,256})'|"
        r"(?P<bare>[^\s&;,\]}<>\"']{1,256}))",
        re.IGNORECASE)

_USER_RE = _term_pattern(_USER_TERMS)
_SECRET_RE = _term_pattern(_SECRET_TERMS)
_PREFILTER = _USER_TERMS + _SECRET_TERMS

def _clean_value(value):
    value = urllib.parse.unquote_plus((value or "").strip())
    value = value.strip(" \t\r\n\"'`")
    # Sentence punctuation glued to a bare token is not part of the value,
    # but internal punctuation (cleartext-token-123) is kept.
    value = value.rstrip(").,;:!?")
    return value

def _valid_value(value, *, secret=False):
    if not value or len(value) > 256:
        return False
    low = value.lower()
    if low in _PLACEHOLDERS:
        return False
    if set(value) <= {"*", "x", "X", ".", "-"}:
        return False
    if value.startswith(("<", "{", "$", "%")) and value.endswith((">", "}", "%")):
        return False
    if secret and len(value) < 3:
        return False
    # "password= token=***": the next field is not this field's value.
    if re.search(r"(?<![A-Za-z0-9_])(?:" +
                 "|".join(re.escape(t) for t in _PREFILTER) +
                 r")\s*[:=]", low):
        return False
    # Reject binary / control soup.
    bad = sum(1 for c in value if ord(c) < 32 or ord(c) == 127 or c == "\ufffd")
    return bad == 0

def parse_generic_credentials(text):
    """Extract (user, secret) pairs from plain text, any order/format.

    Supports key=value, key: value, key value (USER x / PASS y), JSON
    and URL query strings. A secret term is required; the nearest user
    term in the same text is paired with it when present.
    """
    if not text:
        return []
    if "\x00" in text:
        return []
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    if printable / max(1, len(text)) < 0.85:
        return []
    low = text.lower()
    if not any(term in low for term in _SECRET_TERMS):
        return []
    users = []
    for m in _USER_RE.finditer(text):
        value = _clean_value(m.group("dq") or m.group("sq") or m.group("bare"))
        if _valid_value(value):
            users.append((m.start(), value))
    out = []
    seen = set()
    for m in _SECRET_RE.finditer(text):
        value = _clean_value(m.group("dq") or m.group("sq") or m.group("bare"))
        if not _valid_value(value, secret=True):
            continue
        user = ""
        if users:
            user = min(users, key=lambda u: abs(u[0] - m.start()))[1]
        if (user, value) not in seen:
            seen.add((user, value))
            out.append({"user": user, "pass": value})
    return out

def _payload_text(hex_str):
    """Hex payload -> text, or '' when it is not plausible plain text."""
    if not hex_str:
        return ""
    try:
        raw = bytes.fromhex(hex_str.replace(":", "").replace(" ", ""))
    except Exception:
        return ""
    if not raw or b"\x00" in raw:
        return ""
    text = raw.decode("utf-8", errors="replace")
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    if printable / max(1, len(text)) < 0.85:
        return ""
    return text

def scan_cleartext_data(packets) -> Tuple[List[Finding], List[Dict[str, str]], List[Dict[str, str]]]:
    """Scans packets for unencrypted credentials and emails.

    Returns:
        (findings, cred_records, email_records)
    """
    findings: List[Finding] = []
    cred_records: List[Dict[str, str]] = []
    email_records: List[Dict[str, str]] = []

    seen_creds = set()
    seen_emails = set()

    # Per-stream Telnet state: stream_key -> list of (direction, data)
    telnet_streams = defaultdict(list)

    # State tracking for protocols with multi-packet auth (FTP, POP3)
    ftp_sessions = defaultdict(dict)
    pop_sessions = defaultdict(dict)
    generic_candidates = []

    for pkt in packets:
        src = safe_get_attr(pkt, "ip", "src")
        dst = safe_get_attr(pkt, "ip", "dst")
        if not src or not dst:
            continue

        # ── 1. HTTP Basic Auth ─────────────────────────────
        if hasattr(pkt, "http"):
            auth = safe_get_attr(pkt, "http", "authorization")
            if auth and auth.startswith("Basic "):
                b64 = auth.split(" ")[1]
                try:
                    decoded = base64.b64decode(b64).decode("utf-8", errors="replace")
                except Exception:
                    decoded = ""

                if decoded:
                    if ":" in decoded:
                        u, p = decoded.split(":", 1)
                    else:
                        u, p = decoded, "<no password>"

                    key = (src, dst, "http_basic", u, p)
                    if key not in seen_creds:
                        seen_creds.add(key)
                        cred_records.append({
                            "proto": "HTTP Basic Auth",
                            "src": src,
                            "dst": dst,
                            "user": u,
                            "pass": p
                        })
                        for em in _extract_emails_from_text(u):
                            if (em, src, dst) not in seen_emails:
                                seen_emails.add((em, src, dst))
                                email_records.append({
                                    "email": em, "proto": "HTTP Basic Auth", "src": src, "dst": dst
                                })

                        findings.append(Finding(
                            title="Cleartext credentials (HTTP Basic Auth)",
                            description=f"Captured unencrypted HTTP Basic Auth credentials — User: {u} | Password: {p}",
                            severity="critical",
                            confidence=Confidence.HIGH,
                            module=MODULE_ID,
                            evidence=f"{src} -> {dst} (HTTP)",
                            pattern="cleartext_creds",
                            interpretation=(
                                "Unencrypted Authentication Transmission / Credential Exposure | "
                                "Base64 encoded authentication header sent over cleartext HTTP | "
                                "Legacy internal services, local intranet testing, or misconfigured reverse proxy not enforcing HTTPS redirect"
                            )
                        ))

            # ── 2. HTTP POST form credentials ───────────────
            form_text = _extract_http_form_fields(pkt)
            if form_text and _CRED_FIELDS.search(form_text):
                parsed = _parse_credentials_from_text(form_text)
                u = parsed["user"] or "<not specified>"
                p = parsed["pass"] or "<not specified>"

                for em in parsed["emails"]:
                    if (em, src, dst) not in seen_emails:
                        seen_emails.add((em, src, dst))
                        email_records.append({
                            "email": em, "proto": "HTTP POST", "src": src, "dst": dst
                        })

                key = (src, dst, "http_post", u, p)
                if key not in seen_creds:
                    seen_creds.add(key)
                    cred_records.append({
                        "proto": "HTTP POST",
                        "src": src,
                        "dst": dst,
                        "user": u,
                        "pass": p
                    })
                    findings.append(Finding(
                        title="Cleartext credentials (HTTP POST)",
                        description=(
                            f"Detected unencrypted HTTP form submission — "
                            f"User: {u} | Password: {p}"
                        ),
                        severity="high" if (u != "<not specified>" or p != "<not specified>") else "medium",
                        confidence=Confidence.HIGH if p != "<not specified>" else Confidence.MEDIUM,
                        module=MODULE_ID,
                        evidence=f"{src} -> {dst} (HTTP POST)",
                        pattern="cleartext_creds",
                        interpretation=(
                            "Unencrypted Form Authentication / Credential Exposure | "
                            "Form submission payload containing plaintext password fields over unencrypted HTTP | "
                            "Local management consoles, embedded router portals, or development test fixtures"
                        )
                    ))

            # Check HTTP request headers / URIs for exposed emails
            uri = safe_get_attr(pkt, "http", "request_full_uri") or safe_get_attr(pkt, "http", "request_uri")
            if uri:
                for em in _extract_emails_from_text(uri):
                    if (em, src, dst) not in seen_emails:
                        seen_emails.add((em, src, dst))
                        email_records.append({"email": em, "proto": "HTTP URI", "src": src, "dst": dst})

        # ── 3. FTP USER/PASS ───────────────────────────────
        if hasattr(pkt, "ftp"):
            req_cmd = safe_get_attr(pkt, "ftp", "request_command")
            req_arg = safe_get_attr(pkt, "ftp", "request_arg")
            session_key = (src, dst)

            if req_cmd == "USER":
                ftp_sessions[session_key]["user"] = req_arg
                for em in _extract_emails_from_text(req_arg):
                    if (em, src, dst) not in seen_emails:
                        seen_emails.add((em, src, dst))
                        email_records.append({"email": em, "proto": "FTP", "src": src, "dst": dst})
            elif req_cmd == "PASS":
                ftp_sessions[session_key]["pass"] = req_arg
                u = ftp_sessions[session_key].get("user") or "<unknown>"
                p = req_arg
                key = (src, dst, "ftp_cred", u, p)
                if key not in seen_creds:
                    seen_creds.add(key)
                    cred_records.append({
                        "proto": "FTP",
                        "src": src,
                        "dst": dst,
                        "user": u,
                        "pass": p
                    })
                    findings.append(Finding(
                        title="FTP credential intercepted (USER/PASS)",
                        description=f"FTP credentials captured in cleartext — User: {u} | Password: {p}",
                        severity="critical",
                        confidence=Confidence.HIGH,
                        module=MODULE_ID,
                        evidence=f"{src} -> {dst} (FTP)",
                        pattern="cleartext_creds",
                        interpretation=(
                            "Cleartext Credential Transmission (FTP) | "
                            "Plaintext USER/PASS commands sent across unencrypted File Transfer Protocol | "
                            "Legacy network appliances, automated batch file transfer scripts, or lab environments"
                        )
                    ))

        # ── 4. POP3 USER/PASS ──────────────────────────────
        if hasattr(pkt, "pop"):
            req_cmd = safe_get_attr(pkt, "pop", "request_command")
            req_arg = safe_get_attr(pkt, "pop", "request_arg") or safe_get_attr(pkt, "pop", "request_parameter")
            session_key = (src, dst)

            if req_cmd == "USER":
                pop_sessions[session_key]["user"] = req_arg
                for em in _extract_emails_from_text(req_arg):
                    if (em, src, dst) not in seen_emails:
                        seen_emails.add((em, src, dst))
                        email_records.append({"email": em, "proto": "POP3", "src": src, "dst": dst})
            elif req_cmd == "PASS":
                pop_sessions[session_key]["pass"] = req_arg
                u = pop_sessions[session_key].get("user") or "<unknown>"
                p = req_arg
                key = (src, dst, "pop_cred", u, p)
                if key not in seen_creds:
                    seen_creds.add(key)
                    cred_records.append({
                        "proto": "POP3",
                        "src": src,
                        "dst": dst,
                        "user": u,
                        "pass": p
                    })
                    findings.append(Finding(
                        title="POP3 credential intercepted (USER/PASS)",
                        description=f"POP3 authentication captured in cleartext — User: {u} | Password: {p}",
                        severity="critical",
                        confidence=Confidence.HIGH,
                        module=MODULE_ID,
                        evidence=f"{src} -> {dst} (POP3)",
                        pattern="cleartext_creds",
                        interpretation=(
                            "Cleartext Credential Transmission (POP3) | "
                            "Plaintext USER/PASS authentication over unencrypted POP3 mail protocol | "
                            "Legacy mail client configurations, local mail test harnesses, or outdated printer/scanner setups"
                        )
                    ))

        # ── 5. SMTP Email detection ────────────────────────
        if hasattr(pkt, "smtp"):
            smtp_cmd = safe_get_attr(pkt, "smtp", "command_line") or safe_get_attr(pkt, "smtp", "req_parameter")
            if smtp_cmd:
                for em in _extract_emails_from_text(smtp_cmd):
                    if (em, src, dst) not in seen_emails:
                        seen_emails.add((em, src, dst))
                        email_records.append({"email": em, "proto": "SMTP", "src": src, "dst": dst})

        # ── 6. Telnet credential extraction ────────────────
        if hasattr(pkt, "telnet"):
            telnet_data = safe_get_attr(pkt, "telnet", "data", "")
            if not telnet_data:
                continue

            sport = safe_get_attr(pkt, "tcp", "srcport", "")
            is_server = (sport == "23")
            stream_key = tuple(sorted([src, dst]))

            direction = "server" if is_server else "client"
            telnet_streams[stream_key].append((direction, telnet_data))


        # ── 7. Generic plain-text credentials (any payload / URI) ──
        generic_texts = []
        for layer in ("tcp", "udp"):
            payload = safe_get_attr(pkt, layer, "payload")
            if payload:
                text = _payload_text(payload)
                if text:
                    generic_texts.append((layer.upper(), text))
        if hasattr(pkt, "http"):
            uri = (safe_get_attr(pkt, "http", "request_full_uri")
                   or safe_get_attr(pkt, "http", "request_uri"))
            if uri:
                generic_texts.append(("HTTP URI", uri))
        for transport, text in generic_texts:
            for cred in parse_generic_credentials(text):
                generic_candidates.append(
                    (src, dst, cred["user"], cred["pass"], transport))

    # ── Post-loop: analyse collected Telnet stream sequences ──────────────────
    _LOGIN_PROMPT    = re.compile(r"login\s*:", re.IGNORECASE)
    _PASSWORD_PROMPT = re.compile(r"password\s*:", re.IGNORECASE)

    for stream_key, events in telnet_streams.items():
        captured_user = None
        captured_pass = None
        awaiting = None

        for direction, data in events:
            if direction == "server":
                if _LOGIN_PROMPT.search(data):
                    awaiting = "user"
                elif _PASSWORD_PROMPT.search(data):
                    awaiting = "password"
            else:  # client response
                if awaiting == "user" and data.strip():
                    captured_user = data.strip()
                    awaiting = None
                elif awaiting == "password" and data.strip():
                    captured_pass = data.strip()
                    awaiting = None

        if captured_user or captured_pass:
            host_a, host_b = stream_key
            u = captured_user or "<unknown>"
            p = captured_pass or "<not captured>"
            key = (host_a, host_b, "telnet_cred", u, p)
            if key not in seen_creds:
                seen_creds.add(key)
                cred_records.append({
                    "proto": "Telnet",
                    "src": host_a,
                    "dst": host_b,
                    "user": u,
                    "pass": p
                })
                findings.append(Finding(
                    title="Telnet credential intercepted",
                    description=(
                        f"Telnet login sequence captured in cleartext — "
                        f"User: {u} | Password: {p}"
                    ),
                    severity="critical",
                    confidence=Confidence.HIGH,
                    module=MODULE_ID,
                    evidence=f"{host_a} <-> {host_b} (Telnet)",
                    pattern="cleartext_creds",
                    interpretation=(
                        "Cleartext Credential Transmission (Telnet) | "
                        "Plaintext username/password exchanged over unencrypted Telnet session | "
                        "Legacy network device management, embedded systems, or isolated lab environments"
                    )
                ))


    # Generic candidates, deduped against specific-protocol records.
    for src, dst, user, password, transport in generic_candidates:
        duplicate = any(
            rec["src"] == src and rec["dst"] == dst
            and rec["pass"] == password
            and (not user or rec["user"] in (user, "<unknown>",
                                             "<not specified>"))
            for rec in cred_records)
        if duplicate:
            continue
        u = user or "<unknown>"
        key = (src, dst, "generic_cred", u, password)
        if key in seen_creds:
            continue
        seen_creds.add(key)
        cred_records.append({
            "proto": "Cleartext (generic)", "src": src, "dst": dst,
            "user": u, "pass": password})
        findings.append(Finding(
            title="Cleartext credentials (generic)",
            description=(f"Plain-text credential terms captured — "
                         f"User: {u} | Password: {password}"),
            severity="high", confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"{src} -> {dst} ({transport})",
            pattern="cleartext_creds",
            interpretation=(
                "Unencrypted Credential Transmission | user/password "
                "terms with values in plain-text payload or URI | "
                "lab fixtures, synthetic captures or test traffic")))

    # Generate Findings for exposed emails
    for rec in email_records:
        em = rec["email"]
        proto = rec["proto"]
        s = rec["src"]
        d = rec["dst"]
        key = ("email_finding", em, s, d)
        if key not in seen_creds:
            seen_creds.add(key)
            findings.append(Finding(
                title=f"Cleartext email address exposed ({proto})",
                description=f"Observed cleartext email transmission in network traffic — Email: {em}",
                severity="medium",
                confidence=Confidence.HIGH,
                module=MODULE_ID,
                evidence=f"{s} -> {d} ({proto})",
                pattern="email_exposure",
                interpretation=(
                    "Sensitive Data Exposure / Cleartext Email | "
                    "Plaintext email address observed without transport encryption | "
                    "Target for OSINT reconnaissance, phishing, or compliance violation"
                )
            ))

    return findings, cred_records, email_records


def detect_cleartext_creds(packets) -> List[Finding]:
    """Compatibility wrapper returning findings list."""
    findings, _, _ = scan_cleartext_data(packets)
    return findings


def run(packets, config: dict, console: Console) -> List[Finding]:
    findings: List[Finding] = []
    console.print(module_header(MODULE_NUM, MODULE_NAME))

    creds_findings, cred_records, email_records = scan_cleartext_data(packets)
    findings.extend(creds_findings)

    # ── 1. Table of Intercepted Credentials ──────────────────
    if cred_records:
        console.print("  [bold white]Captured Cleartext Credentials:[/]")
        console.print()

        table_c = Table(
            show_header=True,
            header_style="table_header",
            box=box.SIMPLE_HEAVY,
            border_style="table_border",
            padding=(0, 1),
        )
        table_c.add_column("Protocol", style="bold cyan", width=18)
        table_c.add_column("Source IP", width=16)
        table_c.add_column("Destination IP", width=16)
        table_c.add_column("Usuario", style="bold bright_yellow", width=24)
        table_c.add_column("Password", style="bold bright_red", width=26)

        for rec in cred_records:
            table_c.add_row(
                rec["proto"],
                rec["src"],
                rec["dst"],
                rec["user"],
                rec["pass"],
            )
        console.print(table_c)
        console.print()

    # ── 2. Table of Exposed Email Addresses ───────────────────
    if email_records:
        console.print("  [bold white]Exposed Email Addresses:[/]")
        console.print()

        table_e = Table(
            show_header=True,
            header_style="table_header",
            box=box.SIMPLE_HEAVY,
            border_style="table_border",
            padding=(0, 1),
        )
        table_e.add_column("Email", style="bold bright_cyan", width=34)
        table_e.add_column("Protocolo / Contexto", style="white", width=20)
        table_e.add_column("Origen (Src)", width=16)
        table_e.add_column("Destino (Dst)", width=16)

        for rec in email_records:
            table_e.add_row(
                rec["email"],
                rec["proto"],
                rec["src"],
                rec["dst"],
            )
        console.print(table_e)
        console.print()

    # ── 3. Findings Detail ────────────────────────────────────
    if findings:
        console.print("  [bold white]Findings Detail:[/]")
        findings = aggregate_findings(findings)
        for f in findings:
            console.print(f"  {severity_style(f.severity)}  {f.title}")
            console.print(f"      [bold white]{f.description}[/]")
            console.print(f"      [dim]-> {f.evidence}[/]")
        console.print()
    else:
        console.print("  [bold bright_green][OK][/] [dim]No cleartext credentials or email addresses detected in capture.[/]")
        console.print()

    console.print(module_footer())
    return findings
