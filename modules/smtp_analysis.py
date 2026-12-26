"""SMTP session parser, credential decoder, MIME decoder, and STARTTLS auditor."""

import base64
import quopri
import re
from datetime import datetime, timezone

from modules import Confidence, Finding

MODULE_ID = "smtp"
SMTP_PORTS = {25, 587, 2525}

_SMTP_CMD_RE = re.compile(
    rb"^(?:EHLO|HELO|MAIL\s+FROM:|RCPT\s+TO:|DATA|AUTH|STARTTLS|"
    rb"QUIT|RSET|NOOP|VRFY|EXPN|BDAT|HELP|\.|[2-5]\d{2}[ -])",
    re.I,
)


def is_tls_record(data: bytes) -> bool:
    return (
        len(data) >= 5
        and data[0] in (0x14, 0x15, 0x16, 0x17)
        and data[1] == 0x03
        and data[2] in (0, 1, 2, 3, 4)
    )


def validate_smtp_payload(data: bytes):
    """Validate SMTP or post-STARTTLS payload without falsely flagging TLS as malformed."""
    if not data:
        return True, ""
    if is_tls_record(data):
        return True, ""
    first = data.lstrip().split(b"\n", 1)[0].strip()
    if _SMTP_CMD_RE.match(first):
        return True, ""
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    if printable / len(data) >= 0.80:
        return True, ""
    return False, "SMTP payload is neither readable text nor STARTTLS record"


def _ts(when: float) -> str:
    try:
        return datetime.fromtimestamp(
            when, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def _b64_decode_text(token: str) -> str:
    raw = token.strip()
    pad = (-len(raw)) % 4
    if pad:
        raw += "=" * pad
    return base64.b64decode(raw, validate=False).decode("utf-8", "replace")


def _decode_mime_body(body: str, headers_text: str) -> str:
    cte = ""
    for ln in headers_text.splitlines():
        if ln.lower().startswith("content-transfer-encoding:"):
            cte = ln.split(":", 1)[1].strip().lower()
            break
    if cte == "base64":
        compact = "".join(body.split())
        if compact:
            try:
                return base64.b64decode(compact, validate=False).decode(
                    "utf-8", "replace")
            except Exception:
                return body
    elif cte == "quoted-printable":
        try:
            return quopri.decodestring(body.encode("utf-8", "replace")).decode(
                "utf-8", "replace")
        except Exception:
            return body
    return body


def parse_smtp_mail(client_text: str) -> dict:
    """Extract envelope, headers, and decoded body from an SMTP client transcript."""
    mail = {"from": "", "to": [], "subject": "", "body": "", "ehlo": ""}
    m = re.search(r"^(?:EHLO|HELO)\s+(\S+)", client_text, re.I | re.M)
    if m:
        mail["ehlo"] = m.group(1)
    m = re.search(r"MAIL FROM:\s*<([^>]*)>", client_text, re.I)
    if m:
        mail["from"] = m.group(1)
    mail["to"] = re.findall(r"RCPT TO:\s*<([^>]*)>", client_text, re.I)
    data = re.search(
        r"\r?\nDATA\r?\n(.*?)(?:\r?\n\.\r?\n|\Z)", client_text, re.S | re.I)
    payload = data.group(1) if data else ""
    if not payload and not data:
        return mail
    head, _, body = payload.partition("\r\n\r\n")
    if not body:
        head, _, body = payload.partition("\n\n")
    for line in head.splitlines():
        low = line.lower()
        if low.startswith("subject:"):
            mail["subject"] = line.split(":", 1)[1].strip()
        elif low.startswith("from:") and not mail["from"]:
            mail["from"] = line.split(":", 1)[1].strip()
        elif low.startswith("to:") and not mail["to"]:
            mail["to"] = [line.split(":", 1)[1].strip()]
    raw_body = body.strip().strip(".").strip()
    mail["body"] = _decode_mime_body(raw_body, head)
    return mail


def _extract_smtp_auth(client_text: str, server_text: str):
    """Extract (mechanism, user, password_or_digest) tuples from SMTP AUTH."""
    creds = []
    lines = [ln.strip() for ln in client_text.splitlines() if ln.strip()]
    i = 0
    while i < len(lines):
        ln = lines[i]
        m_plain = re.match(r"^AUTH\s+PLAIN(?:\s+(\S+))?$", ln, re.I)
        if m_plain:
            token = m_plain.group(1)
            if not token and i + 1 < len(lines):
                i += 1
                token = lines[i]
            if token:
                try:
                    raw = token + "=" * ((-len(token)) % 4)
                    parts = base64.b64decode(raw).split(b"\x00")
                    if len(parts) >= 3:
                        creds.append((
                            "SMTP AUTH PLAIN",
                            parts[-2].decode("utf-8", "replace"),
                            parts[-1].decode("utf-8", "replace"),
                        ))
                except Exception:
                    pass
            i += 1
            continue

        m_login = re.match(r"^AUTH\s+LOGIN(?:\s+(\S+))?$", ln, re.I)
        if m_login:
            user_b64 = m_login.group(1)
            pass_b64 = None
            if not user_b64 and i + 1 < len(lines):
                i += 1
                user_b64 = lines[i]
            if i + 1 < len(lines):
                i += 1
                pass_b64 = lines[i]
            if user_b64 and pass_b64:
                try:
                    user = _b64_decode_text(user_b64)
                    pw = _b64_decode_text(pass_b64)
                    creds.append(("SMTP AUTH LOGIN", user, pw))
                except Exception:
                    pass
            i += 1
            continue

        m_cram = re.match(r"^AUTH\s+CRAM-MD5$", ln, re.I)
        if m_cram and i + 1 < len(lines):
            i += 1
            try:
                decoded = _b64_decode_text(lines[i])
                if " " in decoded:
                    user, digest = decoded.split(" ", 1)
                    creds.append(("SMTP AUTH CRAM-MD5", user, f"digest:{digest}"))
            except Exception:
                pass
            i += 1
            continue
        i += 1
    return creds


def analyze_smtp_stream(client_bytes: bytes, server_bytes: bytes,
                        client_ip: str, server_ip: str,
                        when: float = 0.0, port: int = 25) -> dict:
    """Analyze a single SMTP TCP stream (cleartext + STARTTLS transition)."""
    # Split pre-STARTTLS cleartext from post-STARTTLS TLS records if present
    tls_offset = None
    for marker in (b"\x16\x03\x00", b"\x16\x03\x01", b"\x16\x03\x02", b"\x16\x03\x03"):
        idx = client_bytes.find(marker)
        if idx != -1 and (tls_offset is None or idx < tls_offset):
            tls_offset = idx

    clear_client = client_bytes[:tls_offset] if tls_offset is not None else client_bytes
    tls_client = client_bytes[tls_offset:] if tls_offset is not None else b""

    client_text = clear_client.decode("utf-8", "replace")
    server_text = server_bytes.decode("utf-8", "replace")

    starttls_requested = bool(re.search(r"(?m)^STARTTLS\b", client_text, re.I))
    starttls_upgraded = starttls_requested and bool(tls_client)
    starttls_failed = starttls_requested and not tls_client and bool(
        re.search(r"(?m)^(?:454|502|530|554)\b", server_text))

    creds = _extract_smtp_auth(client_text, server_text)
    vrfy_targets = re.findall(r"(?im)^(?:VRFY|EXPN)\s+(\S+)", client_text)
    auth_failures = len(re.findall(r"(?m)^535\b", server_text))
    mail = parse_smtp_mail(client_text)

    findings = []
    if creds:
        findings.append(Finding(
            title=f"Cleartext SMTP authentication ({creds[0][0]}): {client_ip} -> {server_ip}:{port}",
            description=(
                f"{len(creds)} SMTP credential(s) sent in cleartext/base64 without TLS "
                f"(users: {', '.join(c[1] for c in creds[:5])})."
            ),
            severity="high",
            confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"{client_ip} -> {server_ip}:{port} ({creds[0][0]})",
            pattern="smtp_cleartext_auth",
            timestamp=_ts(when),
            interpretation=(
                "Cleartext SMTP Authentication | "
                "Credentials encoded only with Base64 (PLAIN/LOGIN) or CRAM-MD5 over unencrypted TCP | "
                "Legacy mail client or missing STARTTLS enforcement"
            ),
        ))

    if starttls_failed:
        findings.append(Finding(
            title=f"SMTP STARTTLS failed or rejected: {client_ip} -> {server_ip}:{port}",
            description="Client issued STARTTLS but server rejected or failed TLS negotiation.",
            severity="medium",
            confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"{client_ip} -> {server_ip}:{port} STARTTLS rejected",
            pattern="smtp_starttls_failed",
            timestamp=_ts(when),
        ))

    if vrfy_targets:
        findings.append(Finding(
            title=f"SMTP user enumeration (VRFY/EXPN): {client_ip} -> {server_ip}:{port}",
            description=f"Probed {len(vrfy_targets)} mailbox(es): {', '.join(vrfy_targets[:6])}.",
            severity="medium",
            confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"{client_ip} -> {server_ip}:{port} VRFY/EXPN x{len(vrfy_targets)}",
            pattern="smtp_user_enum",
            timestamp=_ts(when),
        ))

    if auth_failures >= 3:
        findings.append(Finding(
            title=f"SMTP authentication failures ({auth_failures}x 535): {client_ip} -> {server_ip}:{port}",
            description=f"{auth_failures} failed SMTP AUTH attempts (535) observed.",
            severity="medium",
            confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"{client_ip} -> {server_ip}:{port} 535 x{auth_failures}",
            pattern="smtp_auth_bruteforce",
            timestamp=_ts(when),
        ))

    return {
        "mail": mail,
        "credentials": creds,
        "starttls_requested": starttls_requested,
        "starttls_upgraded": starttls_upgraded,
        "starttls_failed": starttls_failed,
        "tls_bytes": tls_client,
        "vrfy_targets": vrfy_targets,
        "auth_failures": auth_failures,
        "findings": findings,
    }
