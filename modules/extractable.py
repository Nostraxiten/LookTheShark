"""Extractable files found in a capture, listed before extracting.

Deterministic, packet-based: HTTP bodies, FTP data, and mail attachments
(SMTP/POP3/IMAP). Nothing is executed; extraction writes sanitised names
into a chosen folder without the executable bit.
"""

import hashlib
import os
import re
from collections import defaultdict
from email import policy
from email.parser import BytesParser
from urllib.parse import unquote, urlparse

EXEC_EXT = {".exe", ".dll", ".elf", ".sh", ".bat", ".cmd", ".ps1", ".vbs",
            ".js", ".msi", ".scr", ".com", ".bin", ".run", ".jar", ".apk"}
IMAGE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg", ".ico"}
TEXT_EXT = {".txt", ".log", ".csv", ".md", ".json", ".xml", ".ini", ".cfg"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".gz", ".tar", ".bz2", ".xz"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt"}


def category(name, data=b""):
    ext = os.path.splitext(name.lower())[1]
    if data[:2] == b"MZ" or data[:4] == b"\x7fELF" or ext in EXEC_EXT:
        return "executable"
    if ext in ARCHIVE_EXT:
        return "archive"
    if ext in IMAGE_EXT or data[:8] == b"\x89PNG\r\n\x1a\n" or data[:3] == b"\xff\xd8\xff":
        return "image"
    if ext in DOC_EXT:
        return "document"
    if ext in TEXT_EXT:
        return "text"
    return "other"


_RANK = {"executable": 0, "archive": 1, "image": 2,
         "document": 3, "other": 4, "text": 5}


def _entry(name, data, source, src_ip="", dst_ip="", src_mac=""):
    name = unquote(str(name or "unnamed")).strip().strip('"')
    name = name.replace("\\", "/").rstrip("/").split("/")[-1] or "unnamed"
    return {"name": name, "size": len(data), "data": data, "source": source,
            "category": category(name, data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "src_ip": src_ip, "dst_ip": dst_ip, "src_mac": src_mac}


_RELEVANT_PORTS = {20, 21, 25, 80, 110, 143}


def _streams(packets):
    from modules.frames import iter_frames
    frames = list(iter_frames(packets))
    ftp_servers = {fr.ip_dst for fr in frames if fr.tcp_dport == 21}
    streams = defaultdict(list)
    for fr in frames:
        if fr.ip_src and fr.tcp_sport >= 0 and fr.payload and \
                (fr.tcp_sport in _RELEVANT_PORTS or
                 fr.tcp_dport in _RELEVANT_PORTS or
                 fr.ip_src in ftp_servers or
                 fr.ip_dst in ftp_servers):
            key = tuple(sorted([(fr.ip_src, fr.tcp_sport),
                                (fr.ip_dst, fr.tcp_dport)]))
            streams[key].append((fr.time, fr.ip_src, fr.tcp_sport,
                                 fr.ip_dst, fr.tcp_dport, fr.payload,
                                 fr.eth_src))
    return streams


def _mail_attachments(raw, source, out, src_ip="", dst_ip="",
                      src_mac=""):
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception:
        return
    for part in msg.walk():
        filename = part.get_filename()
        if filename:
            try:
                data = part.get_payload(decode=True) or b""
            except Exception:
                data = b""
            if data:
                out.append(_entry(filename, data, source,
                                  src_ip, dst_ip, src_mac))


def collect(packets):
    """Return extractable files sorted executables first, text last."""
    found = []
    ftp_names = []
    streams = _streams(packets)

    # FTP control names first, so data streams can be labelled with
    # who sent the file: STOR is an upload (client -> server), RETR
    # is a download (server -> client).
    ftp_servers = set()
    for segments in streams.values():
        client = [s for s in segments if s[4] == 21]
        if client:
            ftp_servers.add(client[0][3])
        text = b"".join(s[5] for s in client)
        for verb, name in re.findall(rb"(RETR|STOR)\s+([^\r\n]+)", text):
            if client:
                _t, cip, _sp, sip, _dp, _data, cmac = client[0]
                src, dst, mac = (cip, sip, cmac) if verb == b"STOR" \
                    else (sip, cip, "")
            else:
                src = dst = mac = ""
            ftp_names.append((name.decode("utf-8", "replace").strip(),
                              src, dst, mac))

    for (a, b), segments in streams.items():
        ports = {a[1], b[1]}
        # HTTP responses (server port 80)
        if 80 in ports:
            client_req = b"".join(s[5] for s in segments if s[4] == 80)
            server = b"".join(s[5] for s in segments if s[2] == 80)
            req = re.search(rb"(?:GET|POST)\s+(\S+)\s+HTTP/", client_req)
            path_name = os.path.basename(urlparse(req.group(1).decode("utf-8", "replace")).path) if req else ""
            for m in re.finditer(rb"HTTP/[\d.]+\s+200[^\r\n]*\r\n(.*?)\r\n\r\n", server, re.S):
                headers = m.group(1).decode("utf-8", "replace")
                body = server[m.end():]
                cl = re.search(r"Content-Length:\s*(\d+)", headers, re.I)
                if cl:
                    body = body[:int(cl.group(1))]
                disp = re.search(r'filename="?([^";\r\n]+)"?', headers, re.I)
                name = disp.group(1) if disp else path_name
                ctype = re.search(r"Content-Type:\s*([^\r\n;]+)", headers, re.I)
                ctype = ctype.group(1).strip().lower() if ctype else ""
                if body and name and (os.path.splitext(name)[1] or
                                      ctype.startswith(("application/", "image/"))):
                    if ctype == "text/html" and not disp:
                        continue
                    sender = next((s for s in segments if s[2] == 80),
                                  None)
                    found.append(_entry(
                        name, body, "HTTP",
                        sender[1] if sender else "",
                        sender[3] if sender else "",
                        sender[6] if sender else ""))
        # FTP data: classic port 20, or a passive data stream to the
        # FTP server while a RETR/STOR name is still waiting.
        if 20 in ports or (ftp_names and 21 not in ports and
                           not ports & {25, 80, 110, 143} and
                           (a[0] in ftp_servers or
                            b[0] in ftp_servers)):
            data = b"".join(s[5] for s in segments)
            if data:
                name, src, dst, mac = ftp_names.pop(0) if ftp_names \
                    else ("ftp-data.bin", segments[0][1],
                          segments[0][3], segments[0][6])
                found.append(_entry(name, data, "FTP", src, dst, mac))
        # Mail attachments
        smtp_port = next((p for p in (25, 587, 2525) if p in ports), None)
        if smtp_port is not None:
            client_segs = [s for s in segments if s[4] == smtp_port]
            client = b"".join(s[5] for s in client_segs)
            data_m = re.search(rb"\r?\nDATA\r?\n(.*?)(?:\r?\n\.\r?\n|\Z)", client, re.S | re.I)
            if data_m and client_segs:
                s = client_segs[0]
                _mail_attachments(data_m.group(1), "SMTP attachment",
                                  found, s[1], s[3], s[6])
        if 110 in ports:
            server_segs = [s for s in segments if s[2] == 110]
            server = b"".join(s[5] for s in server_segs)
            if server_segs:
                s = server_segs[0]
                _mail_attachments(server, "POP3 attachment", found,
                                  s[1], s[3], s[6])
        if 143 in ports:
            server_segs = [s for s in segments if s[2] == 143]
            server = b"".join(s[5] for s in server_segs)
            if server_segs:
                s = server_segs[0]
                _mail_attachments(server, "IMAP attachment", found,
                                  s[1], s[3], s[6])

    seen, unique = set(), []
    for item in found:
        key = (item["name"], item["sha256"])
        if key not in seen and item["size"] > 0:
            seen.add(key)
            unique.append(item)
    unique.sort(key=lambda f: (_RANK[f["category"]], -f["size"], f["name"].lower()))
    for i, item in enumerate(unique, 1):
        item["index"] = i
    return unique


_TSHARK_CACHE = {}


def collect_tshark(pcap_path, buckets=None):
    """Files tshark can export (HTTP/SMB/TFTP/IMF), read into memory.

    Each export is a full tshark pass over the capture, so protocols whose
    ports never appear are skipped instead of rescanning for nothing.
    """
    import shutil
    import subprocess
    import tempfile
    if shutil.which("tshark") is None:
        return []  # limited mode: built-in collection still runs
    protos = ["http", "smb", "tftp", "imf"]
    if buckets:
        tcp_ports = set(buckets.get("tcp_port", {}))
        udp_ports = set(buckets.get("udp_port", {}))
        if not tcp_ports & {80, 8080, 8000, 8888}:
            protos.remove("http")
        if not tcp_ports & {445, 139}:
            protos.remove("smb")
        if 69 not in udp_ports:
            protos.remove("tftp")
        if not tcp_ports & {25, 110, 143, 587, 993, 995}:
            protos.remove("imf")
    try:
        stat = os.stat(pcap_path)
        cache_key = (os.path.abspath(str(pcap_path)), stat.st_mtime, stat.st_size)
    except OSError:
        cache_key = None
    if cache_key and cache_key in _TSHARK_CACHE:
        return list(_TSHARK_CACHE[cache_key])
    found = []
    with tempfile.TemporaryDirectory() as tmp:
        for proto in protos:
            out = os.path.join(tmp, proto)
            os.makedirs(out, exist_ok=True)
            try:
                subprocess.run(["tshark", "-r", str(pcap_path),
                                "--export-objects", f"{proto},{out}", "-Q"],
                               capture_output=True, timeout=180, check=False)
            except Exception:
                continue
            for name in os.listdir(out):
                path = os.path.join(out, name)
                if os.path.isfile(path) and os.path.getsize(path) > 0:
                    with open(path, "rb") as fh:
                        found.append(_entry(name, fh.read(), proto.upper()))
    if cache_key:
        _TSHARK_CACHE[cache_key] = list(found)
    return found


def merge(*groups):
    seen, unique = set(), []
    for group in groups:
        for item in group:
            key = (item["name"], item["sha256"])
            if key not in seen:
                seen.add(key)
                unique.append(item)
    unique.sort(key=lambda f: (_RANK[f["category"]], -f["size"], f["name"].lower()))
    for i, item in enumerate(unique, 1):
        item["index"] = i
    return unique


def format_list(files):
    if not files:
        return "No extractable files were found in the capture."
    lines = [f"There are {len(files)} file(s) that can be extracted. "
             "Choose by number; nothing is executed on extraction:"]
    for f in files[:50]:
        lines.append(f"  {f['index']}. {f['name']} - {f['size']} bytes - "
                     f"{f['category']} - {f['source']} - sha256 {f['sha256'][:16]}...")
    if len(files) > 50:
        lines.append(f"  ... and {len(files) - 50} more; there is more in "
                     "the full-data Markdown (executables first, "
                     "text last; choose by number or all)")
    return "\n".join(lines)


def parse_selection(text, total):
    """'all', '1,3', '1 3', '2-4' -> sorted unique indexes in range."""
    text = str(text).strip().lower()
    if text in ("all", "*"):
        return list(range(1, total + 1))
    chosen = set()
    for part in re.split(r"[,\s]+", text):
        if not part:
            continue
        m = re.fullmatch(r"(\d+)-(\d+)", part)
        if m:
            chosen.update(range(int(m.group(1)), int(m.group(2)) + 1))
        elif part.isdigit():
            chosen.add(int(part))
        else:
            raise ValueError(f"invalid selection: {part}")
    return sorted(i for i in chosen if 1 <= i <= total)


def safe_name(name):
    name = os.path.basename(str(name).replace("\\", "/"))
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip(".")
    return name or "unnamed"


def extract(files, indexes, output_dir):
    """Write chosen files safely. Returns written paths."""
    os.makedirs(output_dir, exist_ok=True)
    root = os.path.realpath(output_dir)
    written = []
    for idx in indexes:
        item = next((f for f in files if f["index"] == idx), None)
        if item is None:
            continue
        base = safe_name(item["name"])
        stem, ext = os.path.splitext(base)
        candidate, n = base, 1
        while os.path.exists(os.path.join(root, candidate)):
            n += 1
            candidate = f"{stem}-{n}{ext}"
        path = os.path.join(root, candidate)
        if os.path.commonpath([root, os.path.realpath(path)]) != root:
            continue
        with open(path, "wb") as fh:
            fh.write(item["data"])
        os.chmod(path, 0o600)
        written.append(path)
    return written
