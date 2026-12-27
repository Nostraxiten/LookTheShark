"""Unified Decryption Engine for LookTheShark.

Supports:
1. Automatic zero-key decryption/decoding of weak/obfuscated payloads:
   Base64, Base32, Hex, ROT13/Caesar, single-byte & repeating-key XOR,
   and in-capture labeled symmetric keys (XOR/RC4/DES/AES).
2. Key-material decryption (native Python, works with or without tshark):
   - TLS 1.2 & TLS 1.3 via NSS SSLKEYLOGFILE (--keylog / SSLKEYLOGFILE)
   - TLS 1.2 non-PFS RSA via PEM private key (--rsa-key)
   - IPsec ESP via SA (--esp-sa / --keys)
   - Symmetric ciphers (RC4, DES, 3DES, AES-ECB/CBC/CTR/GCM, ChaCha20) via --keys
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    _HAS_CRYPTO = True
except ImportError:
    _HAS_CRYPTO = False

try:
    from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit_algorithms
    _HAS_DECREPIT = True
except ImportError:
    decrepit_algorithms = None
    _HAS_DECREPIT = False

_FLAG_RE = re.compile(rb"[A-Za-z][A-Za-z0-9_]{1,30}\{[A-Za-z0-9_.\-!]{3,120}\}")
_COMMON_WORDS = (
    b"the", b"and", b"for", b"that", b"this", b"with", b"from", b"http",
    b"get", b"post", b"host", b"user", b"pass", b"flag", b"secret", b"hello",
    b"admin", b"login", b"auth", b"smtp", b"mail", b"subject", b"data",
    b"key", b"token", b"select", b"status", b"message", b"encrypted",
)


@dataclass
class DecryptionConfig:
    keylog: Dict[str, Dict[bytes, bytes]] = field(default_factory=lambda: defaultdict(dict))
    rsa_key: object = None
    esp_sas: Dict[int, dict] = field(default_factory=dict)
    symmetric_keys: List[dict] = field(default_factory=list)
    auto_decrypt: bool = True
    warnings: List[str] = field(default_factory=list)


def _parse_keylog_file(path: str, target: Dict[str, Dict[bytes, bytes]]) -> None:
    if not path or not os.path.isfile(path):
        return
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 3:
                continue
            label, cr_hex, sec_hex = parts[0], parts[1], parts[2]
            try:
                cr = bytes.fromhex(cr_hex)
                sec = bytes.fromhex(sec_hex)
                target[label][cr] = sec
            except ValueError:
                continue


def _parse_esp_sa_line(spec: str) -> Optional[Tuple[int, dict]]:
    parts = [p.strip() for p in spec.split(":")]
    if len(parts) < 3:
        return None
    try:
        spi = int(parts[0], 16) if parts[0].lower().startswith("0x") else int(parts[0])
        algo = parts[1].lower()
        key = bytes.fromhex(parts[2])
        icv_len = int(parts[3]) if len(parts) >= 4 and parts[3] else 12
        return spi, {"algo": algo, "key": key, "icv_len": icv_len}
    except ValueError:
        return None


def load_config(
    keylog: Optional[str] = None,
    rsa_key: Optional[str] = None,
    esp_sa: Optional[str] = None,
    keys_file: Optional[str] = None,
    auto_decrypt: bool = True,
) -> DecryptionConfig:
    cfg = DecryptionConfig(auto_decrypt=auto_decrypt)

    env_keylog = os.environ.get("SSLKEYLOGFILE")
    for kl in (keylog, env_keylog):
        if kl:
            _parse_keylog_file(kl, cfg.keylog)

    if rsa_key and os.path.isfile(rsa_key) and _HAS_CRYPTO:
        with open(rsa_key, "rb") as f:
            cfg.rsa_key = serialization.load_pem_private_key(f.read(), password=None)

    # Key material was supplied but the optional cryptography package is
    # missing: say so instead of silently decrypting nothing.  XOR/RC4/DES
    # are pure-Python and still run.
    if not _HAS_CRYPTO and (keylog or env_keylog or rsa_key or esp_sa
                            or keys_file):
        cfg.warnings.append(
            "cryptography is not installed, so keylog/RSA/ESP/AES/ChaCha20 "
            "decryption was skipped (install requirements-full.txt); "
            "pure-Python XOR/RC4/DES still ran")

    if esp_sa:
        if os.path.isfile(esp_sa):
            with open(esp_sa, "r", encoding="utf-8", errors="replace") as f:
                for ln in f:
                    ln = ln.strip()
                    if ln and not ln.startswith("#"):
                        parsed = _parse_esp_sa_line(ln)
                        if parsed:
                            cfg.esp_sas[parsed[0]] = parsed[1]
        else:
            for item in esp_sa.split(","):
                parsed = _parse_esp_sa_line(item)
                if parsed:
                    cfg.esp_sas[parsed[0]] = parsed[1]

    if keys_file and os.path.isfile(keys_file):
        with open(keys_file, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
        for sa in data.get("esp_sa", []):
            if isinstance(sa, str):
                parsed = _parse_esp_sa_line(sa)
                if parsed:
                    cfg.esp_sas[parsed[0]] = parsed[1]
            elif isinstance(sa, dict) and "spi" in sa and "key" in sa:
                spi = int(str(sa["spi"]), 0)
                cfg.esp_sas[spi] = {
                    "algo": sa.get("algo", "aes-cbc").lower(),
                    "key": bytes.fromhex(sa["key"]),
                    "icv_len": int(sa.get("icv_len", 12)),
                }
        for algo in ("xor", "rc4", "des", "3des", "aes-ecb", "aes-cbc", "aes-ctr", "aes-gcm", "chacha20"):
            for entry in data.get(algo, []):
                if isinstance(entry, str):
                    key_b = bytes.fromhex(entry) if re.fullmatch(r"[0-9a-fA-F]+", entry) and len(entry) % 2 == 0 else entry.encode("utf-8")
                    cfg.symmetric_keys.append({"algo": algo, "key": key_b, "iv": None})
                elif isinstance(entry, dict) and "key" in entry:
                    raw_k = entry["key"]
                    key_b = bytes.fromhex(raw_k) if entry.get("hex", True) and re.fullmatch(r"[0-9a-fA-F]+", raw_k) else raw_k.encode("utf-8")
                    iv_b = bytes.fromhex(entry["iv"]) if entry.get("iv") else None
                    cfg.symmetric_keys.append({"algo": entry.get("algo", algo).lower(), "key": key_b, "iv": iv_b})

    return cfg


# ── Pure-Python & Symmetric Primitives ───────────────────────────────

def rc4_crypt(key: bytes, data: bytes) -> bytes:
    if not key or not data:
        return data
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray(len(data))
    i = j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out[idx] = b ^ S[(S[i] + S[j]) & 0xFF]
    return bytes(out)


def xor_bytes(data: bytes, key: bytes) -> bytes:
    if not data or not key:
        return data
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


def caesar_shift_bytes(data: bytes, shift: int) -> bytes:
    out = bytearray(len(data))
    for i, b in enumerate(data):
        if 65 <= b <= 90:
            out[i] = 65 + (b - 65 - shift) % 26
        elif 97 <= b <= 122:
            out[i] = 97 + (b - 97 - shift) % 26
        else:
            out[i] = b
    return bytes(out)


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13)) / len(data)


def _has_clear_words_or_flag(data: bytes) -> bool:
    if _printable_ratio(data) < 0.90:
        return False
    low = data.lower()
    if _FLAG_RE.search(data) and b"SYNT{" not in data:
        return True
    hits = sum(1 for w in _COMMON_WORDS if re.search(rb"\b" + w + rb"\b", low))
    return hits >= 2


def _looks_readable(data: bytes, min_len: int = 12) -> bool:
    if len(data) < min_len:
        return False
    if _printable_ratio(data) < 0.90:
        return False
    low = data.lower()
    if _FLAG_RE.search(data):
        return True
    if any(w in low for w in _COMMON_WORDS):
        return True
    # JSON / key=value / HTTP / SMTP structure
    if (data.lstrip().startswith((b"{", b"[")) and b":" in data) or b"://" in low:
        return True
    spaces = data.count(b" ")
    alpha = sum(1 for b in data if 65 <= b <= 90 or 97 <= b <= 122)
    return alpha >= len(data) * 0.55 and spaces >= max(1, len(data) // 16)


def _score_english(data: bytes) -> float:
    if not data:
        return -1.0
    pr = _printable_ratio(data)
    if pr < 0.85:
        return -1.0
    low = data.lower()
    score = pr * 10.0
    if _FLAG_RE.search(data):
        score += 20.0
    score += sum(3.0 for w in _COMMON_WORDS if w in low)
    score += min(5.0, data.count(b" ") * 0.5)
    return score


def _unpad_pkcs7(data: bytes, block_size: int) -> bytes:
    if not data or len(data) % block_size != 0:
        return data
    pad = data[-1]
    if 1 <= pad <= block_size and data[-pad:] == bytes([pad]) * pad:
        return data[:-pad]
    return data


def decrypt_with_symmetric_key(data: bytes, algo: str, key: bytes, iv: Optional[bytes] = None) -> Optional[bytes]:
    algo = algo.lower()
    if algo == "xor":
        return xor_bytes(data, key)
    if algo == "rc4":
        return rc4_crypt(key, data)
    if algo in ("des", "des-cbc", "des-ecb"):
        return _des_decrypt(key, data, mode="ecb" if "ecb" in algo else "cbc", iv=iv)
    if not _HAS_CRYPTO:
        return None
    try:
        if algo in ("aes-ecb", "aes_ecb") and len(key) in (16, 24, 32):
            if len(data) % 16 != 0:
                return None
            dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
            return _unpad_pkcs7(dec.update(data) + dec.finalize(), 16)
        if algo in ("aes-cbc", "aes_cbc") and len(key) in (16, 24, 32):
            use_iv = iv if iv and len(iv) == 16 else (data[:16] if len(data) >= 32 else None)
            ct = data if (iv and len(iv) == 16) else data[16:]
            if not use_iv or len(ct) % 16 != 0 or not ct:
                return None
            dec = Cipher(algorithms.AES(key), modes.CBC(use_iv)).decryptor()
            return _unpad_pkcs7(dec.update(ct) + dec.finalize(), 16)
        if algo in ("aes-ctr", "aes_ctr") and len(key) in (16, 24, 32):
            use_iv = iv if iv and len(iv) == 16 else (data[:16] if len(data) > 16 else None)
            ct = data if (iv and len(iv) == 16) else data[16:]
            if not use_iv or not ct:
                return None
            dec = Cipher(algorithms.AES(key), modes.CTR(use_iv)).decryptor()
            return dec.update(ct) + dec.finalize()
        if algo in ("aes-gcm", "aes_gcm") and len(key) in (16, 24, 32):
            use_iv = iv if iv and len(iv) == 12 else (data[:12] if len(data) > 28 else None)
            ct = data if (iv and len(iv) == 12) else data[12:]
            if not use_iv or len(ct) <= 16:
                return None
            return AESGCM(key).decrypt(use_iv, ct, None)
        if algo == "chacha20" and len(key) == 32:
            use_iv = iv if iv and len(iv) == 16 else (data[:16] if len(data) > 16 else None)
            ct = data if (iv and len(iv) == 16) else data[16:]
            if not use_iv or not ct:
                return None
            dec = Cipher(algorithms.ChaCha20(key, use_iv), mode=None).decryptor()
            return dec.update(ct) + dec.finalize()
        if algo in ("3des", "3des-cbc", "tripledes") and _HAS_DECREPIT:
            alg = decrepit_algorithms.TripleDES(key)
            use_iv = iv if iv and len(iv) == 8 else (data[:8] if len(data) >= 16 else None)
            ct = data if (iv and len(iv) == 8) else data[8:]
            if not use_iv or len(ct) % 8 != 0 or not ct:
                return None
            dec = Cipher(alg, modes.CBC(use_iv)).decryptor()
            return _unpad_pkcs7(dec.update(ct) + dec.finalize(), 8)
    except Exception:
        return None
    return None


# Minimal pure-Python DES (for legacy PCAP lab decryption without OpenSSL legacy provider)
_DES_IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
           57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7]
_DES_FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
           36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25]
_DES_E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
          16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1]
_DES_P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25]
_DES_PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
            63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4]
_DES_PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
            41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32]
_DES_SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
_DES_S = [
    [[14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],[0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],
     [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],[15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]],
    [[15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],[3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],
     [0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],[13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]],
    [[10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],[13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],
     [13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],[1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]],
    [[7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],[13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],
     [10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],[3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]],
    [[2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],[14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],
     [4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],[11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]],
    [[12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],[10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],
     [9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],[4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]],
    [[4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],[13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],
     [1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],[6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]],
    [[13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],[1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],
     [7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],[2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]],
]


def _permute(val: int, table: list, width: int) -> int:
    res = 0
    for pos in table:
        res = (res << 1) | ((val >> (width - pos)) & 1)
    return res


def _des_subkeys(key: bytes) -> list:
    k64 = int.from_bytes(key[:8], "big")
    k56 = _permute(k64, _DES_PC1, 64)
    c, d = k56 >> 28, k56 & 0xFFFFFFF
    subkeys = []
    for sh in _DES_SHIFTS:
        c = ((c << sh) | (c >> (28 - sh))) & 0xFFFFFFF
        d = ((d << sh) | (d >> (28 - sh))) & 0xFFFFFFF
        subkeys.append(_permute((c << 28) | d, _DES_PC2, 56))
    return subkeys


def _des_block(block: bytes, subkeys: list) -> bytes:
    v = _permute(int.from_bytes(block, "big"), _DES_IP, 64)
    l, r = v >> 32, v & 0xFFFFFFFF
    for sk in reversed(subkeys):
        exp = _permute(r, _DES_E, 32) ^ sk
        s_out = 0
        for i in range(8):
            chunk = (exp >> (42 - i * 6)) & 0x3F
            row = ((chunk >> 4) & 2) | (chunk & 1)
            col = (chunk >> 1) & 0x0F
            s_out = (s_out << 4) | _DES_S[i][row][col]
        f_res = _permute(s_out, _DES_P, 32)
        l, r = r, l ^ f_res
    return _permute((r << 32) | l, _DES_FP, 64).to_bytes(8, "big")


def _des_decrypt(key: bytes, data: bytes, mode: str = "cbc", iv: Optional[bytes] = None) -> Optional[bytes]:
    if len(key) != 8:
        return None
    subkeys = _des_subkeys(key)
    if mode == "ecb":
        if len(data) % 8 != 0 or not data:
            return None
        out = b"".join(_des_block(data[i:i + 8], subkeys) for i in range(0, len(data), 8))
        return _unpad_pkcs7(out, 8)
    use_iv = iv if iv and len(iv) == 8 else (data[:8] if len(data) >= 16 else None)
    ct = data if (iv and len(iv) == 8) else data[8:]
    if not use_iv or len(ct) % 8 != 0 or not ct:
        return None
    out = bytearray()
    prev = use_iv
    for i in range(0, len(ct), 8):
        blk = ct[i:i + 8]
        dec = _des_block(blk, subkeys)
        out.extend(bytes(a ^ b for a, b in zip(dec, prev)))
        prev = blk
    return _unpad_pkcs7(bytes(out), 8)


# ── Auto-Decryption for Weak / Obfuscated Payloads ───────────────────

def try_auto_decrypt(data: bytes, cfg: Optional[DecryptionConfig] = None) -> Optional[dict]:
    """Attempt automatic decoding/decryption of opaque/weak-cipher payloads."""
    if not data or len(data) < 6:
        return None

    # 1. Try explicit symmetric keys from config first
    if cfg and cfg.symmetric_keys:
        for entry in cfg.symmetric_keys:
            dec = decrypt_with_symmetric_key(
                data, entry["algo"], entry["key"], entry.get("iv"))
            if dec and _looks_readable(dec, min_len=8):
                return {
                    "method": entry["algo"].upper(),
                    "key": entry["key"].hex(),
                    "plaintext": dec,
                }

    if not cfg or cfg.auto_decrypt:
        # 2. Printable encodings: Hex, Base64, ROT13/Caesar
        stripped = data.strip()
        if _printable_ratio(stripped) >= 0.95:
            # Hex
            if len(stripped) >= 16 and len(stripped) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", stripped):
                try:
                    raw = bytes.fromhex(stripped.decode("ascii"))
                    if _looks_readable(raw, min_len=8):
                        return {"method": "Hex", "key": "-", "plaintext": raw}
                except ValueError:
                    pass
            # Base64
            if len(stripped) >= 12 and len(stripped) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/=]+", stripped):
                try:
                    raw = base64.b64decode(stripped, validate=True)
                    if _looks_readable(raw, min_len=8):
                        return {"method": "Base64", "key": "-", "plaintext": raw}
                except Exception:
                    pass
            # Caesar / ROT13 (only if original doesn't already have real words)
            if not _has_clear_words_or_flag(stripped):
                best_s, best_pt, best_sc = 0, b"", 0.0
                for sh in range(1, 26):
                    cand = caesar_shift_bytes(stripped, sh)
                    if _looks_readable(cand, min_len=12):
                        sc = _score_english(cand)
                        if sc > best_sc:
                            best_s, best_pt, best_sc = sh, cand, sc
                if best_s and best_sc >= 14.0:
                    name = "ROT13" if best_s == 13 else f"Caesar(-{best_s})"
                    return {"method": name, "key": str(best_s), "plaintext": best_pt}

        # 3. Single-byte XOR brute-force (skip only if already clear English)
        if not _has_clear_words_or_flag(data) and len(data) >= 14:
            best_k, best_pt, best_sc = 0, b"", 0.0
            for k in range(1, 256):
                cand = bytes(b ^ k for b in data)
                if _looks_readable(cand, min_len=14):
                    sc = _score_english(cand)
                    if sc > best_sc:
                        best_k, best_pt, best_sc = k, cand, sc
            if best_k and best_sc >= 14.0:
                return {
                    "method": "XOR-1byte",
                    "key": f"0x{best_k:02x}",
                    "plaintext": best_pt,
                }

        # 4. Repeating-key XOR (key length 2..12) for longer opaque payloads
        if not _has_clear_words_or_flag(data) and len(data) >= 48:
            best_res = _crack_repeating_xor(data)
            if best_res:
                return best_res

    return None


_EN_WEIGHTS = {
    ord(" "): 14, ord("e"): 12, ord("t"): 9, ord("a"): 8, ord("o"): 7,
    ord("i"): 7, ord("n"): 7, ord("s"): 6, ord("r"): 6, ord("h"): 6,
    ord("l"): 4, ord("d"): 4, ord("c"): 3, ord("u"): 3, ord("m"): 3,
    ord("f"): 2, ord("p"): 2, ord("g"): 2, ord("y"): 2, ord("w"): 2,
    ord("b"): 2, ord("v"): 1, ord("k"): 1, ord("x"): 1,
}


def _crack_repeating_xor(data: bytes) -> Optional[dict]:
    best = None
    best_sc = 18.0
    sample = data[:256]
    for klen in range(2, min(13, len(sample) // 4 + 1)):
        key = bytearray()
        ok = True
        for col in range(klen):
            slice_b = sample[col::klen]
            col_best_k, col_best_sc = 0, -1e9
            for k in range(1, 256):
                dec = bytes(b ^ k for b in slice_b)
                pr = _printable_ratio(dec)
                if pr < 0.90:
                    continue
                sc = sum(_EN_WEIGHTS.get(b, 1 if 65 <= b <= 90 else (-4 if b in (94, 96, 124, 126) else 0)) for b in dec)
                sc += pr * 10.0
                if sc > col_best_sc:
                    col_best_k, col_best_sc = k, sc
            if col_best_sc < -1e8:
                ok = False
                break
            key.append(col_best_k)
        if not ok:
            continue
        cand = xor_bytes(data, bytes(key))
        if _looks_readable(cand, min_len=24):
            sc = _score_english(cand)
            if sc > best_sc:
                best_sc = sc
                k_disp = bytes(key).decode("utf-8", "replace") if _printable_ratio(bytes(key)) == 1.0 else bytes(key).hex()
                best = {"method": f"XOR-{klen}byte", "key": k_disp, "plaintext": cand}
    return best


# ── TLS 1.2 & TLS 1.3 Native Decryption ──────────────────────────────

def _tls_prf(secret: bytes, label: bytes, seed: bytes, out_len: int, hash_alg=hashlib.sha256) -> bytes:
    out = b""
    a = label + seed
    while len(out) < out_len:
        a = hmac.new(secret, a, hash_alg).digest()
        out += hmac.new(secret, a + label + seed, hash_alg).digest()
    return out[:out_len]


def _hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int, hash_cls) -> bytes:
    full_label = b"tls13 " + label
    info = struct.pack(">H", length) + bytes([len(full_label)]) + full_label + bytes([len(context)]) + context
    return HKDFExpand(algorithm=hash_cls(), length=length, info=info).derive(secret)


# Cipher suite parameters: (name, key_len, iv_len, mac_len, mode, hash_name)
_TLS_CIPHERS = {
    0x002F: ("TLS_RSA_WITH_AES_128_CBC_SHA", 16, 16, 20, "cbc", "sha256"),
    0x0035: ("TLS_RSA_WITH_AES_256_CBC_SHA", 32, 16, 20, "cbc", "sha256"),
    0x003C: ("TLS_RSA_WITH_AES_128_CBC_SHA256", 16, 16, 32, "cbc", "sha256"),
    0x009C: ("TLS_RSA_WITH_AES_128_GCM_SHA256", 16, 4, 0, "gcm", "sha256"),
    0x009D: ("TLS_RSA_WITH_AES_256_GCM_SHA384", 32, 4, 0, "gcm", "sha384"),
    0xC02F: ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 16, 4, 0, "gcm", "sha256"),
    0xC030: ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 32, 4, 0, "gcm", "sha384"),
    0xCCA8: ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 32, 12, 0, "chacha", "sha256"),
    0x1301: ("TLS_AES_128_GCM_SHA256", 16, 12, 0, "tls13_gcm", "sha256"),
    0x1302: ("TLS_AES_256_GCM_SHA384", 32, 12, 0, "tls13_gcm", "sha384"),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", 32, 12, 0, "tls13_chacha", "sha256"),
}


def _iter_tls_records(stream_bytes: bytes):
    pos = 0
    while pos + 5 <= len(stream_bytes):
        ctype = stream_bytes[pos]
        ver = struct.unpack_from(">H", stream_bytes, pos + 1)[0]
        rlen = struct.unpack_from(">H", stream_bytes, pos + 3)[0]
        if ctype not in (20, 21, 22, 23) or ver not in (0x0300, 0x0301, 0x0302, 0x0303, 0x0304):
            break
        if pos + 5 + rlen > len(stream_bytes):
            break
        yield ctype, ver, stream_bytes[pos:pos + 5], stream_bytes[pos + 5:pos + 5 + rlen]
        pos += 5 + rlen


def decrypt_tls_sessions(frames, cfg: DecryptionConfig) -> List[dict]:
    """Decrypt TLS 1.2 / 1.3 streams when SSLKEYLOGFILE or RSA private key matches."""
    if not _HAS_CRYPTO or (not cfg.keylog and cfg.rsa_key is None):
        return []

    streams = defaultdict(list)
    for f in frames:
        if f.tcp_sport < 0 or f.tcp_dport < 0 or not f.payload:
            continue
        src = f.ip_src or f.ip6_src
        dst = f.ip_dst or f.ip6_dst
        if not src or not dst:
            continue
        ep1, ep2 = (src, f.tcp_sport), (dst, f.tcp_dport)
        key = (min(ep1, ep2), max(ep1, ep2))
        streams[key].append((f.time, ep1, f.payload))

    results = []
    for key, segs in streams.items():
        segs.sort(key=lambda s: s[0])
        ep_a, ep_b = key
        by_dir = {ep_a: bytearray(), ep_b: bytearray()}
        for _, sender, payload in segs:
            by_dir[sender].extend(payload)

        # Find ClientHello (0x16 ... hs_type=1)
        client_ep = server_ep = None
        client_random = server_random = None
        cipher_id = None
        is_tls13 = False
        enc_pms = None

        for ep in (ep_a, ep_b):
            other = ep_b if ep == ep_a else ep_a
            raw = bytes(by_dir[ep])
            # Handle STARTTLS offset if TLS starts mid-stream
            idx = raw.find(b"\x16\x03")
            if idx == -1:
                continue
            for ctype, _, _, body in _iter_tls_records(raw[idx:]):
                if ctype == 22 and len(body) >= 38 and body[0] == 1:
                    client_ep, server_ep = ep, other
                    client_random = body[6:38]
                elif ctype == 22 and len(body) >= 6 and body[0] == 16 and client_ep == ep:
                    # ClientKeyExchange (RSA)
                    pms_len = struct.unpack_from(">H", body, 4)[0]
                    if 6 + pms_len <= len(body):
                        enc_pms = body[6:6 + pms_len]

        if not client_ep or not client_random:
            continue

        srv_raw = bytes(by_dir[server_ep])
        srv_idx = srv_raw.find(b"\x16\x03")
        if srv_idx == -1:
            continue
        for ctype, _, _, body in _iter_tls_records(srv_raw[srv_idx:]):
            if ctype == 22 and len(body) >= 40 and body[0] == 2:
                server_random = body[6:38]
                sid_len = body[38]
                c_off = 39 + sid_len
                if c_off + 3 <= len(body):
                    cipher_id = struct.unpack_from(">H", body, c_off)[0]
                    # Check supported_versions extension for TLS 1.3
                    ext_off = c_off + 3
                    if ext_off + 2 <= len(body):
                        ext_tot = struct.unpack_from(">H", body, ext_off)[0]
                        p = ext_off + 2
                        end = min(len(body), p + ext_tot)
                        while p + 4 <= end:
                            et, el = struct.unpack_from(">HH", body, p)
                            if et == 0x002B and el == 2 and p + 6 <= end:
                                if struct.unpack_from(">H", body, p + 4)[0] == 0x0304:
                                    is_tls13 = True
                            p += 4 + el
                break

        if cipher_id not in _TLS_CIPHERS:
            continue
        cname, klen, ivlen, mlen, mode, hname = _TLS_CIPHERS[cipher_id]
        hcls = hashes.SHA384 if hname == "sha384" else hashes.SHA256
        hfunc = hashlib.sha384 if hname == "sha384" else hashlib.sha256

        decrypted_chunks = []
        key_source = None

        if is_tls13 or mode.startswith("tls13_"):
            c_sec = cfg.keylog.get("CLIENT_TRAFFIC_SECRET_0", {}).get(client_random)
            s_sec = cfg.keylog.get("SERVER_TRAFFIC_SECRET_0", {}).get(client_random)
            if not (c_sec or s_sec):
                continue
            key_source = "SSLKEYLOGFILE (TLS 1.3)"
            for ep, sec, role in ((client_ep, c_sec, "client"), (server_ep, s_sec, "server")):
                if not sec:
                    continue
                k = _hkdf_expand_label(sec, b"key", b"", klen, hcls)
                iv = _hkdf_expand_label(sec, b"iv", b"", ivlen, hcls)
                aead = AESGCM(k) if "gcm" in mode else ChaCha20Poly1305(k)
                raw = bytes(by_dir[ep])
                idx = raw.find(b"\x16\x03")
                seq = 0
                for ctype, _, hdr, body in _iter_tls_records(raw[idx:]):
                    if ctype != 23:
                        continue
                    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(ivlen, "big")))
                    seq += 1
                    try:
                        pt = aead.decrypt(nonce, body, hdr)
                        pt = pt.rstrip(b"\x00")
                        if pt and pt[-1] == 23:
                            pt = pt[:-1]
                        if pt:
                            decrypted_chunks.append((role, pt))
                    except Exception:
                        pass
        else:
            # TLS 1.2
            ms = cfg.keylog.get("CLIENT_RANDOM", {}).get(client_random)
            if ms:
                key_source = "SSLKEYLOGFILE (TLS 1.2)"
            elif enc_pms and cfg.rsa_key is not None and server_random:
                try:
                    pms = cfg.rsa_key.decrypt(enc_pms, asym_padding.PKCS1v15())
                    ms = _tls_prf(pms, b"master secret", client_random + server_random, 48, hfunc)
                    key_source = "RSA Private Key (non-PFS)"
                except Exception:
                    ms = None
            if not ms or not server_random:
                continue

            kb_len = 2 * (mlen + klen + ivlen)
            kb = _tls_prf(ms, b"key expansion", server_random + client_random, kb_len, hfunc)
            off = 0
            off += 2 * mlen
            ck, sk = kb[off:off + klen], kb[off + klen:off + 2 * klen]
            off += 2 * klen
            civ, siv = kb[off:off + ivlen], kb[off + ivlen:off + 2 * ivlen]

            for ep, wk, wiv, role in ((client_ep, ck, civ, "client"), (server_ep, sk, siv, "server")):
                raw = bytes(by_dir[ep])
                idx = raw.find(b"\x16\x03")
                seq = 0
                for ctype, ver, _, body in _iter_tls_records(raw[idx:]):
                    if ctype != 23:
                        continue
                    try:
                        if mode == "cbc" and len(body) >= 32:
                            rec_iv, ct = body[:16], body[16:]
                            dec = Cipher(algorithms.AES(wk), modes.CBC(rec_iv)).decryptor()
                            pt_padded = dec.update(ct) + dec.finalize()
                            pad = pt_padded[-1] + 1
                            pt = pt_padded[:-pad - mlen] if pad + mlen <= len(pt_padded) else b""
                        elif mode == "gcm" and len(body) > 24:
                            nonce = wiv + body[:8]
                            aad = struct.pack(">QBHH", seq, 23, ver, len(body) - 24)
                            pt = AESGCM(wk).decrypt(nonce, body[8:], aad)
                        elif mode == "chacha" and len(body) > 16:
                            nonce = bytes(a ^ b for a, b in zip(wiv, seq.to_bytes(12, "big")))
                            aad = struct.pack(">QBHH", seq, 23, ver, len(body) - 16)
                            pt = ChaCha20Poly1305(wk).decrypt(nonce, body, aad)
                        else:
                            pt = b""
                        seq += 1
                        if pt:
                            decrypted_chunks.append((role, pt))
                    except Exception:
                        seq += 1

        if decrypted_chunks:
            results.append({
                "client": f"{client_ep[0]}:{client_ep[1]}",
                "server": f"{server_ep[0]}:{server_ep[1]}",
                "cipher": cname,
                "key_source": key_source,
                "chunks": decrypted_chunks,
            })

    return results


# ── IPsec ESP Native Decryption ──────────────────────────────────────

def decrypt_esp_packet(data: bytes, cfg: DecryptionConfig) -> Optional[dict]:
    """Decrypt an IPsec ESP packet if its SPI is in cfg.esp_sas."""
    if not cfg or not cfg.esp_sas or len(data) < 16:
        return None
    spi, seq = struct.unpack_from(">II", data, 0)
    sa = cfg.esp_sas.get(spi)
    if not sa:
        return None
    algo = sa["algo"]
    key = sa["key"]
    icv_len = sa.get("icv_len", 12)
    payload = data[8:len(data) - icv_len] if icv_len and len(data) > 8 + icv_len else data[8:]
    pt = None
    if algo == "null":
        pt = payload
    elif algo in ("aes-cbc", "aes_cbc") and _HAS_CRYPTO and len(payload) >= 32:
        iv, ct = payload[:16], payload[16:]
        if len(ct) % 16 == 0:
            dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
            pt = dec.update(ct) + dec.finalize()
    elif algo in ("aes-gcm", "aes_gcm") and _HAS_CRYPTO and len(data) >= 8 + 8 + 16:
        # RFC 4106: key ends with 4-byte salt, 8-byte explicit IV
        salt, enc_key = key[-4:], key[:-4]
        iv, ct = data[8:16], data[16:]
        aad = struct.pack(">II", spi, seq)
        try:
            pt = AESGCM(enc_key).decrypt(salt + iv, ct, aad)
        except Exception:
            pt = None
    elif algo in ("des-cbc", "des_cbc"):
        pt = _des_decrypt(key, payload, mode="cbc")
    if not pt or len(pt) < 2:
        return None

    # Strip ESP trailer (pad_len, next_header)
    pad_len = pt[-2]
    next_hdr = pt[-1]
    if pad_len + 2 > len(pt):
        return None
    inner = pt[:len(pt) - pad_len - 2]
    summary = f"next_header={next_hdr} ({len(inner)} B)"
    if next_hdr == 4 and len(inner) >= 20:
        src_ip = str(ipaddress.IPv4Address(inner[12:16]))
        dst_ip = str(ipaddress.IPv4Address(inner[16:20]))
        proto = inner[9]
        p_name = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(proto, f"IP/{proto}")
        summary = f"IPv4 {src_ip} -> {dst_ip} {p_name} ({len(inner)} B)"
    return {"spi": spi, "seq": seq, "next_header": next_hdr, "inner": inner, "summary": summary}
