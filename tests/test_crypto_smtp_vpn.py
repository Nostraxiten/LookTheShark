"""End-to-end tests for SMTP, VPN, encrypted protocol audit, and decryption."""

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from modules.capture import read_once
from modules import decryptor
from modules.decryptor import load_config
from modules.story import analyze_packets_detailed
from modules.tls_analysis import tls_findings
from modules.vpn import analyze_frames as vpn_analyze

needs_crypto = pytest.mark.skipif(not decryptor._HAS_CRYPTO, reason="cryptography not installed (core)")

FIX_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "crypto")


def _pcap(name):
    return os.path.join(FIX_DIR, name)


def test_smtp_auth_mime_and_starttls():
    cap = read_once(_pcap("01_smtp_auth_starttls.pcap"))
    res = analyze_packets_detailed(cap.packets)
    patterns = {f.pattern for f in res["findings"]}
    assert "smtp_cleartext_auth" in patterns
    assert "smtp_user_enum" in patterns
    # STARTTLS TLS records must NOT be flagged as malformed SMTP
    assert "malformed" not in res["story_text"].lower() or "starttls" in res["story_text"].lower()
    # Both AUTH PLAIN and AUTH LOGIN credentials extracted
    assert "alice@corp.local" in res["story_text"]
    assert "Sup3rS3cret!" in res["story_text"]
    assert "carlos@corp.local" in res["story_text"]
    assert "SmtpLoginPass99" in res["story_text"]
    # MIME base64 email body decoded
    assert any("FLAG{smtp_mime_decoded}" in m.get("body", "") for m in res["mails"])


def test_auto_decrypt_weak_encodings_and_xor():
    cap = read_once(_pcap("02_weak_encodings_xor.pcap"))
    res = analyze_packets_detailed(cap.packets)
    dec_text = "\n".join(d["preview"] for d in res["decrypted"])
    assert "FLAG{base64_auto_decoded}" in dec_text
    assert "FLAG{hex_auto_decoded}" in dec_text
    assert "FLAG{ebg13_nhgb_qrpbqrq}" in dec_text or "FLAG{rot13_auto_decoded}" in dec_text
    assert "FLAG{xor_1byte_cracked}" in dec_text
    assert "FLAG{xor_multi_cracked}" in dec_text


def test_decrypt_weak_symmetric_ciphers_with_keys():
    cfg = load_config(keys_file=os.path.join(FIX_DIR, "keys.json"))
    cap = read_once(_pcap("03_weak_ciphers_rc4_des_aes.pcap"))
    res = analyze_packets_detailed(cap.packets, decrypt_cfg=cfg)
    dec_text = "\n".join(d["preview"] for d in res["decrypted"])
    assert "FLAG{rc4_decrypted}" in dec_text
    assert "FLAG{des_decrypted}" in dec_text
    if decryptor._HAS_CRYPTO:
        assert "FLAG{aes_ecb_decrypted}" in dec_text
        assert "FLAG{aes_cbc_decrypted}" in dec_text
    else:
        assert any(f.pattern == "decryption_dependency_missing"
                   for f in res["findings"])


@needs_crypto
def test_tls_weak_audit_and_rsa_plus_keylog_decryption():
    cap = read_once(_pcap("04_tls_weak_10_12_rsa.pcap"))
    frames = cap.packets

    # Audit detects TLS 1.0 + RC4 + non-PFS RSA
    f_tls, _ = tls_findings(frames)
    patterns = {f.pattern for f in f_tls}
    assert "tls_downgrade" in patterns
    assert "tls_weak_cipher" in patterns

    # Decrypt TLS 1.2 using RSA private key (no keylog needed)
    cfg_rsa = load_config(rsa_key=os.path.join(FIX_DIR, "server_rsa.pem"))
    res_rsa = analyze_packets_detailed(cap.packets, decrypt_cfg=cfg_rsa)
    assert any("GET /secret HTTP/1.1" in d["preview"] for d in res_rsa["decrypted"])

    # Decrypt TLS 1.2 using SSLKEYLOGFILE
    cfg_kl = load_config(keylog=os.path.join(FIX_DIR, "sslkeylog.txt"))
    res_kl = analyze_packets_detailed(cap.packets, decrypt_cfg=cfg_kl)
    assert any("GET /secret HTTP/1.1" in d["preview"] for d in res_kl["decrypted"])


@needs_crypto
def test_tls13_modern_keylog_decryption():
    cap = read_once(_pcap("05_tls13_modern_chacha_gcm.pcap"))

    # Without keylog: nothing invented, 0 TLS decrypted
    res_no_key = analyze_packets_detailed(cap.packets)
    assert not any(f.pattern == "tls_decrypted" for f in res_no_key["findings"])

    # With SSLKEYLOGFILE: both AES-256-GCM and ChaCha20-Poly1305 decrypt cleanly
    cfg_kl = load_config(keylog=os.path.join(FIX_DIR, "sslkeylog.txt"))
    res_kl = analyze_packets_detailed(cap.packets, decrypt_cfg=cfg_kl)
    dec_text = "\n".join(d["preview"] for d in res_kl["decrypted"])
    assert "FLAG{tls13_aes256_gcm_decrypted}" in dec_text
    assert "FLAG{tls13_chacha20_decrypted}" in dec_text


@needs_crypto
def test_vpn_audit_and_esp_decryption():
    cfg = load_config(keys_file=os.path.join(FIX_DIR, "keys.json"))
    cap = read_once(_pcap("06_vpn_protocols_and_esp.pcap"))
    frames = cap.packets
    vpn_res = vpn_analyze(frames, decrypt_cfg=cfg)
    patterns = {f.pattern for f in vpn_res["findings"]}
    assert "vpn_ike_aggressive_mode" in patterns
    assert "vpn_weak_crypto" in patterns
    assert "vpn_weak_protocol" in patterns  # PPTP
    assert "vpn_unencrypted_l2tp" in patterns
    assert "vpn_unencrypted_openvpn" in patterns
    assert "vpn_esp_decrypted" in patterns


def test_des_and_warning_without_cryptography(monkeypatch):
    monkeypatch.setattr(decryptor, "_HAS_CRYPTO", False)
    cfg = load_config(keys_file=os.path.join(FIX_DIR, "keys.json"))
    assert cfg.warnings and "cryptography" in cfg.warnings[0]
    cap = read_once(_pcap("03_weak_ciphers_rc4_des_aes.pcap"))
    res = analyze_packets_detailed(cap.packets, decrypt_cfg=cfg)
    dec_text = "\n".join(d["preview"] for d in res["decrypted"])
    assert "FLAG{des_decrypted}" in dec_text
    assert any(f.pattern == "decryption_dependency_missing"
               for f in res["findings"])
