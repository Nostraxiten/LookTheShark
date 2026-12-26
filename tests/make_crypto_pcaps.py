"""Generate a comprehensive multi-cipher, SMTP, and VPN test PCAP corpus.

Creates PCAPs + companion key material in tests/fixtures/crypto/:
  01_smtp_auth_starttls.pcap
  02_weak_encodings_xor.pcap
  03_weak_ciphers_rc4_des_aes.pcap
  04_tls_weak_10_12_rsa.pcap
  05_tls13_modern_chacha_gcm.pcap
  06_vpn_protocols_and_esp.pcap
  keys.json, sslkeylog.txt, server_rsa.pem
"""

import base64
import hashlib
import hmac
import json
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from scapy.all import Ether, IP, Raw, TCP, UDP, wrpcap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from modules.decryptor import _tls_prf, rc4_crypt, xor_bytes

OUT_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "crypto")
MAC_A = "02:11:22:33:44:01"
MAC_B = "02:11:22:33:44:02"


def _tcp_stream(src_ip, sport, dst_ip, dport, chunks, t0=1700000000.0):
    pkts = []
    seq_c, seq_s = 1000, 5000
    t = t0
    for is_client, data in chunks:
        if is_client:
            p = Ether(src=MAC_A, dst=MAC_B) / IP(src=src_ip, dst=dst_ip) / TCP(
                sport=sport, dport=dport, seq=seq_c, ack=seq_s, flags="PA") / Raw(data)
            seq_c += len(data)
        else:
            p = Ether(src=MAC_B, dst=MAC_A) / IP(src=dst_ip, dst=src_ip) / TCP(
                sport=dport, dport=sport, seq=seq_s, ack=seq_c, flags="PA") / Raw(data)
            seq_s += len(data)
        p.time = t
        t += 0.05
        pkts.append(p)
    return pkts


def _udp_pkt(src_ip, sport, dst_ip, dport, data, t=1700000000.0, from_a=True):
    p = Ether(src=MAC_A if from_a else MAC_B, dst=MAC_B if from_a else MAC_A) / IP(
        src=src_ip, dst=dst_ip) / UDP(sport=sport, dport=dport) / Raw(data)
    p.time = t
    return p


def _pad_pkcs7(data: bytes, block_size: int) -> bytes:
    pad = block_size - (len(data) % block_size)
    return data + bytes([pad]) * pad


def _des_encrypt_cbc(key: bytes, iv: bytes, pt: bytes) -> bytes:
    # Use modules.decryptor's pure-Python DES block in reverse subkey order for encryption
    from modules.decryptor import _DES_E, _DES_FP, _DES_IP, _DES_P, _DES_S, _des_subkeys, _permute
    subkeys = _des_subkeys(key)
    padded = _pad_pkcs7(pt, 8)
    out = bytearray()
    prev = iv
    for i in range(0, len(padded), 8):
        blk = bytes(a ^ b for a, b in zip(padded[i:i + 8], prev))
        v = _permute(int.from_bytes(blk, "big"), _DES_IP, 64)
        l, r = v >> 32, v & 0xFFFFFFFF
        for sk in subkeys:
            exp = _permute(r, _DES_E, 32) ^ sk
            s_out = 0
            for j in range(8):
                chunk = (exp >> (42 - j * 6)) & 0x3F
                row = ((chunk >> 4) & 2) | (chunk & 1)
                col = (chunk >> 1) & 0x0F
                s_out = (s_out << 4) | _DES_S[j][row][col]
            f_res = _permute(s_out, _DES_P, 32)
            l, r = r, l ^ f_res
        enc = _permute((r << 32) | l, _DES_FP, 64).to_bytes(8, "big")
        out.extend(enc)
        prev = enc
    return bytes(out)


def _tls_hs(hs_type: int, body: bytes) -> bytes:
    return bytes([hs_type]) + len(body).to_bytes(3, "big") + body


def _tls_rec(ctype: int, ver: int, body: bytes) -> bytes:
    return struct.pack(">BHH", ctype, ver, len(body)) + body


def _build_client_hello(client_random: bytes, ciphers: list, sni: str, tls13: bool = False) -> bytes:
    exts = bytearray()
    sni_b = sni.encode("ascii")
    sni_ext = struct.pack(">HBH", len(sni_b) + 3, 0, len(sni_b)) + sni_b
    exts += struct.pack(">HH", 0x0000, len(sni_ext)) + sni_ext
    if tls13:
        sv = struct.pack(">BH", 2, 0x0304)
        exts += struct.pack(">HH", 0x002B, len(sv)) + sv
    cs_bytes = b"".join(struct.pack(">H", c) for c in ciphers)
    body = (
        struct.pack(">H", 0x0303)
        + client_random
        + b"\x00"
        + struct.pack(">H", len(cs_bytes))
        + cs_bytes
        + b"\x01\x00"
        + struct.pack(">H", len(exts))
        + bytes(exts)
    )
    return _tls_rec(22, 0x0301, _tls_hs(1, body))


def _build_server_hello(server_random: bytes, cipher: int, ver: int = 0x0303, tls13: bool = False) -> bytes:
    exts = b""
    if tls13:
        exts = struct.pack(">HHH", 0x002B, 2, 0x0304)
    body = (
        struct.pack(">H", 0x0303 if tls13 else ver)
        + server_random
        + b"\x00"
        + struct.pack(">HB", cipher, 0)
        + (struct.pack(">H", len(exts)) + exts if exts else b"")
    )
    return _tls_rec(22, 0x0303 if tls13 else ver, _tls_hs(2, body))


def build_all():
    os.makedirs(OUT_DIR, exist_ok=True)
    keylog_lines = []
    keys_json = {
        "rc4": [],
        "des": [],
        "aes-ecb": [],
        "aes-cbc": [],
        "esp_sa": [],
    }

    # 1. SMTP AUTH + MIME + STARTTLS
    b64_plain = base64.b64encode(b"\x00alice@corp.local\x00Sup3rS3cret!").decode()
    b64_body = base64.b64encode(b"Quarterly budget report attached. FLAG{smtp_mime_decoded}").decode()
    s1 = _tcp_stream("10.10.0.10", 41001, "10.10.0.25", 587, [
        (False, b"220 mail.corp.local ESMTP Postfix\r\n"),
        (True, b"EHLO workstation01.corp.local\r\n"),
        (False, b"250-mail.corp.local\r\n250 AUTH PLAIN LOGIN\r\n"),
        (True, b"VRFY admin\r\n"),
        (False, b"250 2.1.5 Ok\r\n"),
        (True, f"AUTH PLAIN {b64_plain}\r\n".encode()),
        (False, b"235 2.7.0 Authentication successful\r\n"),
        (True, b"MAIL FROM:<alice@corp.local>\r\nRCPT TO:<bob@corp.local>\r\nDATA\r\n"),
        (False, b"354 End data with <CR><LF>.<CR><LF>\r\n"),
        (True, (
            "From: alice@corp.local\r\nTo: bob@corp.local\r\n"
            "Subject: Budget Q4\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            f"{b64_body}\r\n.\r\n"
        ).encode()),
        (False, b"250 2.0.0 Ok: queued\r\n"),
        (True, b"QUIT\r\n"),
    ])
    u_b64 = base64.b64encode(b"carlos@corp.local").decode()
    p_b64 = base64.b64encode(b"SmtpLoginPass99").decode()
    ch = _build_client_hello(b"\x11" * 32, [0xC02F], "mail.corp.local")
    s2 = _tcp_stream("10.10.0.11", 41002, "10.10.0.25", 25, [
        (False, b"220 mail.corp.local ESMTP\r\n"),
        (True, b"EHLO laptop02.corp.local\r\n"),
        (False, b"250-STARTTLS\r\n250 AUTH LOGIN\r\n"),
        (True, f"AUTH LOGIN\r\n{u_b64}\r\n{p_b64}\r\n".encode()),
        (False, b"235 Authentication succeeded\r\n"),
        (True, b"STARTTLS\r\n"),
        (False, b"220 2.0.0 Ready to start TLS\r\n"),
        (True, ch),
    ], t0=1700000010.0)
    wrpcap(os.path.join(OUT_DIR, "01_smtp_auth_starttls.pcap"), s1 + s2)

    # 2. Weak encodings & XOR
    p_b64_msg = base64.b64encode(b"Secret exfil channel over TCP: FLAG{base64_auto_decoded}")
    p_hex_msg = b"Another hidden command string: FLAG{hex_auto_decoded}".hex().encode()
    p_rot13 = b"Frperg zrffntr va EBG13 sbe grfgvat SYNT{ebg13_nhgb_qrpbqrq}"
    p_xor1 = xor_bytes(b"Single byte XOR secret payload: FLAG{xor_1byte_cracked}", b"\x42")
    p_xork = xor_bytes(
        b"Repeating key XOR payload with enough English text for frequency recovery! FLAG{xor_multi_cracked}",
        b"KEY7",
    )
    pkts_02 = (
        _tcp_stream("10.20.0.5", 50001, "10.20.0.99", 9001, [(True, p_b64_msg)])
        + _tcp_stream("10.20.0.5", 50002, "10.20.0.99", 9002, [(True, p_hex_msg)], t0=1700000001.0)
        + _tcp_stream("10.20.0.5", 50003, "10.20.0.99", 9003, [(True, p_rot13)], t0=1700000002.0)
        + _tcp_stream("10.20.0.5", 50004, "10.20.0.99", 9004, [(True, p_xor1)], t0=1700000003.0)
        + _tcp_stream("10.20.0.5", 50005, "10.20.0.99", 9005, [(True, p_xork)], t0=1700000004.0)
    )
    wrpcap(os.path.join(OUT_DIR, "02_weak_encodings_xor.pcap"), pkts_02)

    # 3. Weak symmetric ciphers (RC4, DES-CBC, AES-128-ECB, AES-128-CBC)
    rc4_key = b"rc4weakkey123"
    des_key = b"DESKEY01"
    des_iv = b"\x11\x22\x33\x44\x55\x66\x77\x88"
    aes_key = b"0123456789ABCDEF"
    aes_iv = b"FEDCBA9876543210"
    keys_json["rc4"].append(rc4_key.hex())
    keys_json["des"].append({"algo": "des-cbc", "key": des_key.hex()})
    keys_json["aes-ecb"].append(aes_key.hex())
    keys_json["aes-cbc"].append(aes_key.hex())

    ct_rc4 = rc4_crypt(rc4_key, b"RC4 encrypted secret message: FLAG{rc4_decrypted}")
    ct_des = des_iv + _des_encrypt_cbc(des_key, des_iv, b"DES-CBC legacy message: FLAG{des_decrypted}")
    enc_ecb = Cipher(algorithms.AES(aes_key), modes.ECB()).encryptor()
    ct_ecb = enc_ecb.update(_pad_pkcs7(b"AES-ECB weak block cipher: FLAG{aes_ecb_decrypted}", 16)) + enc_ecb.finalize()
    enc_cbc = Cipher(algorithms.AES(aes_key), modes.CBC(aes_iv)).encryptor()
    ct_cbc = aes_iv + enc_cbc.update(_pad_pkcs7(b"AES-CBC secret payload: FLAG{aes_cbc_decrypted}", 16)) + enc_cbc.finalize()

    pkts_03 = (
        _tcp_stream("10.30.0.5", 51001, "10.30.0.99", 9101, [(True, ct_rc4)])
        + _tcp_stream("10.30.0.5", 51002, "10.30.0.99", 9102, [(True, ct_des)], t0=1700000001.0)
        + _tcp_stream("10.30.0.5", 51003, "10.30.0.99", 9103, [(True, ct_ecb)], t0=1700000002.0)
        + _tcp_stream("10.30.0.5", 51004, "10.30.0.99", 9104, [(True, ct_cbc)], t0=1700000003.0)
    )
    wrpcap(os.path.join(OUT_DIR, "03_weak_ciphers_rc4_des_aes.pcap"), pkts_03)

    # 4. TLS 1.0 (RC4) + TLS 1.2 non-PFS RSA (decryptable via RSA key & SSLKEYLOGFILE)
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open(os.path.join(OUT_DIR, "server_rsa.pem"), "wb") as f:
        f.write(priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))

    cr10 = os.urandom(32)
    sr10 = os.urandom(32)
    tls10_pkts = _tcp_stream("10.40.0.10", 52001, "10.40.0.20", 443, [
        (True, _build_client_hello(cr10, [0x0005], "legacy.corp.local")),
        (False, _build_server_hello(sr10, 0x0005, ver=0x0301)),
    ])

    cr12 = os.urandom(32)
    sr12 = os.urandom(32)
    pms = b"\x03\x03" + os.urandom(46)
    enc_pms = priv.public_key().encrypt(pms, asym_padding.PKCS1v15())
    cke_body = struct.pack(">H", len(enc_pms)) + enc_pms
    ms = _tls_prf(pms, b"master secret", cr12 + sr12, 48, hashlib.sha256)
    keylog_lines.append(f"CLIENT_RANDOM {cr12.hex()} {ms.hex()}")

    kb = _tls_prf(ms, b"key expansion", sr12 + cr12, 2 * (20 + 16 + 16), hashlib.sha256)
    ck, sk = kb[40:56], kb[56:72]
    rec_iv = os.urandom(16)
    http_req = b"GET /secret HTTP/1.1\r\nHost: rsa.corp.local\r\n\r\n"
    # Pad + 20-byte MAC placeholder (decryptor strips pad + mlen=20)
    pt_mac = http_req + b"\xaa" * 20
    pad_len = 16 - ((len(pt_mac) + 1) % 16)
    if pad_len == 16:
        pad_len = 0
    padded = pt_mac + bytes([pad_len]) * (pad_len + 1)
    enc12 = Cipher(algorithms.AES(ck), modes.CBC(rec_iv)).encryptor()
    app12 = _tls_rec(23, 0x0303, rec_iv + enc12.update(padded) + enc12.finalize())

    tls12_pkts = _tcp_stream("10.40.0.11", 52002, "10.40.0.21", 443, [
        (True, _build_client_hello(cr12, [0x002F], "rsa.corp.local")),
        (False, _build_server_hello(sr12, 0x002F, ver=0x0303)),
        (True, _tls_rec(22, 0x0303, _tls_hs(16, cke_body)) + app12),
    ], t0=1700000005.0)
    wrpcap(os.path.join(OUT_DIR, "04_tls_weak_10_12_rsa.pcap"), tls10_pkts + tls12_pkts)

    # 5. Modern TLS 1.3 (AES-256-GCM & ChaCha20-Poly1305) with SSLKEYLOGFILE
    cr13_a, sr13_a = os.urandom(32), os.urandom(32)
    c_sec_a, s_sec_a = os.urandom(48), os.urandom(48)
    keylog_lines.append(f"CLIENT_TRAFFIC_SECRET_0 {cr13_a.hex()} {c_sec_a.hex()}")
    keylog_lines.append(f"SERVER_TRAFFIC_SECRET_0 {cr13_a.hex()} {s_sec_a.hex()}")

    def _hkdf(sec, lbl, length, hcls):
        fl = b"tls13 " + lbl
        info = struct.pack(">H", length) + bytes([len(fl)]) + fl + b"\x00"
        return HKDFExpand(algorithm=hcls(), length=length, info=info).derive(sec)

    ck13 = _hkdf(c_sec_a, b"key", 32, hashes.SHA384)
    civ13 = _hkdf(c_sec_a, b"iv", 12, hashes.SHA384)
    sk13 = _hkdf(s_sec_a, b"key", 32, hashes.SHA384)
    siv13 = _hkdf(s_sec_a, b"iv", 12, hashes.SHA384)

    inner_req = b"GET /tls13 HTTP/1.1\r\nHost: modern.corp.local\r\n\r\n\x17"
    hdr_c = struct.pack(">BHH", 23, 0x0303, len(inner_req) + 16)
    ct_c = AESGCM(ck13).encrypt(civ13, inner_req, hdr_c)

    inner_resp = b"HTTP/1.1 200 OK\r\n\r\nFLAG{tls13_aes256_gcm_decrypted}\x17"
    hdr_s = struct.pack(">BHH", 23, 0x0303, len(inner_resp) + 16)
    ct_s = AESGCM(sk13).encrypt(siv13, inner_resp, hdr_s)

    tls13_pkts = _tcp_stream("10.50.0.10", 53001, "10.50.0.20", 443, [
        (True, _build_client_hello(cr13_a, [0x1302, 0x1303], "modern.corp.local", tls13=True)),
        (False, _build_server_hello(sr13_a, 0x1302, tls13=True)),
        (True, hdr_c + ct_c),
        (False, hdr_s + ct_s),
    ])

    cr13_b, sr13_b = os.urandom(32), os.urandom(32)
    c_sec_b = os.urandom(32)
    keylog_lines.append(f"CLIENT_TRAFFIC_SECRET_0 {cr13_b.hex()} {c_sec_b.hex()}")
    ck_ch = _hkdf(c_sec_b, b"key", 32, hashes.SHA256)
    civ_ch = _hkdf(c_sec_b, b"iv", 12, hashes.SHA256)
    inner_ch = b"POST /api HTTP/1.1\r\n\r\nFLAG{tls13_chacha20_decrypted}\x17"
    hdr_ch = struct.pack(">BHH", 23, 0x0303, len(inner_ch) + 16)
    ct_ch = ChaCha20Poly1305(ck_ch).encrypt(civ_ch, inner_ch, hdr_ch)
    tls13_ch_pkts = _tcp_stream("10.50.0.11", 53002, "10.50.0.21", 443, [
        (True, _build_client_hello(cr13_b, [0x1303], "chacha.corp.local", tls13=True)),
        (False, _build_server_hello(sr13_b, 0x1303, tls13=True)),
        (True, hdr_ch + ct_ch),
    ], t0=1700000005.0)
    wrpcap(os.path.join(OUT_DIR, "05_tls13_modern_chacha_gcm.pcap"), tls13_pkts + tls13_ch_pkts)

    # 6. VPN suite (IKEv1 Aggressive weak, IKEv2 strong, ESP decryptable, WG, OpenVPN cipher none, PPTP, L2TP, DNS leak)
    # IKEv1 Aggressive Mode (exchange=4) with 3DES (enc=5) + MD5 (hash=1) + DH-2 (grp=2)
    tv_attrs = (
        struct.pack(">HH", 0x8001, 5)
        + struct.pack(">HH", 0x8002, 1)
        + struct.pack(">HH", 0x8004, 2)
    )
    tr_hdr = struct.pack(">BBH", 0, 0, 8 + len(tv_attrs)) + struct.pack(">BBH", 1, 1, 0) + tv_attrs
    pr_hdr = struct.pack(">BBH", 0, 0, 8 + len(tr_hdr)) + struct.pack(">BBBB", 1, 1, 0, 1) + tr_hdr
    sa_body = struct.pack(">II", 1, 1) + pr_hdr
    sa_hdr = struct.pack(">BBH", 0, 0, 4 + len(sa_body)) + sa_body
    ikev1_agg = struct.pack(">QQBBBBII", 0x1122334455667788, 0, 1, 0x10, 4, 0, 0, 28 + len(sa_hdr)) + sa_hdr

    # IPsec ESP (SPI=0x11223344, seq=1) with AES-128-CBC + 12B ICV
    esp_key = b"ESP_AES_KEY_1234"
    esp_iv = b"0123456789abcdef"
    keys_json["esp_sa"].append({"spi": "0x11223344", "algo": "aes-cbc", "key": esp_key.hex(), "icv_len": 12})
    inner_ip = bytes(IP(src="10.99.0.1", dst="10.99.0.2", proto=1) / Raw(b"\x08\x00\x00\x00FLAG{esp_decrypted}"))
    esp_pt = inner_ip + b"\x00\x00" + bytes([2, 4])  # pad_len=2, next_hdr=4 (IPv4)
    # align to 16
    pad_needed = (16 - (len(inner_ip) + 2) % 16) % 16
    esp_pt = inner_ip + b"\x00" * pad_needed + bytes([pad_needed, 4])
    esp_enc = Cipher(algorithms.AES(esp_key), modes.CBC(esp_iv)).encryptor()
    esp_pkt = struct.pack(">II", 0x11223344, 1) + esp_iv + esp_enc.update(esp_pt) + esp_enc.finalize() + b"\xde\xad" * 6

    esp_scapy = Ether(src=MAC_A, dst=MAC_B) / IP(src="192.168.10.2", dst="198.51.100.5", proto=50) / Raw(esp_pkt)
    esp_scapy.time = 1700000001.0

    # WireGuard handshake init (148 B) + resp (92 B) + keepalive (32 B)
    wg_init = b"\x01\x00\x00\x00" + struct.pack("<I", 101) + b"\xaa" * 140
    wg_resp = b"\x02\x00\x00\x00" + struct.pack("<II", 202, 101) + b"\xbb" * 80
    wg_keep = b"\x04\x00\x00\x00" + struct.pack("<IQ", 202, 0) + b"\xcc" * 16

    # OpenVPN hard reset + unencrypted IPv4 data-v1 (cipher none)
    ovpn_hr = bytes([7 << 3]) + b"\x01\x02\x03\x04\x05\x06\x07\x08" + b"\x00" + struct.pack(">I", 1)
    ovpn_clear = bytes([6 << 3]) + bytes(IP(src="10.8.0.2", dst="10.8.0.1") / UDP(sport=12345, dport=53) / Raw(b"test"))

    # PPTP control (TCP 1723) + L2TP (UDP 1701)
    pptp_ctrl = struct.pack(">HHIH", 156, 1, 0x1A2B3C4D, 1) + b"\x00" * 146
    l2tp_ctrl = struct.pack(">HHHH", 0xC002, 16, 10, 0) + b"\x00" * 8

    pkts_06 = [
        _udp_pkt("192.168.10.2", 500, "198.51.100.5", 500, ikev1_agg, t=1700000000.0),
        esp_scapy,
        _udp_pkt("192.168.10.2", 51820, "198.51.100.6", 51820, wg_init, t=1700000002.0),
        _udp_pkt("198.51.100.6", 51820, "192.168.10.2", 51820, wg_resp, t=1700000002.1, from_a=False),
        _udp_pkt("192.168.10.2", 51820, "198.51.100.6", 51820, wg_keep, t=1700000002.2),
        _udp_pkt("192.168.10.2", 40000, "198.51.100.7", 1194, ovpn_hr, t=1700000003.0),
        _udp_pkt("192.168.10.2", 40000, "198.51.100.7", 1194, ovpn_clear, t=1700000003.1),
        _udp_pkt("192.168.10.2", 1701, "198.51.100.8", 1701, l2tp_ctrl, t=1700000004.0),
    ] + _tcp_stream("192.168.10.2", 45000, "198.51.100.9", 1723, [(True, pptp_ctrl)], t0=1700000005.0)
    wrpcap(os.path.join(OUT_DIR, "06_vpn_protocols_and_esp.pcap"), pkts_06)

    with open(os.path.join(OUT_DIR, "sslkeylog.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(keylog_lines) + "\n")
    with open(os.path.join(OUT_DIR, "keys.json"), "w", encoding="utf-8") as f:
        json.dump(keys_json, f, indent=2)
    print(f"Generated 6 PCAPs + keyfiles in {OUT_DIR}")


if __name__ == "__main__":
    build_all()
