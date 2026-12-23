import base64
import hashlib
import os
import struct

from modules.frames import Frame
from modules.tls_analysis import (analyze_frames_tls, parse_certificate,
                                  tls_findings)

CERT_DER = base64.b64decode(
    "MIIDKDCCAhCgAwIBAgIUL7b5Jfm46LM77nYk9mLAjy3lOJAwDQYJKoZIhvcNAQELBQAwFzEVMBMGA1UEAwwMZXZpbC5leGFtcGxlMB4XDTI2MTIyMzA5MzYwMFoXDTI2MTIyNDA5MzYwMFowFzEVMBMGA1UEAwwMZXZpbC5leGFtcGxlMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAng6EYxE3TxIpR0HCezwKIqLsYvHUdwtAXJZ7ixGC43T8LtS+iPPRcUhD+86tLkPqzjedA05hqqqnSFjGRB95tEUGTHKs8blRXUP66OUno/BdJorE+GMaC099rnx/R4gVRrq9EpSI4jdUTMl5vTbKF99kg21KUIrfCLmvYMDBOd3k1V0ef+l1rrbA5VsEAw+I9Jq1bk1FJBbfxX2UKbqkTmxKL6UmXSzLMUnX5IlYTDrgQ/0wIf5IQMaVyNuaJU92Q0lvcX/SWgASqXa/qba2u9nxF4f09E2F2VPAVi+CQCiHP834ph+8ImZGoFv+E/5IsPLCdNdmZf8F3yLYveNqrwIDAQABo2wwajAdBgNVHQ4EFgQU4cDdyI8tcODlJLwd/yrZPVhSGLswHwYDVR0jBBgwFoAU4cDdyI8tcODlJLwd/yrZPVhSGLswDwYDVR0TAQH/BAUwAwEB/zAXBgNVHREEEDAOggxldmlsLmV4YW1wbGUwDQYJKoZIhvcNAQELBQADggEBAFDf3f5VUsQwPTnqx5/WuoPN5+kq3wdYgEyM263HLxFRj82L9qS5KlatfKD9E2gZEdsHXGKQfwB3B2RilSW4g5IvMyH4L0NM+mYDy8SyebC11enkSbxQYiIBSk3gqxHOpdvVJ0gMp8FI/26dVFaXUUK2GoEdPQC/mePbypQG2P6/so3WX6qFGzqejtFbR57zsPEWIKw5WfsxyLRRBwOYR/4mzYJcf/dRWVcK6kwQrNJwhH15dcMPQoVTn4x4i1EKSNs/A8FXPGpFWoSTxpr1kGuQ3bhuFDXO/grr4GE4+oVQMAXad+IuhmosfobQA0Ze1Mddk4LEnAFsSmQvBYJTM1I=")


def record(msg_type, body):
    handshake = bytes([msg_type]) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def client_hello():
    ciphers = [0x1301, 0x1302, 0xC02F]
    sni = b"evil.example"
    sni_ext = struct.pack(">HBH", len(sni) + 3, 0, len(sni)) + sni
    extensions = b""
    for ext_type, ext_body in [
            (0, sni_ext),
            (10, struct.pack(">HHHH", 6, 0x001D, 0x0017, 0x0018)),
            (11, bytes([3, 0, 1, 2])),
            (16, struct.pack(">H", 3) + bytes([2]) + b"h2"),
            (43, bytes([4]) + struct.pack(">HH", 0x0304, 0x0303))]:
        extensions += struct.pack(">HH", ext_type, len(ext_body)) + ext_body
    body = struct.pack(">H", 0x0303) + bytes(32) + bytes([0])
    body += struct.pack(">H", len(ciphers) * 2)
    body += b"".join(struct.pack(">H", c) for c in ciphers)
    body += bytes([1, 0])
    body += struct.pack(">H", len(extensions)) + extensions
    return record(1, body)


def server_hello():
    extensions = struct.pack(">HHH", 43, 2, 0x0304)
    body = struct.pack(">H", 0x0303) + bytes(32) + bytes([0])
    body += struct.pack(">H", 0x1301) + bytes([0])
    body += struct.pack(">H", len(extensions)) + extensions
    return record(2, body)


def certificate_message():
    der = CERT_DER
    body = (len(der) + 3).to_bytes(3, "big") + \
        len(der).to_bytes(3, "big") + der
    return record(11, body)


def make_frame(payload, src, dst, sport, dport, when=1798761600.0):
    frame = Frame()
    frame.time = when
    frame.ip_src, frame.ip_dst = src, dst
    frame.tcp_sport, frame.tcp_dport = sport, dport
    frame.payload = payload
    frame.payload_len = len(payload)
    return frame


def test_native_ja3_ja4_and_sni():
    frames = [make_frame(client_hello(), "192.0.2.66", "192.0.2.10",
                         40000, 443)]
    data = analyze_frames_tls(frames)
    client = data["clients"][0]
    expected = hashlib.md5(
        b"771,4865-4866-49199,0-10-11-16-43,29-23-24,0-1-2"
    ).hexdigest()
    assert client["ja3"] == expected
    assert client["ja4"].startswith("t13d0305h2_")
    assert client["sni"] == "evil.example"


def test_native_ja3s():
    frames = [make_frame(server_hello(), "192.0.2.10", "192.0.2.66",
                         443, 40000)]
    data = analyze_frames_tls(frames)
    server = data["servers"][0]
    expected = hashlib.md5(b"771,4865,43").hexdigest()
    assert server["ja3s"] == expected


def test_certificate_parse_and_expired_self_signed():
    der = CERT_DER
    cert = parse_certificate(der)
    assert cert["cn"] == "evil.example"
    assert cert["issuer_cn"] == "evil.example"
    assert cert["sans"] == ["evil.example"]
    frames = [
        make_frame(client_hello(), "192.0.2.66", "192.0.2.10",
                   40000, 443),
        make_frame(certificate_message(), "192.0.2.10", "192.0.2.66",
                   443, 40000),
    ]
    findings, _data = tls_findings(frames)
    assert "tls_certificate" in [f.pattern for f in findings]
