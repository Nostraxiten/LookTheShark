from types import SimpleNamespace

from modules.credentials_plain import parse_generic_credentials, scan_cleartext_data


def pkt(payload=b"", layer="tcp", uri=None):
    p = SimpleNamespace(ip=SimpleNamespace(src="10.0.0.5", dst="10.1.0.9"))
    if payload:
        setattr(p, layer, SimpleNamespace(payload=payload.hex()))
    if uri:
        p.http = SimpleNamespace(request_uri=uri, request_full_uri="")
    return p


def test_user_pass_space_format():
    assert parse_generic_credentials("USER admin\r\nPASS secret123\r\n") == [
        {"user": "admin", "pass": "secret123"}]


def test_get_query_and_reversed_order():
    assert parse_generic_credentials("pass=plain&user=nox") == [
        {"user": "nox", "pass": "plain"}]


def test_secret_only_and_spanish_json():
    assert parse_generic_credentials("password=cleartext-token-123")[0]["pass"] \
        == "cleartext-token-123"
    assert parse_generic_credentials(
        '{"usuario":"ana","contraseña":"hola123"}') == [
        {"user": "ana", "pass": "hola123"}]


def test_colon_api_key_and_email_user():
    assert parse_generic_credentials("correo=ana@example.com clave: abc123") == [
        {"user": "ana@example.com", "pass": "abc123"}]
    assert parse_generic_credentials("api_key=abc123") == [
        {"user": "", "pass": "abc123"}]


def test_false_positives():
    assert parse_generic_credentials("compass=xyz password reset user guide") == []
    assert parse_generic_credentials("password= token=***") == []
    assert parse_generic_credentials("password=<password>") == []
    assert parse_generic_credentials("user=admin") == []


def test_scan_tcp_udp_and_uri_generic_records():
    packets = [
        pkt(b"USER admin\r\nPASS secret123\r\n"),
        pkt(b"token=udp-secret-1", layer="udp"),
        pkt(uri="/login?user=nox&pass=plain"),
    ]
    findings, records, _ = scan_cleartext_data(packets)
    assert [r["pass"] for r in records] == [
        "secret123", "udp-secret-1", "plain"]
    assert all(r["proto"] == "Cleartext (generic)" for r in records)
    assert all(f.pattern == "cleartext_creds" for f in findings)


def test_scan_binary_payload_ignored():
    findings, records, _ = scan_cleartext_data(
        [pkt(b"\x00\x01password=secret123\x00")])
    assert records == []
    assert findings == []
