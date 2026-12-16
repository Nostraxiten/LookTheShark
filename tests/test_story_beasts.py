import os
import pytest
from modules.story import analyze

BASE = os.path.join(os.path.dirname(__file__), "..", "corpus", "beasts", "pcap_beasts")
CASES = {
    "01_enterprise_mixed_arp_spoof.pcap": "arp_conflict",
    "02_dns_covert_channel.pcap": "dns_exfiltration",
    "03_cleartext_credentials.pcap": "cleartext_http_credentials",
    "04_periodic_tls_beacon.pcap": "periodic_beacon",
    "05_http_bulk_transfer.pcap": "http_bulk_transfer",
}

@pytest.mark.parametrize("name,pattern", CASES.items())
def test_beast_case_detected(name, pattern):
    path = os.path.join(BASE, name)
    if not os.path.exists(path):
        pytest.skip("corpus beasts no presente")
    text, findings, devices, mails = analyze(path)
    assert pattern in [f.pattern for f in findings]
    assert "sends an SMTP email" not in text or mails
