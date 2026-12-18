import os

from scapy.all import ARP, BOOTP, DHCP, DNS, DNSQR, DNSRR, Ether, IP, Raw, TCP, UDP

from modules import capture, extractable, story

MAC_A = "aa:bb:cc:00:00:01"
MAC_B = "aa:bb:cc:00:00:02"
MAC_C = "aa:bb:cc:00:00:03"


def tcp_pkt(src, sport, dst, dport, payload, mac=MAC_A, t=1000.0):
    p = Ether(src=mac, dst=MAC_B) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport) / Raw(payload)
    p.time = t
    return p


def test_eta_estimate():
    assert capture.eta_seconds(500, 1000, 10) == 10
    assert capture.eta_seconds(1000, 1000, 10) == 0
    assert capture.eta_seconds(0, 1000, 10) is None
    assert "estimate" in capture.format_eta(500, 1000, 10, 100)


def test_extractable_order_and_safe_extract(tmp_path):
    exe = b"MZ" + b"\x00" * 100
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 50
    txt = b"hola mundo\n" * 5
    pkts = [
        tcp_pkt("10.0.0.2", 80, "10.0.0.1", 40000,
                b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=../evil.exe\r\n"
                b"Content-Length: " + str(len(exe)).encode() + b"\r\n\r\n" + exe, mac=MAC_B),
        tcp_pkt("10.0.0.1", 40001, "10.0.0.2", 80, b"GET /foto.png HTTP/1.1\r\nHost: x\r\n\r\n"),
        tcp_pkt("10.0.0.2", 80, "10.0.0.1", 40001,
                b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: "
                + str(len(png)).encode() + b"\r\n\r\n" + png, mac=MAC_B, t=1001),
        tcp_pkt("10.0.0.1", 40002, "10.0.0.2", 80, b"GET /nota.txt HTTP/1.1\r\nHost: x\r\n\r\n", t=1001),
        tcp_pkt("10.0.0.2", 80, "10.0.0.1", 40002,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                + str(len(txt)).encode() + b"\r\n\r\n" + txt, mac=MAC_B, t=1002),
    ]
    # request for exe in its own stream
    pkts.append(tcp_pkt("10.0.0.1", 40000, "10.0.0.2", 80,
                        b"GET /evil.exe HTTP/1.1\r\nHost: x\r\n\r\n"))
    files = extractable.collect(pkts)
    cats = [f["category"] for f in files]
    assert cats[0] == "executable"
    assert cats.index("image") < cats.index("text")
    assert all(len(f["sha256"]) == 64 for f in files)
    assert "can be extracted" in extractable.format_list(files)
    assert extractable.parse_selection("1,3", len(files)) == [1, 3]
    assert extractable.parse_selection("all", len(files)) == list(range(1, len(files) + 1))
    written = extractable.extract(files, [1], str(tmp_path))
    assert len(written) == 1
    assert os.path.dirname(os.path.realpath(written[0])) == os.path.realpath(str(tmp_path))
    assert not os.access(written[0], os.X_OK)


def test_arp_spoof_thresholds():
    pkts = []
    # owner of .5
    p = Ether(src=MAC_B) / ARP(op=2, hwsrc=MAC_B, psrc="10.0.0.5", hwdst=MAC_A, pdst="10.0.0.1")
    p.time = 1000; pkts.append(p)
    # attacker .9 claims .5 three times: suspicion, not confirmed
    for i in range(3):
        p = Ether(src=MAC_C) / IP(src="10.0.0.9", dst="10.0.0.1") / UDP(sport=1234, dport=1234)
        p.time = 1000 + i; pkts.append(p)
        p = Ether(src=MAC_C) / ARP(op=2, hwsrc=MAC_C, psrc="10.0.0.5", hwdst=MAC_A, pdst="10.0.0.1")
        p.time = 1000 + i; pkts.append(p)
    _, findings, _, _ = story.analyze_packets(pkts)
    arp = [f for f in findings if f.pattern == "arp_spoofing"]
    assert arp and arp[0].confidence == "medium"
    # dozens: confirmed
    for i in range(25):
        p = Ether(src=MAC_C) / ARP(op=2, hwsrc=MAC_C, psrc="10.0.0.5", hwdst=MAC_A, pdst="10.0.0.1")
        p.time = 1010 + i; pkts.append(p)
    _, findings, _, _ = story.analyze_packets(pkts)
    arp = [f for f in findings if f.pattern == "arp_spoofing"]
    assert arp and arp[0].confidence == "high"


def test_dns_spoofing_contradictory():
    q = Ether(src=MAC_A) / IP(src="10.0.0.1", dst="10.0.0.53") / UDP(sport=53000, dport=53) / \
        DNS(id=0x1234, rd=1, qd=DNSQR(qname="banco.example", qtype="A"))
    q.time = 1000
    pkts = [q]
    for mac, ip, answer in ((MAC_B, "10.0.0.53", "1.2.3.4"), (MAC_C, "10.0.0.53", "6.6.6.6")):
        r = Ether(src=mac) / IP(src=ip, dst="10.0.0.1") / UDP(sport=53, dport=53000) / \
            DNS(id=0x1234, qr=1, qd=DNSQR(qname="banco.example", qtype="A"),
                an=DNSRR(rrname="banco.example", type="A", rdata=answer, ttl=300))
        r.time = 1001
        pkts.append(r)
    _, findings, _, _ = story.analyze_packets(pkts)
    assert any(f.pattern == "dns_spoofing" for f in findings)


def test_dhcp_rogue_same_xid():
    pkts = []
    for mac, ip in ((MAC_B, "10.0.0.10"), (MAC_C, "10.0.0.99")):
        p = Ether(src=mac) / IP(src=ip, dst="255.255.255.255") / UDP(sport=67, dport=68) / \
            BOOTP(op=2, xid=0xABCD, yiaddr="10.0.0.50", siaddr=ip) / \
            DHCP(options=[("message-type", 2), "end"])
        p.time = 1000
        pkts.append(p)
    _, findings, _, _ = story.analyze_packets(pkts)
    assert any(f.pattern == "dhcp_rogue" for f in findings)


def test_pop3_mail_body_readable():
    server = (b"+OK listo\r\nFrom: ana@oficina.lan\r\nTo: luis@oficina.lan\r\n"
              b"Subject: Informe\r\n\r\nEl cuerpo secreto del correo POP3.\r\n.\r\n")
    pkts = [
        tcp_pkt("10.0.0.1", 40000, "10.0.0.13", 110, b"USER luis\r\nRETR 1\r\n"),
        tcp_pkt("10.0.0.13", 110, "10.0.0.1", 40000, server, mac=MAC_B, t=1001),
    ]
    text, _, _, mails = story.analyze_packets(pkts)
    assert mails and mails[0]["proto"] == "POP3"
    assert "cuerpo secreto" in text
    assert "Informe" in text


def test_aggregate_findings_no_identical_duplicates():
    from modules import Finding, aggregate_findings
    findings = [
        Finding(title="POP3 credential intercepted (USER/PASS)",
                description="Cleartext POP3 login.",
                severity="critical", confidence="high", module="creds",
                evidence=f"10.0.0.{i} -> 10.0.0.13", pattern="cleartext_pop3",
                interpretation="Cleartext | POP3 USER/PASS | legacy clients")
        for i in range(1, 32)
    ] + [
        Finding(title="Possible ARP Spoofing detected for IP 10.0.0.1",
                description="Multiple MACs claim the IP.",
                severity="critical", confidence="high", module="layer2",
                evidence="MACs observed: aa:bb:cc:00:00:01",
                pattern="arp_spoof",
                interpretation="ARP poisoning | multiple MACs | failover")
        for _ in range(3)
    ]
    out = aggregate_findings(findings)
    assert len(out) == 4  # 31 POP3 aggregated to 1, 3 ARP stay individual
    pop3 = next(f for f in out if f.pattern == "cleartext_pop3")
    assert pop3.count == 31
    assert "All these devices expose credentials" in pop3.title
    assert "(x31)" in pop3.title
    assert "10.0.0.1" in pop3.devices
    # Idempotent: aggregating again does not re-duplicate or recount.
    again = aggregate_findings(out)
    assert len(again) == 4
    assert next(f for f in again if f.pattern == "cleartext_pop3").count == 31


def test_blacklist_summary_first():
    import pytest
    from modules import story as story_mod
    path = "/home/hatch/workspace/user/files/donde_esta_wally.pcap"
    if not os.path.exists(path):
        pytest.skip("local capture fixture is not in the repository")
    text, _, _, _ = story_mod.analyze(path)
    # SIMPLIFIED (plain words) first, then the blacklist summary,
    # both before the auditor detail.
    assert text.splitlines()[0] == "SIMPLIFIED"
    assert text.index("SIMPLIFIED") < text.index("SUMMARY - DEVICES")
    assert text.index("SUMMARY - DEVICES") < text.index("CAPTURE STORY")
    # Simplified now lists every domain, so the summary sits after
    # it; check the summary section itself, before the story.
    head = text.split("CAPTURE STORY")[0].splitlines()
    assert any("[DANGEROUS] supposed IMPRESORA-02" in ln for ln in head)
    assert any("[NORMAL]" in ln for ln in head)
    # One summary line per device: no device repeated in the summary.
    summary = [ln for ln in head if ln.startswith("[")]
    macs = [ln.split("MAC ")[1].split(")")[0] for ln in summary if "MAC " in ln]
    assert len(macs) == len(set(macs))


def test_aggregation_threshold_ten():
    from modules import Finding, aggregate_findings
    def make(n):
        return [Finding(title="POP3 credential intercepted (USER/PASS)",
                        description="Cleartext POP3 login.",
                        severity="critical", confidence="high", module="creds",
                        evidence=f"10.0.0.{i} -> 10.0.0.13",
                        pattern="cleartext_pop3",
                        interpretation="Cleartext | POP3 USER/PASS | legacy")
                for i in range(1, n + 1)]
    assert len(aggregate_findings(make(10))) == 10
    out = aggregate_findings(make(11))
    assert len(out) == 1
    assert "All these devices expose credentials" in out[0].title
    assert out[0].count == 11
    assert "10.0.0.1" in out[0].devices
    assert "there is more in the full-data Markdown" in out[0].description
