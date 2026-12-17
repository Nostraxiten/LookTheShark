"""Precision shapes: ACK probe, zombie/idle scan, botnet/C2 beacon.

Named with honest confidence, never affirmed from shape alone;
legitimate periodic services must not become C2."""
from modules.frames import Frame
from modules.story import analyze_packets

ATK = "aa:bb:cc:dd:ee:01"
ZOMBIE_MAC = "aa:bb:cc:dd:ee:02"


def tcp(when, src, dst, sport, dport, flags, seq=0, mac=ATK,
        payload=b"", ip_id=1):
    fr = Frame()
    fr.time = when
    fr.eth_src, fr.eth_dst, fr.eth_type = mac, ZOMBIE_MAC, 0x0800
    fr.ip_src, fr.ip_dst, fr.ip_proto, fr.ip_id = src, dst, 6, ip_id
    fr.tcp_sport, fr.tcp_dport = sport, dport
    fr.tcp_flags, fr.tcp_seq = flags, seq
    fr.payload, fr.payload_len = payload, len(payload)
    return fr


def patterns(frames):
    _text, findings, _d, _m = analyze_packets(frames)
    return {f.pattern: f for f in findings}


def test_ack_probe_shape_named_low_not_confirmed():
    frames = [tcp(1000 + i * 0.1, "10.0.0.5", "10.0.0.9",
                  47104 + i, 80, 0x10) for i in range(2)]
    found = patterns(frames)
    assert "ack_probe" in found
    assert found["ack_probe"].confidence == "low"
    assert "not confirmed" in found["ack_probe"].title


def test_normal_connection_acks_are_not_ack_probes():
    frames = [tcp(1000, "10.0.0.5", "10.0.0.9", 40000, 443, 0x02,
                  seq=12345)]
    frames += [tcp(1001 + i, "10.0.0.5", "10.0.0.9", 40000, 443,
                   0x10, seq=12346 + i) for i in range(5)]
    assert "ack_probe" not in patterns(frames)


def _zombie_frames(spoofed=True, unit_ids=True):
    frames = []
    for i in range(6):
        frames.append(tcp(1000 + i * 0.03, "10.0.0.5", "10.0.0.7",
                          47517 + i, 2869, 0x12, seq=100 + i))
        frames.append(tcp(1000 + i * 0.03 + 0.001, "10.0.0.7",
                          "10.0.0.5", 2869, 47517 + i, 0x04,
                          mac=ZOMBIE_MAC,
                          ip_id=120 + i if unit_ids else 120 + i * 7))
    if spoofed:
        frames.append(tcp(1001, "10.0.0.7", "10.0.0.9", 2869, 80,
                          0x02, seq=999))
    # attacker's own traffic so its usual address is known
    frames += [tcp(999 + i * 0.01, "10.0.0.5", "10.0.0.9", 40000,
                   443, 0x02, seq=555) for i in range(3)]
    return frames


def test_zombie_scan_all_three_legs_named_possible():
    found = patterns(_zombie_frames())
    assert "zombie_scan" in found
    assert found["zombie_scan"].confidence == "medium"
    assert "Possible" in found["zombie_scan"].title


def test_zombie_without_spoofed_leg_not_claimed():
    assert "zombie_scan" not in patterns(_zombie_frames(spoofed=False))


def test_zombie_without_unit_ip_ids_not_claimed():
    assert "zombie_scan" not in patterns(_zombie_frames(unit_ids=False))


def _beacon(host, mac, dst, count=20, period=10.0, size=120,
            start=1000.0):
    return [tcp(start + i * period, host, dst, 40000, 443, 0x18,
                seq=1000 + i, mac=mac,
                payload=b"\x17\x03\x03" + b"\x00" * (size - 3))
            for i in range(count)]


def test_botnet_fleet_same_destination_same_clock():
    frames = []
    for n in range(3):
        frames += _beacon(f"10.0.0.{10 + n}",
                          f"aa:bb:cc:dd:ee:1{n}", "203.0.113.7")
    found = patterns(frames)
    assert "botnet_beacon" in found
    assert found["botnet_beacon"].confidence == "medium"


def test_single_periodic_client_is_not_c2():
    # Short-lived periodic client: regularity only, no extra signals
    # sustained enough to raise C2.
    frames = _beacon("10.0.0.10", ATK, "203.0.113.7", count=9)
    found = patterns(frames)
    assert "periodic_beacon" in found
    assert "c2_beacon" not in found
    assert "botnet_beacon" not in found


def test_single_host_c2_needs_all_independent_signals():
    frames = _beacon("10.0.0.10", ATK, "203.0.113.7", count=20)
    found = patterns(frames)
    assert "c2_beacon" in found
    assert "possible" in found["c2_beacon"].description.lower()
