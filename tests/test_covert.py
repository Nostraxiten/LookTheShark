"""Generic covert-channel hunt: constant identifiers, rare options,
orderable fragments, XOR only when the key is in the capture.
Synthetic case built for this test, distinct from any external pcap.
"""
import random

_rng = random.Random(20261216)


def urandom(n):
    return _rng.randbytes(n)
import struct

from modules.covert import hunt
from modules.frames import Frame
from modules.story import analyze_packets

MAC = "aa:bb:cc:dd:ee:01"


def frame(udp=None, tcp=None, proto=-1, payload=b"", when=1000.0,
          src="10.0.0.5", dst="10.0.0.9", options=(), dns_qname=""):
    fr = Frame()
    fr.time = when
    fr.eth_src, fr.eth_dst, fr.eth_type = MAC, "aa:bb:cc:dd:ee:02", 0x0800
    fr.ip_src, fr.ip_dst = src, dst
    fr.ip_proto = proto
    if udp:
        fr.udp_sport, fr.udp_dport = 40000, udp
    if tcp:
        fr.tcp_sport, fr.tcp_dport = 40000, tcp
        fr.tcp_flags = 0x18
    fr.payload, fr.payload_len = payload, len(payload)
    fr.options = options
    fr.dns_qname = dns_qname
    return fr


def xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def test_xor_decrypted_only_with_key_in_capture():
    key = b"zebra-42"
    plaintext = (b"meet at the old bridge at dawn and bring "
                 b"FLAG{synthetic_covert_hunt_works}")
    chunks = [plaintext[i:i + 18] for i in range(0, len(plaintext), 18)]
    packets = []
    # Key hiding in an anomalous place: a rare UDP port, labelled.
    packets.append(frame(udp=9997, payload=b"note xor-key: zebra-42 ok",
                         when=999.0))
    # Orderable fragments, shuffled, constant identifier among noise.
    order = list(range(len(chunks)))[::-1]
    for n, idx in enumerate(order):
        payload = b"K7X9" + bytes([idx + 1]) + xor(chunks[idx], key) \
            + urandom(6)
        packets.append(frame(udp=9999, payload=payload, when=1000 + n))
    # Enough random-looking payloads for the constant identifier shape.
    for n in range(6):
        packets.append(frame(udp=9999, when=1010 + n,
                             payload=b"K7X9" + urandom(40)))
    findings = hunt(packets)
    kinds = {f["kind"] for f in findings}
    assert "constant_identifier" in kinds
    decrypted = [f for f in findings if f["kind"] == "xor_decrypted"]
    assert decrypted, findings
    assert "old bridge" in decrypted[0]["decrypted"] or \
        "FLAG{synthetic_covert_hunt_works}" in decrypted[0]["decrypted"]
    assert "key" in decrypted[0]["evidence"]


def test_encrypted_without_key_counted_not_invented():
    packets = [frame(udp=9998, payload=urandom(64), when=1000 + i)
               for i in range(8)]
    findings = hunt(packets)
    kinds = {f["kind"] for f in findings}
    assert "xor_decrypted" not in kinds
    assert "encrypted_no_key" in kinds
    item = [f for f in findings if f["kind"] == "encrypted_no_key"][0]
    assert "no key" in item["title"]
    assert item["decrypted"] == ""


def test_rare_experimental_options_named():
    packets = [
        frame(tcp=443, payload=b"\x16\x03\x03\x00\x10" + b"\x00" * 16,
              options=(("tcp", 254),)),
        frame(udp=67, payload=b"\x00" * 240, options=(("dhcp", 224),),
              when=1001.0),
        frame(udp=123, payload=bytes([0x23, 2]) + b"\x00" * 46
              + struct.pack(">HH", 0x9999, 8) + b"\x01\x02\x03\x04",
              options=(("ntpext", 0x9999),), when=1002.0),
    ]
    findings = hunt(packets)
    rare = [f for f in findings if f["kind"] == "rare_option"]
    assert len(rare) >= 3
    assert any("experimental" in f["title"] for f in rare)


def test_distributed_dns_labels_across_identities():
    packets = []
    for i in range(30):
        label = urandom(10).hex()
        packets.append(frame(
            udp=53, when=1000 + i, src=f"10.0.1.{i + 1}",
            payload=b"\x00" * 12, dns_qname=f"{label}.cdn-example.net"))
    findings = hunt(packets)
    assert any(f["kind"] == "covert_dns_distributed" for f in findings)


def test_story_shows_covert_section():
    key = b"zebra-42"
    plaintext = b"the package is under the third bench FLAG{story_covert_ok}"
    packets = [frame(udp=9997, payload=b"xor-key: zebra-42", when=999.0),
               frame(udp=9999, payload=xor(plaintext, key), when=1000.0)]
    packets += [frame(udp=9999, payload=urandom(48), when=1001 + i)
                for i in range(5)]
    text, findings, _devices, _mails = analyze_packets(packets)
    assert "COVERT CHANNEL HUNT" in text
    assert "FLAG{story_covert_ok}" in text
    assert any(f.pattern == "xor_decrypted_covert" for f in findings)


def test_tcp_option_content_key_decrypts_icmp_fragments():
    # Key hides as raw content of a rare TCP option; ciphertext rides
    # as orderable ICMP echo fragments under a constant identifier,
    # each chunk followed by ping-like padding.
    key = b"mango-7"
    plaintext = b"the spare key is under the mat FLAG{option_key_icmp_ok}"
    chunks = [plaintext[i:i + 6] for i in range(0, len(plaintext), 6)]
    packets = [frame(tcp=23825, payload=b"", when=999.0,
                     options=(("tcp", 253),))]
    packets[0].option_values = (("tcp", 253, key),)
    packets[0].tcp_flags = 0x02
    for idx, chunk in enumerate(chunks):
        fr = frame(proto=1, when=1000 + idx,
                   payload=xor(chunk, key) + bytes(range(0x10, 0x30)))
        fr.icmp_type, fr.icmp_id, fr.icmp_seq = 8, 0xBEEF, idx
        packets.append(fr)
    # Random-ID echo noise so the constant identifier stands out.
    for i in range(40):
        fr = frame(proto=1, when=1100 + i, payload=urandom(32))
        fr.icmp_type, fr.icmp_id, fr.icmp_seq = 8, 1000 + i * 37, i
        packets.append(fr)
    findings = hunt(packets)
    kinds = {f["kind"] for f in findings}
    assert "rare_option_content" in kinds
    assert "icmp_constant_id" in kinds
    decrypted = [f for f in findings if f["kind"] == "xor_decrypted"]
    assert decrypted and "FLAG{option_key_icmp_ok}" in \
        decrypted[0]["decrypted"]
    assert "option" in decrypted[0]["evidence"]


def test_arp_padding_channel_named():
    packets = []
    message = b"arp padding carries this secret text ok"
    for i in range(6):
        fr = frame(when=1000 + i, payload=message[i * 7:(i + 1) * 7])
        fr.arp_op = 1
        fr.arp_hwsrc, fr.arp_psrc = MAC, "10.0.0.5"
        fr.arp_hwdst, fr.arp_pdst = "00:00:00:00:00:00", "10.0.0.9"
        fr.ip_src = fr.ip_dst = ""
        packets.append(fr)
    findings = hunt(packets)
    arp = [f for f in findings if f["kind"] == "arp_field_channel"]
    assert arp and "padding" in arp[0]["detail"]


def test_dns_labels_reassemble_across_identities():
    plaintext = b"dns labels reassemble into this FLAG{dns_reassembly_ok}"
    hexed = plaintext.hex()
    packets = []
    for i in range(0, len(hexed), 16):
        label = hexed[i:i + 16]
        packets.append(frame(
            udp=53, when=1000 + i, src=f"10.0.2.{i + 1}",
            payload=b"\x00" * 12, dns_qname=f"{label}.cdn-example.net"))
    findings = hunt(packets)
    done = [f for f in findings if f["kind"] == "dns_reassembled"]
    assert done and "FLAG{dns_reassembly_ok}" in done[0]["decrypted"]


def test_header_fields_carry_text():
    message = b"ip id field spells this out FLAG{header_field_ok}"
    packets = []
    for i, byte in enumerate(message):
        fr = frame(udp=9996, payload=b"x", when=1000 + i * 0.01)
        fr.ip_id = 0x4000 | byte
        fr.ip_ttl = 64
        packets.append(fr)
    findings = hunt(packets)
    done = [f for f in findings if f["kind"] == "header_field_channel"]
    assert done and "FLAG{header_field_ok}" in done[0]["decrypted"]


def test_ttl_and_window_lsb_channels():
    message = b"ttl bits FLAG{ttl_lsb_ok} done"
    bits = [(byte >> shift) & 1 for byte in message
            for shift in range(7, -1, -1)]
    packets = []
    for i, bit in enumerate(bits):
        fr = frame(tcp=9995, payload=b"x", when=1000 + i * 0.01)
        fr.ip_ttl = 64 | bit
        fr.tcp_window = 8192 | bit
        packets.append(fr)
    findings = hunt(packets)
    done = [f for f in findings if f["kind"] == "header_field_channel"]
    assert done and any("FLAG{ttl_lsb_ok}" in f["decrypted"]
                        for f in done)


def test_timing_channel_spells_flag():
    message = b"timing FLAG{timing_channel_ok} end"
    bits = [(byte >> shift) & 1 for byte in message
            for shift in range(7, -1, -1)]
    packets = []
    when = 1000.0
    for i, bit in enumerate(bits):
        fr = frame(udp=9994, payload=b"x", when=when)
        packets.append(fr)
        when += 0.30 if bit else 0.05
    packets.append(frame(udp=9994, payload=b"x", when=when))
    findings = hunt(packets)
    done = [f for f in findings if f["kind"] == "timing_channel"]
    assert done and "FLAG{timing_channel_ok}" in done[0]["decrypted"]


def test_hex_tokens_decoded_dns_and_joined_options():
    dns_flag = b"FLAG{0000000000000"
    packets = [frame(udp=53, payload=b"\x00" * 12, when=1000.0,
                     dns_qname=f"{dns_flag.hex()}.lab.test")]
    opt_flag = b"FLAG{go0dtry_not_hex_at_all_99}"
    hexed = opt_flag.hex().encode()
    for i, part in enumerate((hexed[:31], hexed[31:])):
        fr = frame(proto=60, when=1001.0 + i, src="fd00::1", dst="fd00::2")
        fr.ip_src = fr.ip_dst = ""
        fr.ip6_src, fr.ip6_dst, fr.ip6_next = "fd00::1", "fd00::2", 60
        fr.option_values = (("ipv6opt", 30, part),)
        packets.append(fr)
    findings = hunt(packets)
    decoded = [f for f in findings if f["kind"] == "hex_decoded"]
    texts = {f["decrypted"] for f in decoded}
    assert "FLAG{0000000000000" in texts
    assert "FLAG{go0dtry_not_hex_at_all_99}" in texts
    # Decoys are shown with context, never hidden.
    assert all("Decoy/placeholder context" in f["detail"]
               for f in decoded)


def test_ip_fragments_reassemble_reversed_flag():
    body = b"\x08\x00\x00\x00\xbe\xef\x00\x07" + \
        b"FLAG{0123456789abcdef0123456789abcdef}"[::-1] + b"\x00\x00"
    packets = []
    for i in range(0, len(body), 16):
        fr = frame(proto=1, when=1000.0 + i)
        fr.ip_id = 4242
        fr.ip_frag_offset = i
        fr.ip_frag_more = i + 16 < len(body)
        fr.ip_payload = body[i:i + 16]
        fr.payload = body[i:i + 16]
        packets.append(fr)
    findings = hunt(packets)
    done = [f for f in findings
            if f["kind"] == "ip_fragment_reassembled"]
    assert done and "FLAG{0123456789abcdef0123456789abcdef}" in \
        done[0]["decrypted"]
    assert "reversed" in done[0]["title"]
    assert "stronger candidate" in done[0]["detail"]


def test_timing_channel_icmp_flow_partial_flag():
    message = b"FLAG{NOPE"
    bits = [(byte >> shift) & 1 for byte in message
            for shift in range(7, -1, -1)] + [0, 1, 1, 1, 1, 1, 0]
    packets = []
    when = 1000.0
    for i, bit in enumerate(bits):
        fr = frame(proto=1, when=when, payload=b"\x10" * 32)
        fr.icmp_type, fr.icmp_id, fr.icmp_seq = 8, 1000 + i, i
        packets.append(fr)
        when += 0.08 if bit else 0.02
    fr = frame(proto=1, when=when, payload=b"\x10" * 32)
    fr.icmp_type, fr.icmp_seq = 8, len(bits)
    packets.append(fr)
    findings = hunt(packets)
    done = [f for f in findings if f["kind"] == "timing_channel"]
    assert done and done[0]["decrypted"] == "FLAG{NOPE"
    assert "incomplete final byte" in done[0]["detail"]
    assert "Decoy/placeholder context" in done[0]["detail"]


def test_short_xor_gibberish_not_claimed():
    # A key in the capture XORing random short payloads into lucky
    # printable gibberish is not a decryption claim.
    packets = [frame(udp=9997, payload=b"note xor-key: zebra-42 ok",
                     when=999.0)]
    for i in range(8):
        packets.append(frame(proto=1, when=1000.0 + i,
                             payload=urandom(8)))
    findings = hunt(packets)
    assert not [f for f in findings if f["kind"] == "xor_decrypted"]


def test_flag_candidates_summary_real_vs_decoys():
    packets = []
    # Decoy 1: hex in a DNS name, placeholder body.
    packets.append(frame(
        udp=53, payload=b"\x00" * 12, when=1000.0,
        dns_qname=f"{b'FLAG{0000000000000'.hex()}.lab.test"))
    # Decoy 2: hex joined across rare IPv6 options, self-describing.
    hexed = b"FLAG{go0dtry_not_hex_at_all_99}".hex().encode()
    for i, part in enumerate((hexed[:31], hexed[31:])):
        fr = frame(proto=60, when=1001.0 + i)
        fr.ip_src = fr.ip_dst = ""
        fr.ip6_src, fr.ip6_dst, fr.ip6_next = "fd00::1", "fd00::2", 60
        fr.option_values = (("ipv6opt", 30, part),)
        packets.append(fr)
    # Decoy 3: timing channel spelling FLAG{NOPE (partial).
    bits = [(byte >> shift) & 1 for byte in b"FLAG{NOPE"
            for shift in range(7, -1, -1)] + [0, 1, 1, 1, 1, 1, 0]
    when = 1010.0
    for i, bit in enumerate(bits):
        fr = frame(proto=1, when=when, payload=b"\x10" * 32)
        fr.icmp_type, fr.icmp_id, fr.icmp_seq = 8, 2000 + i, i
        packets.append(fr)
        when += 0.08 if bit else 0.02
    fr = frame(proto=1, when=when, payload=b"\x10" * 32)
    fr.icmp_type, fr.icmp_seq = 8, len(bits)
    packets.append(fr)
    # Real: IP fragments reassembling reversed into a hash-like flag.
    body = b"\x08\x00\x00\x00\xbe\xef\x00\x07" + \
        b"FLAG{0123456789abcdef0123456789abcdef}"[::-1] + b"\x00\x00"
    for i in range(0, len(body), 16):
        fr = frame(proto=1, when=1020.0 + i, src="10.0.0.7")
        fr.ip_id = 4242
        fr.ip_frag_offset = i
        fr.ip_frag_more = i + 16 < len(body)
        fr.ip_payload = body[i:i + 16]
        fr.payload = body[i:i + 16]
        packets.append(fr)
    text, _findings, _devices, _mails = analyze_packets(packets)
    assert "FLAG CANDIDATES" in text
    assert "possible lab flags: 4" in text
    assert "real flags: 1" in text
    assert "decoys: 3" in text
    assert "real flag: FLAG{0123456789abcdef0123456789abcdef}" in text
    assert "decoy content:" in text
    assert "FLAG{0000000000000" in text
    assert "FLAG{go0dtry_not_hex_at_all_99}" in text
    assert "FLAG{NOPE" in text


def test_plausible_flag_rejects_xor_gibberish():
    from modules.covert import _plausible_flag
    # Invented by XORing real traffic in a real spoof capture.
    assert not _plausible_flag("wz{wpr}")
    assert not _plausible_flag("c6{PT2}")
    assert not _plausible_flag("Utcp_tsaMgweIc{iEomAkCQ}")
    # True flags from the labs keep passing.
    assert _plausible_flag("FLAG{60ce252d862ad2406d6c270ad26ca646}")
    assert _plausible_flag("WALLY{r4y4s_r0j4s_y_bl4nc4s}")
    assert _plausible_flag(
        "FLAG{ntp_extension_fields_are_easy_to_overlook_7c91}")
    assert _plausible_flag("FLAG{synthetic_covert_hunt_works}")


def test_real_capture_constant_token_does_not_invent_flags():
    # Spoof-capture pattern: a constant token in known discovery
    # traffic (mDNS/5353, Spotify Connect/57621) plus random-looking
    # payloads elsewhere. XORing them must not affirm flags in a
    # capture that does not look synthetic.
    packets = []
    for i in range(12):
        packets.append(frame(udp=5353, when=1000 + i,
                             payload=b"SpotUdp0" + urandom(48)))
        packets.append(frame(udp=57621, when=2000 + i,
                             payload=b"SpotUdp0" + urandom(48)))
    for i in range(12):
        packets.append(frame(udp=9999, when=3000 + i,
                             payload=urandom(64)))
    findings = hunt(packets)  # not synthetic: strict
    assert not [f for f in findings if f["kind"] == "xor_decrypted"]
    assert not [f for f in findings if f.get("flag_text")]
    # Known discovery ports are not constant-identifier news either.
    assert not [f for f in findings
                if f["kind"] == "constant_identifier"
                and f["proto"] in ("UDP/5353", "UDP/57621")]


def test_weak_key_flag_needs_synthetic_or_strong_evidence():
    # Constant identifier as key + plausible flag: affirmed only
    # when the capture looks synthetic; in a real-looking capture
    # the same shape is counted, not claimed as a flag.
    _rng2 = random.Random(1)
    key = b"K7X9"
    plaintext = b"FLAG{constant_token_key_flag_ok}"
    packets = []
    for i in range(6):
        packets.append(frame(udp=9999, when=1000 + i,
                             payload=b"K7X9" + _rng2.randbytes(40)))
    chunks = [plaintext[i:i + 9]
              for i in range(0, len(plaintext), 9)]
    for i, chunk in enumerate(chunks):
        packets.append(frame(
            udp=9999, when=2000 + i,
            payload=b"K7X9" + bytes([i + 1]) + xor(chunk, key)
            + _rng2.randbytes(20)))
    strict = hunt(packets)
    assert not [f for f in strict if f.get("flag_text")]
    lab = hunt(packets, synthetic_suspect=True)
    assert any(f.get("flag_text") ==
               "FLAG{constant_token_key_flag_ok}" for f in lab)
