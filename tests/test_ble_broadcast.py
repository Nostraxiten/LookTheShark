import struct

from modules.bluetooth import analyze_frames as analyze_bluetooth
from modules.frames import parse_frame
from modules.story import analyze_packets

ADV_AA = 0x8E89BED6
ADDR_WIRE = bytes.fromhex("edf19fcefbe0")
ADDR = "e0:fb:ce:9f:f1:ed"


def ll_packet(access_address, header, payload, channel=0, rf_pdu_type=0,
              when=1000.0):
    packet = struct.pack("<I", access_address)
    packet += bytes([header, len(payload)]) + payload + b"\x00\x00\x00"
    flags = 0x0C13 | (rf_pdu_type << 7)
    phdr = bytes([channel, 0xD4, 0, 0])
    phdr += struct.pack("<I", ADV_AA) + struct.pack("<H", flags)
    return parse_frame(phdr + packet, 256, when)


def broadcast_frames():
    adv_ext = bytes.fromhex("0c19edf19fcefbe016075d2520")
    aux_adv = bytes.fromhex(
        "15281607a418a000ffffffffbf6369e739ea36e70200030358fe14304e5246"
        "353334305f42524f41444341535445520616521864f0e1031985080b165618"
        "040602060002080114094e5246353334305f42524f4144434153544552")
    aux_sync = bytes.fromhex(
        "2400222ca600041023a20200e6073078005239e59010278007d5deffffffff"
        "3f140000000038165118b80b00010206000000001002010802020105030300"
        "00000304780009030204000404656e67010605030100000002060503020000"
        "00")
    return [
        ll_packet(ADV_AA, 0x47, adv_ext, channel=0, when=1000.0),
        ll_packet(ADV_AA, 0x07, aux_adv, channel=31, rf_pdu_type=1,
                  when=1000.001),
        ll_packet(0x39E76963, 0x07, aux_sync, channel=38, rf_pdu_type=1,
                  when=1000.19),
        ll_packet(0x6DE33952, 0x08, b"\x00" * 120, channel=24,
                  rf_pdu_type=6, when=1000.20),
    ]


def test_adv_ext_ind_names_advertiser_and_auxptr():
    frame = broadcast_frames()[0]
    assert "ADV_EXT_IND" in frame.bt_detail
    assert frame.bt_addr == ADDR
    assert "AuxPtr channel 29 offset 1110 us LE 2M" in frame.bt_detail


def test_aux_adv_ind_names_syncinfo_name_and_uuids():
    frame = broadcast_frames()[1]
    assert "AUX_ADV_IND" in frame.bt_detail
    assert "periodic advertising SyncInfo interval 200 ms" in frame.bt_detail
    assert "access address 0x39e76963" in frame.bt_detail
    assert frame.bt_name == "NRF5340_BROADCASTER"
    assert "0x1852" in frame.bt_uuids
    assert "0x1856" in frame.bt_uuids


def test_aux_sync_biginfo_and_bis_correlation():
    frames = broadcast_frames()
    result = analyze_bluetooth(frames)
    assert "AUX_SYNC_IND" in frames[2].bt_detail
    assert "AUX_SCAN_RSP" not in frames[2].bt_detail
    assert "BIGInfo" in frames[2].bt_detail
    assert "2 BIS" in frames[2].bt_detail
    assert "Max_PDU 120" in frames[2].bt_detail
    assert "0x1851" in frames[2].bt_uuids
    assert frames[3].bt_detail.startswith("BLE BIS data channel")
    assert result["devices"][ADDR]["name"] == "NRF5340_BROADCASTER"
    assert result["devices"][ADDR]["count"] == 4
    assert any("Periodic advertising: 1 AUX_SYNC_IND" in line
               for line in result["lines"])
    assert any("1 BIS packet(s) after BIGInfo" in line
               for line in result["lines"])


def test_broadcast_device_reaches_simplified_story():
    text, _findings, devices, _mails = analyze_packets(broadcast_frames())
    assert "no devices were seen" not in text
    assert ADDR in text
    assert "NRF5340_BROADCASTER" in text
    assert any(device.mac == ADDR for device in devices.values())


def test_pawr_sync_and_scan_response_correlation():
    adv_ext = bytes.fromhex("0c1918c9c0f0951594005c2520")
    aux_adv = bytes.fromhex(
        "1f2894006917ff00ffffffffbf89af53867280d5780009329bcf8eca053005"
        "50")
    frames = [
        ll_packet(ADV_AA, 0x47, adv_ext, channel=0, when=1000.0),
        ll_packet(ADV_AA, 0x07, aux_adv, channel=30, rf_pdu_type=1,
                  when=1000.001),
        ll_packet(0x8653AF89, 0x07, bytes.fromhex("0004ff590052"),
                  channel=4, rf_pdu_type=1, when=1000.18),
        ll_packet(0xCA8ECF9B, 0x07, bytes.fromhex("0004ff5900c9"),
                  channel=10, rf_pdu_type=1, when=1000.30),
    ]
    assert "PAwR response slot info" in frames[1].bt_detail
    assert "response access address 0xca8ecf9b" in frames[1].bt_detail
    result = analyze_bluetooth(frames)
    assert frames[2].bt_detail.startswith("BLE AUX_SYNC_IND ")
    assert frames[3].bt_detail.startswith("BLE AUX_SCAN_RSP ")
    assert any("PAwR responses: 1 AUX_SCAN_RSP" in line
               for line in result["lines"])
    assert result["devices"]["15:95:f0:c0:c9:18"]["count"] == 4


def test_aux_chain_and_connect_pdus():
    adi = struct.pack("<H", 0x0123)
    first = bytes([0x03, 0x08]) + adi + b"\x02\x01\x06"
    second = bytes([0x03, 0x08]) + adi + b"\x02\x01\x1a"
    frames = [
        ll_packet(ADV_AA, 0x07, first, channel=20, rf_pdu_type=1,
                  when=1000.0),
        ll_packet(ADV_AA, 0x07, second, channel=21, rf_pdu_type=1,
                  when=1000.01),
    ]
    analyze_bluetooth(frames)
    assert frames[0].bt_detail.startswith("BLE AUX_ADV_IND")
    assert frames[1].bt_detail.startswith("BLE AUX_CHAIN_IND")
    connect = ADDR_WIRE + bytes.fromhex("18c9c0f09515") + b"\x00" * 22
    request = ll_packet(ADV_AA, 0x45, connect, channel=20, rf_pdu_type=1)
    assert "AUX_CONNECT_REQ" in request.bt_detail
    response_payload = bytes([0x07, 0x01]) + ADDR_WIRE
    response = ll_packet(0x35C2771E, 0x08, response_payload, channel=20,
                         rf_pdu_type=1)
    assert "AUX_CONNECT_RSP" in response.bt_detail
    assert response.bt_addr == ADDR


def test_isochronous_without_biginfo_is_marked_inference():
    frame = ll_packet(0x6DE33952, 0x08, b"\x00" * 40, channel=24,
                      rf_pdu_type=6)
    assert "isochronous data channel" in frame.bt_detail
    assert "inferred BIS/CIS" in frame.bt_detail
    assert "BIS data channel" not in frame.bt_detail


def test_data_header_looking_like_extended_pdu_stays_data():
    frame = ll_packet(0x35C2771E, 0x08, b"\x00" * 40, channel=20,
                      rf_pdu_type=4)
    assert "AUX_CONNECT_RSP" not in frame.bt_detail
    assert "isochronous data channel" in frame.bt_detail


def test_truncated_extended_header_is_malformed():
    frame = ll_packet(ADV_AA, 0x47, bytes([0x14, 0x19, 0x01]), channel=0)
    assert frame.bt_malformed
    assert "malformed" in frame.bt_detail
