import re
import struct
from collections import Counter, defaultdict
from datetime import datetime, timezone

from modules import Confidence, Finding

MODULE_ID = "bluetooth"

HCI_COMMANDS = {
    0x0401: "Inquiry", 0x0402: "Inquiry Cancel",
    0x0405: "Create Connection", 0x0406: "Disconnect",
    0x0409: "Accept Connection Request",
    0x040A: "Reject Connection Request",
    0x040B: "Link Key Request Reply",
    0x040C: "Link Key Request Negative Reply",
    0x040D: "PIN Code Request Reply",
    0x040E: "PIN Code Request Negative Reply",
    0x040F: "Change Connection Packet Type",
    0x0411: "Authentication Requested",
    0x0413: "Set Connection Encryption",
    0x0419: "Remote Name Request",
    0x041B: "Read Remote Supported Features",
    0x041C: "Read Remote Extended Features",
    0x041F: "Read Remote Version Information",
    0x0428: "Setup Synchronous Connection",
    0x0435: "IO Capability Request Reply",
    0x0436: "User Confirmation Request Reply",
    0x0437: "User Confirmation Request Negative Reply",
    0x0438: "User Passkey Request Reply",
    0x0439: "User Passkey Request Negative Reply",
    0x043A: "Remote OOB Data Request Reply",
    0x043B: "Remote OOB Data Request Negative Reply",
    0x043C: "IO Capability Request Negative Reply",
    0x080D: "Write Link Policy Settings",
    0x0C01: "Set Event Mask", 0x0C03: "Reset",
    0x0C05: "Set Event Filter", 0x0C0D: "Read Stored Link Key",
    0x0C13: "Write Local Name", 0x0C14: "Read Local Name",
    0x0C16: "Write Connection Accept Timeout",
    0x0C18: "Write Page Timeout", 0x0C1A: "Write Scan Enable",
    0x0C20: "Write Authentication Enable",
    0x0C22: "Write Encryption Mode",
    0x0C24: "Write Class of Device",
    0x0C25: "Read Voice Setting",
    0x1001: "Read Local Version Information",
    0x1003: "Read Local Supported Features",
    0x1005: "Read Buffer Size", 0x1009: "Read BD_ADDR",
    0x2001: "LE Set Event Mask", 0x2002: "LE Read Buffer Size",
    0x2003: "LE Read Local Supported Features",
    0x2005: "LE Set Random Address",
    0x2006: "LE Set Advertising Parameters",
    0x2007: "LE Read Advertising Channel TX Power",
    0x2008: "LE Set Advertising Data",
    0x2009: "LE Set Scan Response Data",
    0x200A: "LE Set Advertising Enable",
    0x200B: "LE Set Scan Parameters",
    0x200C: "LE Set Scan Enable",
    0x200D: "LE Create Connection",
    0x200E: "LE Create Connection Cancel",
    0x2013: "LE Connection Update",
    0x2019: "LE Start Encryption",
    0x201A: "LE Long Term Key Request Reply",
    0x201B: "LE Long Term Key Request Negative Reply",
    0x2036: "LE Set Extended Advertising Parameters",
    0x2037: "LE Set Extended Advertising Data",
    0x2038: "LE Set Extended Scan Response Data",
    0x2039: "LE Set Extended Advertising Enable",
    0x2041: "LE Set Extended Scan Parameters",
    0x2042: "LE Set Extended Scan Enable",
    0x2043: "LE Extended Create Connection",
}

HCI_EVENTS = {
    0x01: "Inquiry Complete", 0x02: "Inquiry Result",
    0x03: "Connection Complete", 0x04: "Connection Request",
    0x05: "Disconnection Complete", 0x06: "Authentication Complete",
    0x07: "Remote Name Request Complete", 0x08: "Encryption Change",
    0x0B: "Read Remote Supported Features Complete",
    0x0C: "Read Remote Version Information Complete",
    0x0E: "Command Complete", 0x0F: "Command Status",
    0x10: "Hardware Error", 0x12: "Role Change",
    0x13: "Number Of Completed Packets", 0x14: "Mode Change",
    0x15: "Return Link Keys", 0x16: "PIN Code Request",
    0x17: "Link Key Request", 0x18: "Link Key Notification",
    0x1B: "Max Slots Change",
    0x1D: "Connection Packet Type Changed",
    0x20: "Page Scan Repetition Mode Change",
    0x21: "Inquiry Result with RSSI",
    0x22: "Read Remote Extended Features Complete",
    0x23: "Synchronous Connection Complete",
    0x26: "Extended Inquiry Result",
    0x27: "Encryption Key Refresh Complete",
    0x28: "IO Capability Request", 0x29: "IO Capability Response",
    0x2A: "User Confirmation Request", 0x2B: "User Passkey Request",
    0x2C: "Remote OOB Data Request", 0x2D: "Simple Pairing Complete",
    0x32: "Remote Host Supported Features Notification",
    0x3E: "LE Meta", 0x57: "Authenticated Payload Timeout Expired",
}

LE_EVENTS = {
    0x01: "LE Connection Complete", 0x02: "LE Advertising Report",
    0x03: "LE Connection Update Complete",
    0x04: "LE Read Remote Features Complete",
    0x05: "LE Long Term Key Request",
    0x06: "LE Remote Connection Parameter Request",
    0x07: "LE Data Length Change",
    0x0A: "LE Enhanced Connection Complete",
    0x0B: "LE Directed Advertising Report",
    0x0C: "LE PHY Update Complete",
    0x0D: "LE Extended Advertising Report",
    0x0E: "LE Periodic Advertising Sync Established",
    0x0F: "LE Periodic Advertising Report",
    0x10: "LE Periodic Advertising Sync Lost",
    0x11: "LE Scan Timeout", 0x12: "LE Advertising Set Terminated",
    0x13: "LE Scan Request Received",
    0x14: "LE Channel Selection Algorithm",
}

L2CAP_PSM = {
    0x0001: "SDP", 0x0003: "RFCOMM", 0x0005: "TCS-BIN",
    0x0007: "TCS-BIN cordless", 0x000F: "BNEP",
    0x0011: "HID Control", 0x0013: "HID Interrupt",
    0x0015: "UPnP", 0x0017: "AVCTP", 0x0019: "AVDTP",
    0x001B: "AVCTP Browsing", 0x001F: "ATT",
    0x0023: "IP Support", 0x0025: "OTS", 0x0027: "EATT",
}

L2CAP_SIGNALING = {
    0x01: "Command Reject", 0x02: "Connection Request",
    0x03: "Connection Response", 0x04: "Configure Request",
    0x05: "Configure Response", 0x06: "Disconnection Request",
    0x07: "Disconnection Response", 0x08: "Echo Request",
    0x09: "Echo Response", 0x0A: "Information Request",
    0x0B: "Information Response",
    0x0C: "Connection Parameter Update Request",
    0x0D: "Connection Parameter Update Response",
    0x12: "LE Connection Parameter Update Request",
    0x13: "LE Connection Parameter Update Response",
    0x14: "LE Credit Based Connection Request",
    0x15: "LE Credit Based Connection Response",
    0x16: "LE Flow Control Credit",
}

ATT_OPCODES = {
    0x01: "Error Response", 0x02: "Exchange MTU Request",
    0x03: "Exchange MTU Response", 0x04: "Find Information Request",
    0x05: "Find Information Response",
    0x06: "Find By Type Value Request",
    0x07: "Find By Type Value Response",
    0x08: "Read By Type Request", 0x09: "Read By Type Response",
    0x0A: "Read Request", 0x0B: "Read Response",
    0x0C: "Read Blob Request", 0x0D: "Read Blob Response",
    0x0E: "Read Multiple Request", 0x0F: "Read Multiple Response",
    0x10: "Read By Group Type Request",
    0x11: "Read By Group Type Response",
    0x12: "Write Request", 0x13: "Write Response",
    0x16: "Prepare Write Request", 0x17: "Prepare Write Response",
    0x18: "Execute Write Request", 0x19: "Execute Write Response",
    0x1B: "Handle Value Notification",
    0x1D: "Handle Value Indication",
    0x1E: "Handle Value Confirmation",
    0x52: "Write Command", 0xD2: "Signed Write Command",
}

SMP_CODES = {
    0x01: "Pairing Request", 0x02: "Pairing Response",
    0x03: "Pairing Confirm", 0x04: "Pairing Random",
    0x05: "Pairing Failed", 0x06: "Encryption Information",
    0x07: "Central Identification", 0x08: "Identity Information",
    0x09: "Identity Address Information",
    0x0A: "Signing Information", 0x0B: "Security Request",
    0x0C: "Pairing Public Key", 0x0D: "Pairing DHKey Check",
    0x0E: "Pairing Keypress Notification",
}

SDP_PDUS = {
    0x01: "Error Response", 0x02: "Service Search Request",
    0x03: "Service Search Response",
    0x04: "Service Attribute Request",
    0x05: "Service Attribute Response",
    0x06: "Service Search Attribute Request",
    0x07: "Service Search Attribute Response",
}

ADVERTISING_TYPES = {
    0: "ADV_IND", 1: "ADV_DIRECT_IND", 2: "ADV_NONCONN_IND",
    3: "SCAN_REQ", 4: "SCAN_RSP", 5: "CONNECT_IND",
    6: "ADV_SCAN_IND", 7: "ADV_EXT_IND",
}

IO_CAPABILITIES = {
    0: "DisplayOnly", 1: "DisplayYesNo", 2: "KeyboardOnly",
    3: "NoInputNoOutput", 4: "KeyboardDisplay",
}


def bdaddr(raw):
    if len(raw) < 6:
        return ""
    return ":".join(f"{byte:02x}" for byte in reversed(raw[:6]))


def clean_name(raw):
    text = raw.split(b"\x00")[0].decode("utf-8", "replace").strip()
    text = "".join(char if char.isprintable() else "." for char in text)
    return text[:64]


def ad_structures(data):
    name = ""
    uuids = []
    tx_power = None
    company = None
    offset = 0
    while offset + 1 < len(data):
        length = data[offset]
        if length == 0:
            break
        end = offset + 1 + length
        if end > len(data):
            break
        kind = data[offset + 1]
        value = data[offset + 2:end]
        if kind in (0x08, 0x09, 0x30):
            name = clean_name(value)
        elif kind == 0x16 and len(value) >= 2:
            uuids.append(f"0x{struct.unpack_from('<H', value, 0)[0]:04x}")
        elif kind == 0x20 and len(value) >= 4:
            uuids.append(f"0x{struct.unpack_from('<I', value, 0)[0]:08x}")
        elif kind == 0x21 and len(value) >= 16:
            raw = value[:16][::-1]
            uuids.append(
                f"{raw[:4].hex()}-{raw[4:6].hex()}-{raw[6:8].hex()}-"
                f"{raw[8:10].hex()}-{raw[10:].hex()}")
        elif kind in (0x02, 0x03):
            for pos in range(0, len(value) - 1, 2):
                uuids.append(f"0x{struct.unpack_from('<H', value, pos)[0]:04x}")
        elif kind in (0x04, 0x05):
            for pos in range(0, len(value) - 3, 4):
                uuids.append(f"0x{struct.unpack_from('<I', value, pos)[0]:08x}")
        elif kind in (0x06, 0x07):
            for pos in range(0, len(value) - 15, 16):
                raw = value[pos:pos + 16][::-1]
                uuids.append(
                    f"{raw[:4].hex()}-{raw[4:6].hex()}-{raw[6:8].hex()}-"
                    f"{raw[8:10].hex()}-{raw[10:].hex()}")
        elif kind == 0x0A and value:
            tx_power = struct.unpack("b", value[:1])[0]
        elif kind == 0xFF and len(value) >= 2:
            company = struct.unpack_from("<H", value, 0)[0]
        offset = end
    return name, tuple(uuids), tx_power, company


def base_info(protocol, direction=""):
    return {
        "protocol": protocol, "detail": "", "addr": "", "peer": "",
        "name": "", "handle": -1, "cid": -1, "psm": -1,
        "opcode": -1, "event": -1, "direction": direction,
        "malformed": "", "payload": b"", "uuids": (),
        "att_opcode": -1, "smp_code": -1, "l2cap_code": -1,
        "encryption": -1, "pairing_io": -1, "pin_length": -1,
        "link_key_type": -1, "adv_type": -1, "rssi": None,
        "channel": -1, "company": None, "scid": -1, "dcid": -1,
        "eth_src": "", "eth_dst": "", "ip_payload": b"",
    }


def parse_att(data, info):
    if not data:
        info["malformed"] = "empty ATT PDU"
        return
    opcode = data[0]
    info["att_opcode"] = opcode
    name = ATT_OPCODES.get(opcode, f"opcode 0x{opcode:02x}")
    detail = f"ATT {name}"
    if opcode in (0x0A, 0x0C, 0x12, 0x16, 0x1B, 0x1D, 0x52, 0xD2) \
            and len(data) >= 3:
        handle = struct.unpack_from("<H", data, 1)[0]
        detail += f" handle 0x{handle:04x}"
        if len(data) > 3:
            detail += f" value {len(data) - 3} bytes visible at HCI"
    elif opcode in (0x02, 0x03) and len(data) >= 3:
        detail += f" MTU {struct.unpack_from('<H', data, 1)[0]}"
    elif opcode == 0x01 and len(data) >= 5:
        detail += (f" for opcode 0x{data[1]:02x} handle "
                   f"0x{struct.unpack_from('<H', data, 2)[0]:04x} "
                   f"error 0x{data[4]:02x}")
    info["protocol"] = "Bluetooth ATT"
    info["detail"] = detail
    info["payload"] = data[1:]


def parse_smp(data, info):
    if not data:
        info["malformed"] = "empty SMP PDU"
        return
    code = data[0]
    info["smp_code"] = code
    name = SMP_CODES.get(code, f"code 0x{code:02x}")
    detail = f"SMP {name}"
    if code in (0x01, 0x02) and len(data) >= 7:
        io_capability = data[1]
        info["pairing_io"] = io_capability
        detail += (f" IO capability "
                   f"{IO_CAPABILITIES.get(io_capability, io_capability)}")
        detail += f" auth requirements 0x{data[3]:02x}"
        if io_capability == 3:
            detail += " (Just Works shape, no MITM protection from IO)"
    elif code == 0x05 and len(data) >= 2:
        detail += f" reason 0x{data[1]:02x}"
    info["protocol"] = "Bluetooth SMP"
    info["detail"] = detail
    info["payload"] = data[1:]


def parse_sdp(data, info):
    if len(data) < 5:
        info["malformed"] = "truncated SDP PDU"
        return
    pdu = data[0]
    length = struct.unpack_from(">H", data, 3)[0]
    if length > len(data) - 5:
        info["malformed"] = "SDP length exceeds captured bytes"
    info["protocol"] = "Bluetooth SDP"
    info["detail"] = f"SDP {SDP_PDUS.get(pdu, f'PDU 0x{pdu:02x}')}"
    info["payload"] = data[5:]


def parse_bnep(data, info):
    if not data:
        info["malformed"] = "empty BNEP packet"
        return False
    kind = data[0] & 0x7F
    offset = 1
    eth_dst = ""
    eth_src = ""
    if kind == 0 and len(data) >= 15:
        eth_dst = ":".join(f"{byte:02x}" for byte in data[1:7])
        eth_src = ":".join(f"{byte:02x}" for byte in data[7:13])
        offset = 13
    elif kind == 2 and len(data) >= 9:
        eth_dst = ":".join(f"{byte:02x}" for byte in data[1:7])
        offset = 7
    elif kind == 3 and len(data) >= 9:
        eth_src = ":".join(f"{byte:02x}" for byte in data[1:7])
        offset = 7
    elif kind == 4 and len(data) >= 3:
        offset = 1
    elif kind == 1:
        info["protocol"] = "Bluetooth BNEP"
        info["detail"] = f"BNEP control packet type {data[1] if len(data) > 1 else '?'}"
        info["payload"] = data[1:]
        return True
    else:
        return False
    if len(data) < offset + 2:
        info["malformed"] = "truncated BNEP header"
        return False
    ethertype = struct.unpack_from(">H", data, offset)[0]
    payload = data[offset + 2:]
    if ethertype not in (0x0800, 0x86DD, 0x0806):
        return False
    if ethertype == 0x0800 and (not payload or payload[0] >> 4 != 4):
        return False
    if ethertype == 0x86DD and (not payload or payload[0] >> 4 != 6):
        return False
    info["protocol"] = "Bluetooth BNEP"
    info["eth_src"] = eth_src
    info["eth_dst"] = eth_dst
    info["ip_payload"] = payload if ethertype in (0x0800, 0x86DD) else b""
    info["detail"] = (f"BNEP ethertype 0x{ethertype:04x} "
                      f"{eth_src or '?'} -> {eth_dst or '?'} "
                      f"{len(payload)} bytes")
    info["payload"] = payload
    return True


def parse_l2cap_payload(data, psm, info):
    info["psm"] = psm
    service = L2CAP_PSM.get(psm, f"PSM 0x{psm:04x}")
    if psm == 0x0001:
        parse_sdp(data, info)
    elif psm == 0x001F:
        parse_att(data, info)
    elif psm == 0x000F:
        if not parse_bnep(data, info):
            info["protocol"] = "Bluetooth BNEP"
            info["detail"] = f"BNEP data {len(data)} bytes"
            info["payload"] = data
    else:
        info["protocol"] = f"Bluetooth {service}"
        info["detail"] = f"{service} data over L2CAP {len(data)} bytes"
        info["payload"] = data
    return info


def parse_l2cap(data, info):
    if len(data) < 4:
        info["malformed"] = "truncated L2CAP header"
        info["protocol"] = "Bluetooth L2CAP"
        info["detail"] = "truncated L2CAP header"
        return
    length, cid = struct.unpack_from("<HH", data, 0)
    info["cid"] = cid
    payload = data[4:4 + length]
    if length > len(data) - 4:
        info["malformed"] = "L2CAP length exceeds captured bytes"
    info["payload"] = payload
    if cid == 0x0004:
        parse_att(payload, info)
        return
    if cid in (0x0006, 0x0007):
        parse_smp(payload, info)
        return
    if cid in (0x0001, 0x0005):
        if len(payload) < 4:
            info["malformed"] = "truncated L2CAP signaling command"
            info["protocol"] = "Bluetooth L2CAP"
            info["detail"] = "truncated L2CAP signaling command"
            return
        code = payload[0]
        info["l2cap_code"] = code
        name = L2CAP_SIGNALING.get(code, f"code 0x{code:02x}")
        detail = f"L2CAP {name}"
        body = payload[4:]
        if code == 0x02 and len(body) >= 4:
            psm, source_cid = struct.unpack_from("<HH", body, 0)
            info["psm"] = psm
            info["scid"] = source_cid
            detail += (f" PSM 0x{psm:04x} "
                       f"({L2CAP_PSM.get(psm, 'unknown service')}) "
                       f"SCID 0x{source_cid:04x}")
        elif code in (0x03, 0x04, 0x05, 0x06, 0x07) and len(body) >= 4:
            first, second = struct.unpack_from("<HH", body, 0)
            info["dcid"] = first
            if code in (0x04, 0x05):
                detail += f" DCID 0x{first:04x} flags 0x{second:04x}"
            else:
                info["scid"] = second
                detail += f" DCID 0x{first:04x} SCID 0x{second:04x}"
            if code == 0x03 and len(body) >= 8:
                result = struct.unpack_from("<H", body, 4)[0]
                detail += f" result {result}"
        elif code in (0x08, 0x09):
            detail += f" data {len(body)} bytes"
        info["protocol"] = "Bluetooth L2CAP"
        info["detail"] = detail
        return
    if cid == 0x0002 and len(payload) >= 2:
        psm = struct.unpack_from("<H", payload, 0)[0]
        info["psm"] = psm
        info["protocol"] = "Bluetooth L2CAP"
        info["detail"] = (f"L2CAP connectionless PSM 0x{psm:04x} "
                          f"({L2CAP_PSM.get(psm, 'unknown service')})")
        info["payload"] = payload[2:]
        return
    if parse_bnep(payload, info):
        info["detail"] += f" on L2CAP CID 0x{cid:04x}"
        return
    info["protocol"] = "Bluetooth L2CAP"
    info["detail"] = f"L2CAP data CID 0x{cid:04x} {len(payload)} bytes"


def parse_acl(data, info):
    if len(data) < 4:
        info["malformed"] = "truncated HCI ACL header"
        info["detail"] = "truncated HCI ACL header"
        return
    handle_flags, length = struct.unpack_from("<HH", data, 0)
    handle = handle_flags & 0x0FFF
    packet_boundary = (handle_flags >> 12) & 0x03
    broadcast = (handle_flags >> 14) & 0x03
    info["handle"] = handle
    payload = data[4:4 + length]
    if length > len(data) - 4:
        info["malformed"] = "HCI ACL length exceeds captured bytes"
    info["payload"] = payload
    if packet_boundary in (0, 2):
        parse_l2cap(payload, info)
        if info["detail"]:
            info["detail"] += f" on ACL handle 0x{handle:03x}"
    else:
        info["protocol"] = "Bluetooth HCI ACL"
        info["detail"] = (f"HCI ACL continuation handle 0x{handle:03x} "
                          f"PB {packet_boundary} BC {broadcast} "
                          f"{len(payload)} bytes")


def parse_command(data, info):
    if len(data) < 3:
        info["malformed"] = "truncated HCI command"
        info["detail"] = "truncated HCI command"
        return
    opcode = struct.unpack_from("<H", data, 0)[0]
    length = data[2]
    params = data[3:3 + length]
    info["opcode"] = opcode
    if length > len(data) - 3:
        info["malformed"] = "HCI command length exceeds captured bytes"
    name = HCI_COMMANDS.get(opcode, f"opcode 0x{opcode:04x}")
    detail = f"HCI command {name}"
    if opcode in (0x0405, 0x0409, 0x040A, 0x040B, 0x040C, 0x040D,
                  0x040E, 0x0419, 0x0435, 0x0436, 0x0437, 0x0438,
                  0x0439, 0x043A, 0x043B, 0x043C) and len(params) >= 6:
        info["addr"] = bdaddr(params[:6])
        detail += f" peer {info['addr']}"
    if opcode == 0x040D and len(params) >= 7:
        info["pin_length"] = params[6]
        detail += f" PIN reply length {params[6]} (value not repeated)"
    if opcode == 0x040B:
        detail += " link key present at HCI (value not repeated)"
    if opcode == 0x0413 and len(params) >= 3:
        info["handle"] = struct.unpack_from("<H", params, 0)[0]
        info["encryption"] = params[2]
        detail += f" handle 0x{info['handle']:03x} encryption {params[2]}"
    if opcode == 0x0406 and len(params) >= 3:
        info["handle"] = struct.unpack_from("<H", params, 0)[0]
        detail += f" handle 0x{info['handle']:03x} reason 0x{params[2]:02x}"
    if opcode in (0x2008, 0x2009) and len(params) >= 1:
        size = min(params[0], len(params) - 1, 31)
        name_value, uuids, tx_power, company = ad_structures(
            params[1:1 + size])
        info["name"] = name_value
        info["uuids"] = uuids
        info["company"] = company
        if name_value:
            detail += f" advertising name {name_value}"
        if uuids:
            detail += f" service UUIDs {', '.join(uuids[:6])}"
        if tx_power is not None:
            detail += f" TX power {tx_power} dBm"
    if opcode == 0x0C13:
        info["name"] = clean_name(params)
        if info["name"]:
            detail += f" local name {info['name']}"
    info["detail"] = detail
    info["payload"] = params


def parse_le_event(params, info):
    if not params:
        info["malformed"] = "empty LE Meta event"
        return
    subevent = params[0]
    body = params[1:]
    name = LE_EVENTS.get(subevent, f"subevent 0x{subevent:02x}")
    detail = f"HCI event {name}"
    if subevent == 0x01 and len(body) >= 18:
        info["handle"] = struct.unpack_from("<H", body, 1)[0]
        info["addr"] = bdaddr(body[4:10])
        detail += (f" status {body[0]} handle 0x{info['handle']:03x} "
                   f"peer {info['addr']} address type {body[3]}")
    elif subevent == 0x0A and len(body) >= 30:
        info["handle"] = struct.unpack_from("<H", body, 1)[0]
        info["addr"] = bdaddr(body[5:11])
        detail += (f" status {body[0]} handle 0x{info['handle']:03x} "
                   f"peer {info['addr']} address type {body[4]}")
    elif subevent == 0x02 and len(body) >= 1:
        reports = body[0]
        offset = 1
        found = []
        for _ in range(reports):
            if offset + 9 > len(body):
                info["malformed"] = "truncated LE advertising report"
                break
            event_type = body[offset]
            address_type = body[offset + 1]
            address = bdaddr(body[offset + 2:offset + 8])
            size = body[offset + 8]
            data = body[offset + 9:offset + 9 + size]
            rssi_offset = offset + 9 + size
            rssi = None
            if rssi_offset < len(body):
                rssi = struct.unpack("b", body[rssi_offset:rssi_offset + 1])[0]
            name_value, uuids, tx_power, company = ad_structures(data)
            if not info["addr"]:
                info["addr"] = address
                info["name"] = name_value
                info["uuids"] = uuids
                info["rssi"] = rssi
                info["company"] = company
            found.append(
                f"{address} type {event_type} address type {address_type}"
                + (f" name {name_value}" if name_value else "")
                + (f" RSSI {rssi} dBm" if rssi is not None else ""))
            offset = rssi_offset + 1
        detail += f" {reports} report(s): " + "; ".join(found[:6])
    elif subevent == 0x05 and len(body) >= 12:
        info["handle"] = struct.unpack_from("<H", body, 0)[0]
        detail += f" handle 0x{info['handle']:03x}"
    elif subevent == 0x0D and len(body) >= 1:
        detail += f" {body[0]} report(s)"
    info["detail"] = detail


def parse_event(data, info):
    if len(data) < 2:
        info["malformed"] = "truncated HCI event"
        info["detail"] = "truncated HCI event"
        return
    code = data[0]
    length = data[1]
    params = data[2:2 + length]
    info["event"] = code
    if length > len(data) - 2:
        info["malformed"] = "HCI event length exceeds captured bytes"
    if code == 0x3E:
        parse_le_event(params, info)
        info["payload"] = params
        return
    name = HCI_EVENTS.get(code, f"event 0x{code:02x}")
    detail = f"HCI event {name}"
    if code in (0x0E, 0x0F) and len(params) >= 3:
        opcode_offset = 1 if code == 0x0E else 2
        if len(params) >= opcode_offset + 2:
            opcode = struct.unpack_from("<H", params, opcode_offset)[0]
            info["opcode"] = opcode
            detail += f" ({HCI_COMMANDS.get(opcode, f'opcode 0x{opcode:04x}')})"
        if code == 0x0F and params:
            detail += f" status {params[0]}"
        if code == 0x0E and len(params) >= 4:
            detail += f" status {params[3]}"
            if info["opcode"] == 0x1009 and len(params) >= 10:
                info["addr"] = bdaddr(params[4:10])
                detail += f" local BD_ADDR {info['addr']}"
    elif code == 0x02 and params:
        responses = params[0]
        offset = 1
        found = []
        for _ in range(responses):
            if offset + 14 > len(params):
                info["malformed"] = "truncated inquiry result"
                break
            address = bdaddr(params[offset:offset + 6])
            if not info["addr"]:
                info["addr"] = address
            found.append(address)
            offset += 14
        detail += f" {responses} device(s): {', '.join(found[:8])}"
    elif code == 0x21 and params:
        responses = params[0]
        offset = 1
        found = []
        for _ in range(responses):
            if offset + 15 > len(params):
                info["malformed"] = "truncated inquiry result with RSSI"
                break
            address = bdaddr(params[offset:offset + 6])
            rssi = struct.unpack("b", params[offset + 14:offset + 15])[0]
            if not info["addr"]:
                info["addr"] = address
                info["rssi"] = rssi
            found.append(f"{address} RSSI {rssi} dBm")
            offset += 15
        detail += f" {responses} device(s): {', '.join(found[:8])}"
    elif code == 0x26 and len(params) >= 15:
        info["addr"] = bdaddr(params[1:7])
        if len(params) >= 16:
            info["rssi"] = struct.unpack("b", params[15:16])[0]
        if len(params) > 16:
            name_value, uuids, tx_power, company = ad_structures(params[16:])
            info["name"] = name_value
            info["uuids"] = uuids
            info["company"] = company
        detail += f" peer {info['addr']}"
        if info["name"]:
            detail += f" name {info['name']}"
        if info["rssi"] is not None:
            detail += f" RSSI {info['rssi']} dBm"
    elif code == 0x03 and len(params) >= 11:
        info["handle"] = struct.unpack_from("<H", params, 1)[0]
        info["addr"] = bdaddr(params[3:9])
        info["encryption"] = params[10]
        detail += (f" status {params[0]} handle 0x{info['handle']:03x} "
                   f"peer {info['addr']} link type {params[9]} "
                   f"encryption {params[10]}")
    elif code == 0x04 and len(params) >= 10:
        info["addr"] = bdaddr(params[:6])
        detail += f" peer {info['addr']} link type {params[9]}"
    elif code == 0x05 and len(params) >= 4:
        info["handle"] = struct.unpack_from("<H", params, 1)[0]
        detail += (f" status {params[0]} handle 0x{info['handle']:03x} "
                   f"reason 0x{params[3]:02x}")
    elif code == 0x07 and len(params) >= 7:
        info["addr"] = bdaddr(params[1:7])
        info["name"] = clean_name(params[7:])
        detail += f" status {params[0]} peer {info['addr']}"
        if info["name"]:
            detail += f" name {info['name']}"
    elif code == 0x08 and len(params) >= 4:
        info["handle"] = struct.unpack_from("<H", params, 1)[0]
        info["encryption"] = params[3]
        detail += (f" status {params[0]} handle 0x{info['handle']:03x} "
                   f"encryption {params[3]}")
    elif code in (0x16, 0x17, 0x28, 0x2A, 0x2B, 0x2C) \
            and len(params) >= 6:
        info["addr"] = bdaddr(params[:6])
        detail += f" peer {info['addr']}"
        if code == 0x28 and len(params) >= 7:
            info["pairing_io"] = params[6]
            detail += (f" IO capability "
                       f"{IO_CAPABILITIES.get(params[6], params[6])}")
    elif code == 0x29 and len(params) >= 9:
        info["addr"] = bdaddr(params[:6])
        info["pairing_io"] = params[6]
        detail += (f" peer {info['addr']} IO capability "
                   f"{IO_CAPABILITIES.get(params[6], params[6])} "
                   f"auth requirements 0x{params[8]:02x}")
    elif code == 0x18 and len(params) >= 23:
        info["addr"] = bdaddr(params[:6])
        info["link_key_type"] = params[22]
        detail += (f" peer {info['addr']} key type {params[22]} "
                   "(key value not repeated)")
    elif code == 0x15 and len(params) >= 1:
        detail += f" {params[0]} stored key(s) returned at HCI"
    elif code == 0x2D and len(params) >= 7:
        info["addr"] = bdaddr(params[1:7])
        detail += f" status {params[0]} peer {info['addr']}"
    info["detail"] = detail
    info["payload"] = params


def parse_hci(data, direction=""):
    info = base_info("Bluetooth HCI", direction)
    if not data:
        info["malformed"] = "empty HCI packet"
        info["detail"] = "empty HCI packet"
        return info
    packet_type = data[0]
    body = data[1:]
    if packet_type == 0x01:
        info["direction"] = direction or "host to controller"
        parse_command(body, info)
    elif packet_type == 0x02:
        parse_acl(body, info)
    elif packet_type == 0x03:
        info["protocol"] = "Bluetooth HCI SCO"
        if len(body) >= 3:
            handle_flags = struct.unpack_from("<H", body, 0)[0]
            info["handle"] = handle_flags & 0x0FFF
            info["detail"] = (f"HCI SCO handle 0x{info['handle']:03x} "
                              f"{body[2]} bytes of synchronous data")
            info["payload"] = body[3:3 + body[2]]
            if body[2] > len(body) - 3:
                info["malformed"] = "HCI SCO length exceeds captured bytes"
        else:
            info["malformed"] = "truncated HCI SCO header"
            info["detail"] = "truncated HCI SCO header"
    elif packet_type == 0x04:
        info["direction"] = direction or "controller to host"
        parse_event(body, info)
    elif packet_type == 0x05:
        info["protocol"] = "Bluetooth HCI ISO"
        if len(body) >= 4:
            handle_flags, length = struct.unpack_from("<HH", body, 0)
            info["handle"] = handle_flags & 0x0FFF
            info["detail"] = (f"HCI ISO handle 0x{info['handle']:03x} "
                              f"{length & 0x3FFF} bytes")
            info["payload"] = body[4:]
        else:
            info["malformed"] = "truncated HCI ISO header"
            info["detail"] = "truncated HCI ISO header"
    else:
        info["malformed"] = f"unknown HCI packet type 0x{packet_type:02x}"
        info["detail"] = f"unknown HCI packet type 0x{packet_type:02x}"
        info["payload"] = body
    if info["malformed"] and "malformed" not in info["detail"]:
        info["detail"] += f"; malformed: {info['malformed']}"
    return info


def parse_biginfo(value):
    if len(value) < 33:
        return None
    bits = int.from_bytes(value[:33], "little")
    fields = {}
    pos = 0
    for key, width in (("offset", 14), ("offset_units", 1),
                       ("iso_interval", 12), ("num_bis", 5),
                       ("nse", 5), ("bn", 3), ("sub_interval", 20),
                       ("pto", 4), ("bis_spacing", 20), ("irc", 4),
                       ("max_pdu", 8), ("rfu", 8), ("seed_aa", 32),
                       ("sdu_interval", 20), ("max_sdu", 12),
                       ("base_crc_init", 16), ("channel_map", 37),
                       ("phy", 3), ("payload_count", 39),
                       ("framing", 1)):
        fields[key] = (bits >> pos) & ((1 << width) - 1)
        pos += width
    return fields


def parse_extended_advertising(payload):
    result = {"mode": -1, "addr": "", "peer": "", "adi": None,
              "aux_ptr": None, "sync_info": None, "tx_power": None,
              "acad": [], "adv_data": b"", "malformed": ""}
    if not payload:
        result["malformed"] = "truncated extended advertising header"
        return result
    header_len = payload[0] & 0x3F
    result["mode"] = (payload[0] >> 6) & 0x03
    if 1 + header_len > len(payload):
        result["malformed"] = "extended advertising header exceeds PDU"
        return result
    result["adv_data"] = payload[1 + header_len:]
    if header_len == 0:
        return result
    flags = payload[1]
    pos = 2
    end = 1 + header_len
    sizes = ((0x01, 6), (0x02, 6), (0x04, 1), (0x08, 2),
             (0x10, 3), (0x20, 18), (0x40, 1))
    for flag, size in sizes:
        if not flags & flag:
            continue
        if pos + size > end:
            result["malformed"] = "truncated extended advertising field"
            return result
        field = payload[pos:pos + size]
        pos += size
        if flag == 0x01:
            result["addr"] = bdaddr(field)
        elif flag == 0x02:
            result["peer"] = bdaddr(field)
        elif flag == 0x08:
            value = struct.unpack_from("<H", field, 0)[0]
            result["adi"] = (value & 0x0FFF, (value >> 12) & 0x0F)
        elif flag == 0x10:
            offset = struct.unpack_from("<H", field, 1)[0]
            result["aux_ptr"] = {
                "channel": field[0] & 0x3F,
                "ca": (field[0] >> 6) & 0x01,
                "offset_units": (field[0] >> 7) & 0x01,
                "offset": offset & 0x1FFF,
                "phy": (offset >> 13) & 0x07}
        elif flag == 0x20:
            sync_offset = struct.unpack_from("<H", field, 0)[0]
            result["sync_info"] = {
                "offset": sync_offset & 0x1FFF,
                "offset_units": (sync_offset >> 13) & 0x01,
                "interval": struct.unpack_from("<H", field, 2)[0],
                "access_address": struct.unpack_from("<I", field, 9)[0],
                "crc_init": int.from_bytes(field[13:16], "little"),
                "event_counter": struct.unpack_from("<H", field, 16)[0]}
        elif flag == 0x40:
            result["tx_power"] = struct.unpack("b", field[:1])[0]
    acad = payload[pos:end]
    offset = 0
    while offset + 1 < len(acad):
        length = acad[offset]
        if length == 0 or offset + 1 + length > len(acad):
            break
        result["acad"].append((acad[offset + 1],
                                acad[offset + 2:offset + 1 + length]))
        offset += 1 + length
    return result


def parse_le_ll(data, rssi=None, channel=-1, rf_pdu_type=-1):
    info = base_info("Bluetooth LE")
    info["rssi"] = rssi
    info["channel"] = channel
    if len(data) < 6:
        info["malformed"] = "truncated BLE link layer packet"
        info["detail"] = "truncated BLE link layer packet"
        return info
    access_address = struct.unpack_from("<I", data, 0)[0]
    header = data[4]
    length = data[5]
    payload = data[6:6 + length]
    if length > len(data) - 6:
        info["malformed"] = "BLE PDU length exceeds captured bytes"
    info["payload"] = payload
    pdu_type = header & 0x0F
    primary = channel in (0, 12, 39)
    secondary = (channel >= 0 and not primary) or rf_pdu_type == 1
    extended = parse_extended_advertising(payload) if pdu_type in (7, 8) else None
    extended_pdu = pdu_type in (7, 8) and (
        access_address == 0x8E89BED6 or rf_pdu_type == 1
        or (rf_pdu_type == -1 and header in (0x07, 0x08)
            and not extended["malformed"]))
    if access_address == 0x8E89BED6 or extended_pdu:
        info["adv_type"] = pdu_type
        if pdu_type == 8:
            name = "AUX_CONNECT_RSP"
        elif pdu_type == 7 and access_address != 0x8E89BED6:
            name = "AUX_SYNC_IND/AUX_SCAN_RSP"
        elif pdu_type == 7 and (secondary or extended["sync_info"]
                                or extended["adv_data"]):
            name = "AUX_ADV_IND"
        elif pdu_type == 7:
            name = "ADV_EXT_IND"
        elif pdu_type == 5 and secondary:
            name = "AUX_CONNECT_REQ"
        elif pdu_type == 3 and secondary:
            name = "AUX_SCAN_REQ"
        else:
            name = ADVERTISING_TYPES.get(pdu_type, f"PDU type {pdu_type}")
        detail = f"BLE {name}"
        if access_address != 0x8E89BED6:
            detail += f" access address 0x{access_address:08x}"
            if pdu_type == 7:
                detail += " periodic advertising or PAwR response"
        if pdu_type in (0, 1, 2, 4, 6) and len(payload) >= 6:
            info["addr"] = bdaddr(payload[:6])
            detail += f" advertiser {info['addr']}"
            name_value, uuids, tx_power, company = ad_structures(payload[6:])
            info["name"] = name_value
            info["uuids"] = uuids
            info["company"] = company
            if name_value:
                detail += f" name {name_value}"
            if uuids:
                detail += f" service UUIDs {', '.join(uuids[:6])}"
            if tx_power is not None:
                detail += f" TX power {tx_power} dBm"
        elif pdu_type == 3 and len(payload) >= 12:
            info["addr"] = bdaddr(payload[:6])
            info["peer"] = bdaddr(payload[6:12])
            detail += f" scanner {info['addr']} target {info['peer']}"
        elif pdu_type == 5 and len(payload) >= 12:
            info["addr"] = bdaddr(payload[:6])
            info["peer"] = bdaddr(payload[6:12])
            detail += f" initiator {info['addr']} advertiser {info['peer']}"
        elif pdu_type in (7, 8):
            if extended["malformed"] and not info["malformed"]:
                info["malformed"] = extended["malformed"]
            if extended["addr"]:
                info["addr"] = extended["addr"]
                detail += f" advertiser {info['addr']}"
            if extended["peer"]:
                info["peer"] = extended["peer"]
                detail += f" target {info['peer']}"
            if extended["adi"] is not None:
                detail += (f" advertising data ID 0x{extended['adi'][0]:03x} "
                           f"set {extended['adi'][1]}")
            if extended["aux_ptr"]:
                aux = extended["aux_ptr"]
                units = 300 if aux["offset_units"] else 30
                phy = {0: "LE 1M", 1: "LE 2M", 2: "LE Coded"}.get(
                    aux["phy"], f"PHY {aux['phy']}")
                detail += (f" AuxPtr channel {aux['channel']} offset "
                           f"{aux['offset'] * units} us {phy}")
            if extended["sync_info"]:
                sync = extended["sync_info"]
                detail += (f" periodic advertising SyncInfo interval "
                           f"{sync['interval'] * 1.25:g} ms access address "
                           f"0x{sync['access_address']:08x} event counter "
                           f"{sync['event_counter']}")
            for acad_type, acad_value in extended["acad"]:
                if acad_type == 0x2C:
                    big = parse_biginfo(acad_value)
                    if big:
                        detail += (f" BIGInfo broadcast isochronous group "
                                   f"{big['num_bis']} BIS ISO interval "
                                   f"{big['iso_interval'] * 1.25:g} ms "
                                   f"Max_PDU {big['max_pdu']} seed access "
                                   f"address 0x{big['seed_aa']:08x}")
                elif acad_type == 0x32 and len(acad_value) >= 4:
                    response_aa = struct.unpack_from("<I", acad_value, 0)[0]
                    detail += (f" PAwR response slot info response access "
                               f"address 0x{response_aa:08x}")
                else:
                    detail += f" ACAD type 0x{acad_type:02x}"
            name_value, uuids, tx_power, company = ad_structures(
                extended["adv_data"])
            info["name"] = name_value
            info["uuids"] = uuids
            info["company"] = company
            if name_value:
                detail += f" name {name_value}"
            if uuids:
                detail += f" service UUIDs {', '.join(uuids[:6])}"
            if extended["tx_power"] is not None:
                detail += f" TX power {extended['tx_power']} dBm"
        if channel >= 0:
            detail += f" RF channel {channel}"
        if rssi is not None:
            detail += f" RSSI {rssi} dBm"
        if info["malformed"] and "malformed" not in detail:
            detail += f"; malformed: {info['malformed']}"
        info["detail"] = detail
        return info
    llid = header & 0x03
    if llid == 0 and length > 0:
        detail = (f"BLE isochronous data channel (inferred BIS/CIS, "
                  f"no BIGInfo seen yet) access address "
                  f"0x{access_address:08x} LLID 0 {length} bytes")
    else:
        detail = (f"BLE data channel access address 0x{access_address:08x} "
                  f"LLID {llid} {length} bytes")
    if llid in (1, 2) and len(payload) >= 4:
        parse_l2cap(payload, info)
        if info["detail"]:
            detail = info["detail"] + f" over BLE access address 0x{access_address:08x}"
    elif llid == 3 and payload:
        detail += f" LL control opcode 0x{payload[0]:02x}"
    if channel >= 0:
        detail += f" RF channel {channel}"
    if rssi is not None:
        detail += f" RSSI {rssi} dBm"
    info["detail"] = detail
    if info["malformed"] and "malformed" not in info["detail"]:
        info["detail"] += f"; malformed: {info['malformed']}"
    return info


def acl_parts(raw, linktype):
    data = raw
    if linktype == 201:
        data = raw[4:]
    elif linktype == 254:
        if len(raw) < 4:
            return None
        opcode = struct.unpack_from(">H", raw, 2)[0]
        if opcode not in (4, 5):
            return None
        data = bytes([0x02]) + raw[4:]
    elif linktype != 187:
        return None
    if len(data) < 5 or data[0] != 0x02:
        return None
    handle_flags, length = struct.unpack_from("<HH", data, 1)
    return (handle_flags & 0x0FFF, (handle_flags >> 12) & 0x03,
            data[5:5 + length])


def parse_bluetooth(raw, linktype, direction=""):
    if linktype == 187:
        return parse_hci(raw, direction)
    if linktype == 201:
        if len(raw) < 5:
            info = base_info("Bluetooth HCI", direction)
            info["malformed"] = "truncated HCI H4 pseudo-header"
            info["detail"] = "truncated HCI H4 pseudo-header"
            return info
        value = struct.unpack_from(">I", raw, 0)[0]
        seen_direction = ("controller to host" if value & 1
                          else "host to controller")
        return parse_hci(raw[4:], direction or seen_direction)
    if linktype == 251:
        return parse_le_ll(raw)
    if linktype == 256:
        if len(raw) < 10:
            info = base_info("Bluetooth LE")
            info["malformed"] = "truncated BLE radio pseudo-header"
            info["detail"] = "truncated BLE radio pseudo-header"
            return info
        channel = raw[0]
        signal = struct.unpack("b", raw[1:2])[0]
        flags = struct.unpack_from("<H", raw, 8)[0]
        rssi = signal if flags & 0x0002 else None
        return parse_le_ll(raw[10:], rssi=rssi, channel=channel,
                           rf_pdu_type=(flags >> 7) & 0x07)
    if linktype == 254:
        if len(raw) < 4:
            info = base_info("Bluetooth Linux Monitor", direction)
            info["malformed"] = "truncated Linux Monitor header"
            info["detail"] = "truncated Linux Monitor header"
            return info
        adapter_id, opcode = struct.unpack_from(">HH", raw, 0)
        body = raw[4:]
        if opcode == 0 and len(body) >= 16:
            info = base_info("Bluetooth Linux Monitor", direction)
            info["addr"] = bdaddr(body[2:8])
            info["name"] = clean_name(body[8:16])
            info["detail"] = (f"Bluetooth controller {adapter_id} appeared "
                              f"BD_ADDR {info['addr']}"
                              + (f" name {info['name']}" if info["name"] else ""))
            info["payload"] = body
            return info
        if opcode in (2, 3, 4, 5, 6, 7, 18, 19):
            packet_type = {2: 0x01, 3: 0x04, 4: 0x02, 5: 0x02,
                           6: 0x03, 7: 0x03, 18: 0x05, 19: 0x05}[opcode]
            seen_direction = ("host to controller"
                              if opcode in (2, 4, 6, 18)
                              else "controller to host")
            return parse_hci(bytes([packet_type]) + body,
                             direction or seen_direction)
        info = base_info("Bluetooth Linux Monitor", direction)
        info["detail"] = (f"Bluetooth Linux Monitor opcode {opcode} "
                          f"adapter {adapter_id} {len(body)} bytes")
        info["payload"] = body
        return info
    info = base_info("Bluetooth", direction)
    info["malformed"] = f"unsupported Bluetooth linktype {linktype}"
    info["detail"] = f"unsupported Bluetooth linktype {linktype}"
    info["payload"] = raw
    return info


def _stamp(epoch):
    try:
        return datetime.fromtimestamp(
            float(epoch), tz=timezone.utc).strftime("%H:%M:%S UTC")
    except Exception:
        return "?"


def analyze_frames(frames):
    bt_frames = [frame for frame in frames
                 if getattr(frame, "bt_protocol", "")]
    if not bt_frames:
        return {"lines": [], "findings": [], "devices": {},
                "coverage": {}, "attack_events": []}
    sync_owners = {}
    response_owners = {}
    biginfo = None
    last_advertiser = ""
    last_aux = None
    correlated = {}
    for frame in bt_frames:
        detail = frame.bt_detail or ""
        if frame.bt_addr:
            last_advertiser = frame.bt_addr
        sync_match = re.search(
            r"SyncInfo interval [^ ]+ ms access address 0x([0-9a-f]{8})",
            detail)
        if sync_match and last_advertiser:
            sync_owners[sync_match.group(1)] = last_advertiser
        response_match = re.search(
            r"PAwR response slot info response access address "
            r"0x([0-9a-f]{8})", detail)
        if response_match and last_advertiser:
            response_owners[response_match.group(1)] = last_advertiser
        big_match = re.search(
            r"BIGInfo broadcast isochronous group (\d+) BIS .*"
            r"Max_PDU (\d+)", detail)
        if big_match:
            owner = sync_owners.get(
                (re.search(r"access address 0x([0-9a-f]{8})", detail)
                 or [None, ""])[1], last_advertiser)
            biginfo = {"num_bis": int(big_match.group(1)),
                       "max_pdu": int(big_match.group(2)),
                       "owner": owner}
        if detail.startswith("BLE AUX_ADV_IND"):
            did_match = re.search(r"advertising data ID (0x[0-9a-f]+)",
                                  detail)
            did = did_match.group(1) if did_match else ""
            if (last_aux and did and did == last_aux[0]
                    and "SyncInfo" not in detail
                    and frame.time - last_aux[1] < 0.05):
                frame.bt_detail = detail.replace(
                    "BLE AUX_ADV_IND", "BLE AUX_CHAIN_IND", 1)
            last_aux = (did, frame.time)
            if last_advertiser and not frame.bt_addr:
                correlated[id(frame)] = last_advertiser
        elif detail.startswith("BLE AUX_SYNC_IND/AUX_SCAN_RSP"):
            aa_match = re.search(r"access address 0x([0-9a-f]{8})", detail)
            aa = aa_match.group(1) if aa_match else ""
            if aa in sync_owners:
                frame.bt_detail = detail.replace(
                    "BLE AUX_SYNC_IND/AUX_SCAN_RSP",
                    "BLE AUX_SYNC_IND", 1).replace(
                    "periodic advertising or PAwR response",
                    "periodic advertising", 1)
                correlated[id(frame)] = sync_owners[aa]
            elif aa in response_owners:
                frame.bt_detail = detail.replace(
                    "BLE AUX_SYNC_IND/AUX_SCAN_RSP",
                    "BLE AUX_SCAN_RSP", 1).replace(
                    "periodic advertising or PAwR response",
                    "PAwR response", 1)
                correlated[id(frame)] = response_owners[aa]
        elif detail.startswith("BLE isochronous data channel"):
            if biginfo and frame.payload_len == biginfo["max_pdu"]:
                frame.bt_detail = detail.replace(
                    "BLE isochronous data channel (inferred BIS/CIS, "
                    "no BIGInfo seen yet)",
                    f"BLE BIS data channel (BIGInfo announced "
                    f"{biginfo['num_bis']} BIS, Max_PDU "
                    f"{biginfo['max_pdu']})", 1)
                if biginfo["owner"]:
                    correlated[id(frame)] = biginfo["owner"]
    protocols = Counter(frame.bt_protocol for frame in bt_frames)
    details = Counter(
        re.sub(r" RF channel \d+ RSSI -?\d+ dBm$", "",
               re.sub(r" RF channel \d+$", "", frame.bt_detail))
        for frame in bt_frames if frame.bt_detail)
    devices = {}
    for frame in bt_frames:
        address = frame.bt_addr or correlated.get(id(frame), "")
        if not address:
            continue
        item = devices.setdefault(address, {
            "name": "", "first": frame.time, "last": frame.time,
            "count": 0, "uuids": set(), "actions": []})
        item["first"] = min(item["first"], frame.time)
        item["last"] = max(item["last"], frame.time)
        item["count"] += 1
        if frame.bt_name:
            item["name"] = frame.bt_name
        item["uuids"].update(frame.bt_uuids)
        if frame.bt_detail and frame.bt_detail not in item["actions"]:
            item["actions"].append(frame.bt_detail)
    lines = ["BLUETOOTH",
             "Bluetooth is read at the level the capture exposes: HCI "
             "between host and controller, BLE link layer, L2CAP, ATT, "
             "SMP and SDP when their structure is present. A value "
             "visible at HCI is not proof it was cleartext over the air."]
    for protocol, count in protocols.most_common():
        lines.append(f"  {protocol}: {count} packets")
    for detail, count in details.most_common(20):
        suffix = f" (x{count})" if count > 1 else ""
        lines.append(f"  {detail}{suffix}")
    if len(details) > 20:
        lines.append(f"  and {len(details) - 20} more Bluetooth detail "
                     "kinds, aggregated; there is more in the "
                     "full-data Markdown")
    periodic = [frame for frame in bt_frames
                if frame.bt_detail.startswith("BLE AUX_SYNC_IND ")]
    pawr = [frame for frame in bt_frames
            if frame.bt_detail.startswith("BLE AUX_SCAN_RSP ")]
    bis = [frame for frame in bt_frames
           if frame.bt_detail.startswith("BLE BIS data channel")]
    if periodic:
        lines.append(f"  Periodic advertising: {len(periodic)} "
                     "AUX_SYNC_IND packet(s)")
    if pawr:
        lines.append(f"  PAwR responses: {len(pawr)} "
                     "AUX_SCAN_RSP packet(s)")
    if bis:
        lines.append(f"  Broadcast isochronous stream data: {len(bis)} "
                     "BIS packet(s) after BIGInfo")
    if devices:
        lines.append("  Bluetooth devices seen:")
        for address, item in sorted(devices.items(),
                                    key=lambda pair: pair[1]["first"]):
            label = item["name"] or "unnamed"
            uuids = (f" service UUIDs {', '.join(sorted(item['uuids'])[:6])}"
                     if item["uuids"] else "")
            lines.append(f"    {label} ({address}): {item['count']} "
                         f"packet(s) mentioning it{uuids}")
    lines.append("")
    coverage = {}
    for protocol, count in protocols.items():
        examples = {frame.bt_detail for frame in bt_frames
                    if frame.bt_protocol == protocol and frame.bt_detail}
        addresses = {frame.bt_addr for frame in bt_frames
                     if frame.bt_protocol == protocol and frame.bt_addr}
        malformed = any(frame.bt_malformed for frame in bt_frames
                        if frame.bt_protocol == protocol)
        coverage[protocol] = [count,
                              "malformed" if malformed and count == 1
                              else "readable",
                              examples, addresses]
    findings = []
    attack_events = []
    malformed_frames = [frame for frame in bt_frames if frame.bt_malformed]
    if malformed_frames:
        first = malformed_frames[0]
        findings.append(Finding(
            title=f"Malformed Bluetooth frames: {len(malformed_frames)}",
            description=("Bluetooth frames whose declared structure does "
                         "not fit the captured bytes. They are counted "
                         "and named, not translated into invented "
                         "protocol claims."),
            severity="low", confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=(f"{_stamp(first.time)} {first.bt_detail}; "
                      f"{len(malformed_frames)} malformed frame(s)"),
            pattern="bluetooth_malformed", timestamp=_stamp(first.time),
            interpretation=("Malformed Bluetooth | declared lengths or "
                            "packet types do not fit the capture | "
                            "truncated capture, vendor extension, "
                            "capture started mid-stream")))
    pin_frames = [frame for frame in bt_frames if frame.bt_pin_length >= 0]
    if pin_frames:
        first = pin_frames[0]
        findings.append(Finding(
            title="Legacy Bluetooth PIN pairing visible at HCI",
            description=("A PIN Code Request Reply is present in the "
                         "HCI capture. Legacy PIN pairing is weaker "
                         "than Secure Simple Pairing and the PIN "
                         "material crosses the host-controller "
                         "interface; the value is not repeated here."),
            severity="medium", confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=(f"{_stamp(first.time)} peer {first.bt_addr or '?'} "
                      f"PIN length {first.bt_pin_length}"),
            pattern="bluetooth_legacy_pairing",
            timestamp=_stamp(first.time),
            interpretation=("Legacy Bluetooth pairing | PIN reply at "
                            "HCI instead of Secure Simple Pairing | "
                            "old headset or lab device with no SSP "
                            "support")))
        attack_events.append(("Legacy Bluetooth PIN pairing",
                              first.bt_addr or "Bluetooth peer",
                              "Bluetooth host"))
    key_frames = [frame for frame in bt_frames
                  if frame.bt_link_key_type >= 0]
    if key_frames:
        first = key_frames[0]
        findings.append(Finding(
            title="Bluetooth link key delivered at HCI",
            description=("A Link Key Notification crosses the "
                         "host-controller interface in this capture. "
                         "Anyone with the capture file and the right "
                         "context may reuse that key material; the "
                         "key value is not repeated here."),
            severity="medium", confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=(f"{_stamp(first.time)} peer {first.bt_addr or '?'} "
                      f"key type {first.bt_link_key_type}"),
            pattern="bluetooth_link_key_exposure",
            timestamp=_stamp(first.time),
            interpretation=("Bluetooth key exposure | link key "
                            "notification inside the capture | normal "
                            "HCI snoop log kept for debugging")))
    just_works = [frame for frame in bt_frames
                  if frame.bt_pairing_io == 3]
    if just_works:
        first = just_works[0]
        findings.append(Finding(
            title="Bluetooth pairing with NoInputNoOutput IO capability",
            description=("Pairing is negotiated with NoInputNoOutput "
                         "IO capability, the Just Works shape. That "
                         "association model does not authenticate the "
                         "peer by user comparison or passkey entry."),
            severity="medium", confidence=Confidence.MEDIUM,
            module=MODULE_ID,
            evidence=f"{_stamp(first.time)} {first.bt_detail}",
            pattern="bluetooth_just_works",
            timestamp=_stamp(first.time),
            interpretation=("Bluetooth Just Works pairing | "
                            "NoInputNoOutput IO capability | headless "
                            "peripheral with no display or keyboard")))
        attack_events.append(("Bluetooth Just Works pairing",
                              first.bt_addr or "Bluetooth peer",
                              "Bluetooth host"))
    att_values = [frame for frame in bt_frames
                  if frame.bt_att_opcode in (0x0B, 0x12, 0x16, 0x1B,
                                             0x1D, 0x52, 0xD2)
                  and len(frame.payload or b"") > 2]
    if att_values:
        first = att_values[0]
        findings.append(Finding(
            title=f"Bluetooth ATT values visible at HCI: {len(att_values)}",
            description=("ATT read, write, notification or indication "
                         "values are readable in the HCI capture. "
                         "That proves visibility to whoever holds the "
                         "capture; it does not by itself prove the "
                         "values crossed the air unencrypted."),
            severity="low", confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"{_stamp(first.time)} {first.bt_detail}",
            pattern="bluetooth_att_visible",
            timestamp=_stamp(first.time),
            interpretation=("Bluetooth ATT visibility | attribute "
                            "values readable at HCI | encrypted link "
                            "with a host-side snoop log")))
    echo_requests = [frame for frame in bt_frames
                     if frame.bt_l2cap_code == 0x08]
    if len(echo_requests) >= 10:
        first = echo_requests[0]
        findings.append(Finding(
            title=f"Repeated Bluetooth L2CAP echo requests: {len(echo_requests)}",
            description=("Repeated L2CAP echo requests are the l2ping "
                         "shape. A few are diagnostics; sustained "
                         "repetition can be used to probe or flood a "
                         "Bluetooth peer."),
            severity="low", confidence=Confidence.MEDIUM,
            module=MODULE_ID,
            evidence=f"{_stamp(first.time)} {first.bt_detail}",
            pattern="bluetooth_l2cap_echo",
            timestamp=_stamp(first.time),
            interpretation=("Bluetooth L2CAP echo flood shape | "
                            "repeated echo requests | l2ping "
                            "diagnostics in a lab")))
    advertising = [frame for frame in bt_frames
                   if frame.bt_name or frame.bt_uuids]
    if advertising:
        first = advertising[0]
        findings.append(Finding(
            title="Bluetooth identity broadcast in advertising or inquiry data",
            description=("A Bluetooth name or service UUID list is "
                         "broadcast in advertising, inquiry or scan "
                         "response data. Nearby receivers can fingerprint "
                         "the device without connecting."),
            severity="low", confidence=Confidence.HIGH,
            module=MODULE_ID,
            evidence=f"{_stamp(first.time)} {first.bt_detail}",
            pattern="bluetooth_advertising_identity",
            timestamp=_stamp(first.time),
            interpretation=("Bluetooth identity broadcast | name or "
                            "service UUIDs in advertising data | "
                            "normal discoverable peripheral")))
    return {"lines": lines, "findings": findings, "devices": devices,
            "coverage": coverage, "attack_events": attack_events}
