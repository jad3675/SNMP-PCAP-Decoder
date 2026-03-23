"""
SNMP BER decoder and PCAP packet processor.
"""

from .ber import parse_tlv, parse_integer, parse_oid, format_raw_value
from .oid_registry import resolve_oid
from .crypto import (_password_to_key_md5, _password_to_key_sha,
                     _decrypt_des, _decrypt_aes)
from .models import VarBind, SnmpMessage

from scapy.all import rdpcap, raw
from scapy.layers.inet import IP, UDP


# SNMP PDU types (context-class tags)
PDU_TYPES = {
    0: "GetRequest",
    1: "GetNextRequest",
    2: "GetResponse",
    3: "SetRequest",
    4: "Trap (v1)",
    5: "GetBulkRequest",
    6: "InformRequest",
    7: "Trap (v2c/v3)",
    8: "Report",
}

SNMP_ERRORS = {
    0: "noError",
    1: "tooBig",
    2: "noSuchName",
    3: "badValue",
    4: "readOnly",
    5: "genErr",
    6: "noAccess",
    7: "wrongType",
    8: "wrongLength",
    9: "wrongEncoding",
    10: "wrongValue",
    11: "noCreation",
    12: "inconsistentValue",
    13: "resourceUnavailable",
    14: "commitFailed",
    15: "undoFailed",
    16: "authorizationError",
    17: "notWritable",
    18: "inconsistentName",
}


def decode_varbinds(data: bytes) -> list[VarBind]:
    """Decode a varbind-list from raw BER bytes."""
    varbinds = []
    result = parse_tlv(data)
    if result is None:
        return varbinds
    _, _, _, vbl_data, _ = result

    offset = 0
    while offset < len(vbl_data):
        vb = parse_tlv(vbl_data, offset)
        if vb is None:
            break
        _, _, _, vb_data, offset = vb

        # Each varbind is SEQUENCE { OID, value }
        oid_tlv = parse_tlv(vb_data)
        if oid_tlv is None:
            continue
        _, _, _, oid_bytes, val_start = oid_tlv
        oid_str = parse_oid(oid_bytes)
        oid_name = resolve_oid(oid_str)

        val_tlv = parse_tlv(vb_data, val_start)
        if val_tlv is None:
            varbinds.append(VarBind(oid=oid_str, oid_name=oid_name, value=""))
            continue
        vtag, _, vcls, vdata, _ = val_tlv
        value_str = format_raw_value(vtag, vcls, vdata)
        tag_label = f"[{vcls}:{vtag}]"
        varbinds.append(VarBind(oid=oid_str, oid_name=oid_name, value=value_str, raw_tag=tag_label))

    return varbinds


def decode_pdu(data: bytes) -> tuple[str, int, str, int, list[VarBind]]:
    """Decode a PDU (GetRequest, GetResponse, etc.) Returns (pdu_type, request_id, error_status, error_index, varbinds)."""
    result = parse_tlv(data)
    if result is None:
        return ("Unknown", 0, "noError", 0, [])
    tag, constructed, cls, pdu_data, _ = result

    pdu_type = PDU_TYPES.get(tag, f"Unknown({tag})") if cls == 2 else f"Universal({tag})"

    # PDU internals: request-id, error-status, error-index, varbind-list
    offset = 0
    # request-id
    rid_tlv = parse_tlv(pdu_data, offset)
    if rid_tlv is None:
        return (pdu_type, 0, "noError", 0, [])
    _, _, _, rid_data, offset = rid_tlv
    request_id = parse_integer(rid_data)

    # For GetBulk: non-repeaters and max-repetitions instead of error-status/index
    err_tlv = parse_tlv(pdu_data, offset)
    if err_tlv is None:
        return (pdu_type, request_id, "noError", 0, [])
    _, _, _, err_data, offset = err_tlv
    error_code = parse_integer(err_data)
    error_status = SNMP_ERRORS.get(error_code, f"error({error_code})")
    if pdu_type == "GetBulkRequest":
        error_status = f"non-repeaters={error_code}"

    idx_tlv = parse_tlv(pdu_data, offset)
    if idx_tlv is None:
        return (pdu_type, request_id, error_status, 0, [])
    _, _, _, idx_data, offset = idx_tlv
    error_index = parse_integer(idx_data)
    if pdu_type == "GetBulkRequest":
        error_status += f", max-repetitions={error_index}"
        error_index = 0

    # varbind list
    varbinds = decode_varbinds(pdu_data[offset:]) if offset < len(pdu_data) else []

    return (pdu_type, request_id, error_status, error_index, varbinds)


def decode_snmp_v1v2c(data: bytes) -> dict:
    """Decode SNMPv1/v2c message from raw bytes."""
    result = parse_tlv(data)
    if result is None:
        return {"error": "Failed to parse outer SEQUENCE"}
    _, _, _, msg_data, _ = result

    offset = 0
    # version
    ver_tlv = parse_tlv(msg_data, offset)
    if ver_tlv is None:
        return {"error": "Failed to parse version"}
    _, _, _, ver_data, offset = ver_tlv
    version = parse_integer(ver_data)

    # community
    com_tlv = parse_tlv(msg_data, offset)
    if com_tlv is None:
        return {"error": "Failed to parse community"}
    _, _, _, com_data, offset = com_tlv
    community = com_data.decode("ascii", errors="replace")

    # PDU
    pdu_type, request_id, error_status, error_index, varbinds = decode_pdu(msg_data[offset:])

    return {
        "version": version,
        "community": community,
        "pdu_type": pdu_type,
        "request_id": request_id,
        "error_status": error_status,
        "error_index": error_index,
        "varbinds": varbinds,
    }


def decode_snmp_v3(data: bytes, username_filter: str = "",
                   auth_proto: str = "", auth_pass: str = "",
                   priv_proto: str = "", priv_pass: str = "") -> dict:
    """Decode SNMPv3 message. If encrypted, attempts decryption with provided credentials.
    If username_filter is set, only attempt decryption when the packet's USM username matches."""
    result = parse_tlv(data)
    if result is None:
        return {"error": "Failed to parse outer SEQUENCE"}
    _, _, _, msg_data, _ = result

    offset = 0
    # version
    ver_tlv = parse_tlv(msg_data, offset)
    if ver_tlv is None:
        return {"error": "Failed to parse version"}
    _, _, _, ver_data, offset = ver_tlv
    version = parse_integer(ver_data)

    # msgGlobalData (HeaderData) - SEQUENCE { msgID, msgMaxSize, msgFlags, msgSecurityModel }
    hdr_tlv = parse_tlv(msg_data, offset)
    if hdr_tlv is None:
        return {"error": "Failed to parse header"}
    _, _, _, hdr_data, offset = hdr_tlv

    h_off = 0
    id_tlv = parse_tlv(hdr_data, h_off)
    msg_id = parse_integer(id_tlv[3]) if id_tlv else 0
    if id_tlv:
        h_off = id_tlv[4]

    maxsz_tlv = parse_tlv(hdr_data, h_off)
    if maxsz_tlv:
        h_off = maxsz_tlv[4]

    flags_tlv = parse_tlv(hdr_data, h_off)
    msg_flags = flags_tlv[3][0] if flags_tlv and flags_tlv[3] else 0
    if flags_tlv:
        h_off = flags_tlv[4]

    auth_flag = bool(msg_flags & 0x01)
    priv_flag = bool(msg_flags & 0x02)

    # msgSecurityParameters (OCTET STRING wrapping a SEQUENCE)
    sec_tlv = parse_tlv(msg_data, offset)
    if sec_tlv is None:
        return {"error": "Failed to parse security params"}
    _, _, _, sec_raw, offset = sec_tlv

    # Parse the inner sequence
    sec_seq = parse_tlv(sec_raw)
    engine_id = b""
    engine_boots = 0
    engine_time = 0
    username = ""
    auth_params = b""
    priv_params = b""

    if sec_seq:
        _, _, _, sec_data, _ = sec_seq
        s_off = 0
        # engineID
        eid_tlv = parse_tlv(sec_data, s_off)
        if eid_tlv:
            engine_id = eid_tlv[3]
            s_off = eid_tlv[4]
        # engineBoots
        eb_tlv = parse_tlv(sec_data, s_off)
        if eb_tlv:
            engine_boots = parse_integer(eb_tlv[3])
            s_off = eb_tlv[4]
        # engineTime
        et_tlv = parse_tlv(sec_data, s_off)
        if et_tlv:
            engine_time = parse_integer(et_tlv[3])
            s_off = et_tlv[4]
        # userName
        un_tlv = parse_tlv(sec_data, s_off)
        if un_tlv:
            username = un_tlv[3].decode("ascii", errors="replace")
            s_off = un_tlv[4]
        # authParams
        ap_tlv = parse_tlv(sec_data, s_off)
        if ap_tlv:
            auth_params = ap_tlv[3]
            s_off = ap_tlv[4]
        # privParams
        pp_tlv = parse_tlv(sec_data, s_off)
        if pp_tlv:
            priv_params = pp_tlv[3]

    info = {
        "version": 3,
        "community": username or "(v3)",
        "v3_engine_id": "0x" + engine_id.hex() if engine_id else "",
        "v3_context_name": "",
        "v3_security_level": msg_flags & 0x03,
        "msg_id": msg_id,
        "auth_flag": auth_flag,
        "priv_flag": priv_flag,
    }

    # msgData - either plaintext (ScopedPDU) or encrypted
    remaining = msg_data[offset:]

    if priv_flag:
        # Encrypted - remaining is OCTET STRING containing encrypted ScopedPDU
        enc_tlv = parse_tlv(remaining)
        if enc_tlv is None:
            info["error"] = "Encrypted payload (no credentials provided)" if not priv_pass else "Failed to parse encrypted data"
            info["pdu_type"] = "Encrypted"
            info["request_id"] = msg_id
            info["error_status"] = "noError"
            info["error_index"] = 0
            info["varbinds"] = []
            return info

        encrypted_data = enc_tlv[3]

        if username_filter and username and username != username_filter:
            info["error"] = f"Encrypted (username '{username}' does not match provided credentials for '{username_filter}')"
            info["pdu_type"] = "Encrypted"
            info["request_id"] = msg_id
            info["error_status"] = "noError"
            info["error_index"] = 0
            info["varbinds"] = []
            return info

        if not priv_pass:
            info["error"] = "Encrypted (privacy password required to decrypt)"
            info["pdu_type"] = "Encrypted"
            info["request_id"] = msg_id
            info["error_status"] = "noError"
            info["error_index"] = 0
            info["varbinds"] = []
            return info

        # Derive keys
        auth_p = auth_proto.upper() if auth_proto else "MD5"
        if auth_p == "SHA":
            auth_key = _password_to_key_sha(auth_pass, engine_id) if auth_pass else b""
            priv_key = _password_to_key_sha(priv_pass, engine_id)
        else:
            auth_key = _password_to_key_md5(auth_pass, engine_id) if auth_pass else b""
            priv_key = _password_to_key_md5(priv_pass, engine_id)

        priv_p = priv_proto.upper() if priv_proto else "DES"
        if priv_p == "AES" or priv_p == "AES128":
            decrypted = _decrypt_aes(priv_key, engine_boots, engine_time, priv_params, encrypted_data)
        else:
            decrypted = _decrypt_des(priv_key, engine_boots, priv_params, encrypted_data)

        if decrypted is None:
            info["error"] = "Decryption failed (wrong credentials or unsupported algorithm)"
            info["pdu_type"] = "Encrypted"
            info["request_id"] = msg_id
            info["error_status"] = "noError"
            info["error_index"] = 0
            info["varbinds"] = []
            return info

        remaining = decrypted

    # Parse ScopedPDU: SEQUENCE { contextEngineID, contextName, PDU }
    scoped_tlv = parse_tlv(remaining)
    if scoped_tlv is None:
        info["error"] = "Failed to parse ScopedPDU"
        info["pdu_type"] = "Unknown"
        info["request_id"] = msg_id
        info["error_status"] = "noError"
        info["error_index"] = 0
        info["varbinds"] = []
        return info

    _, _, _, scoped_data, _ = scoped_tlv
    sc_off = 0
    ce_tlv = parse_tlv(scoped_data, sc_off)
    if ce_tlv:
        sc_off = ce_tlv[4]
    cn_tlv = parse_tlv(scoped_data, sc_off)
    if cn_tlv:
        info["v3_context_name"] = cn_tlv[3].decode("ascii", errors="replace")
        sc_off = cn_tlv[4]

    # PDU
    pdu_type, request_id, error_status, error_index, varbinds = decode_pdu(scoped_data[sc_off:])
    info["pdu_type"] = pdu_type
    info["request_id"] = request_id
    info["error_status"] = error_status
    info["error_index"] = error_index
    info["varbinds"] = varbinds
    return info


# ── Packet processing ────────────────────────────────────────────────────────

def process_pcap(filepath: str, username: str = "",
                 auth_proto: str = "", auth_pass: str = "",
                 priv_proto: str = "", priv_pass: str = "") -> list[SnmpMessage]:
    """Read a pcap file and decode all SNMP packets."""
    packets = rdpcap(filepath)
    messages = []

    for pkt in packets:
        if not pkt.haslayer(UDP):
            continue
        udp = pkt[UDP]
        # SNMP typically on port 161/162, but also check payload
        sport = udp.sport
        dport = udp.dport
        if not (sport in (161, 162) or dport in (161, 162) or
                sport in (10161, 10162) or dport in (10161, 10162)):
            # Try to detect SNMP on non-standard ports by checking first byte
            payload = raw(udp.payload)
            if not payload or payload[0] != 0x30:
                continue

        payload = raw(udp.payload)
        if not payload:
            continue

        src_ip = pkt[IP].src if pkt.haslayer(IP) else "?"
        dst_ip = pkt[IP].dst if pkt.haslayer(IP) else "?"
        timestamp = float(pkt.time)

        # Peek at version to decide decoder
        try:
            outer = parse_tlv(payload)
            if outer is None:
                continue
            ver_tlv = parse_tlv(outer[3])
            if ver_tlv is None:
                continue
            ver = parse_integer(ver_tlv[3])
        except Exception:
            continue

        try:
            if ver == 3:
                info = decode_snmp_v3(payload, username, auth_proto, auth_pass, priv_proto, priv_pass)
            else:
                info = decode_snmp_v1v2c(payload)
        except Exception as e:
            info = {
                "version": ver,
                "community": "",
                "pdu_type": "DecodeError",
                "request_id": 0,
                "error_status": "noError",
                "error_index": 0,
                "varbinds": [],
                "error": str(e),
            }

        msg = SnmpMessage(
            timestamp=timestamp,
            src_ip=src_ip,
            src_port=sport,
            dst_ip=dst_ip,
            dst_port=dport,
            version=info.get("version", ver),
            community=info.get("community", ""),
            pdu_type=info.get("pdu_type", "Unknown"),
            request_id=info.get("request_id", 0),
            error_status=info.get("error_status", "noError"),
            error_index=info.get("error_index", 0),
            varbinds=info.get("varbinds", []),
            raw_hex=payload.hex(),
            v3_engine_id=info.get("v3_engine_id", ""),
            v3_context_name=info.get("v3_context_name", ""),
            v3_security_level=info.get("v3_security_level", 0),
            decode_error=info.get("error", ""),
        )
        messages.append(msg)

    return messages
