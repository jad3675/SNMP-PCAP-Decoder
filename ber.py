"""
ASN.1 / BER manual parsing helpers.
"""

from .oid_registry import resolve_oid


def parse_tlv(data: bytes, offset: int = 0):
    """Parse a single TLV from data at offset. Returns (tag, constructed, class_, value_bytes, next_offset)."""
    if offset >= len(data):
        return None
    tag_byte = data[offset]
    cls = (tag_byte >> 6) & 0x3
    constructed = bool(tag_byte & 0x20)
    tag = tag_byte & 0x1F
    offset += 1

    if tag == 0x1F:
        tag = 0
        while offset < len(data):
            b = data[offset]
            offset += 1
            tag = (tag << 7) | (b & 0x7F)
            if not (b & 0x80):
                break

    if offset >= len(data):
        return None
    length = data[offset]
    offset += 1
    if length & 0x80:
        n_bytes = length & 0x7F
        if n_bytes == 0 or offset + n_bytes > len(data):
            return None
        length = int.from_bytes(data[offset:offset + n_bytes], "big")
        offset += n_bytes

    if offset + length > len(data):
        length = len(data) - offset

    value = data[offset:offset + length]
    return (tag, constructed, cls, value, offset + length)


def parse_integer(data: bytes) -> int:
    if not data:
        return 0
    return int.from_bytes(data, "big", signed=True)


def parse_oid(data: bytes) -> str:
    if not data:
        return ""
    components = []
    first = data[0]
    components.append(str(first // 40))
    components.append(str(first % 40))
    val = 0
    for b in data[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            components.append(str(val))
            val = 0
    return ".".join(components)


def format_raw_value(tag: int, cls: int, data: bytes) -> str:
    """Format a raw BER value based on universal tag."""
    if cls == 0:  # Universal
        if tag == 2:  # INTEGER
            return str(parse_integer(data))
        if tag == 4:  # OCTET STRING
            if data and all(32 <= b < 127 or b in (9, 10, 13) for b in data):
                return data.decode("ascii", errors="replace")
            if len(data) == 6:
                return ":".join(f"{b:02x}" for b in data)
            if len(data) == 4:
                return ".".join(str(b) for b in data)
            return "0x" + data.hex() if data else '""'
        if tag == 5:  # NULL
            return ""
        if tag == 6:  # OID
            oid_str = parse_oid(data)
            resolved = resolve_oid(oid_str)
            return f"{resolved} ({oid_str})" if resolved != oid_str else oid_str
    if cls == 1:  # Application
        if tag == 0:  # IpAddress
            if len(data) == 4:
                return ".".join(str(b) for b in data)
        if tag == 1:  # Counter32
            return str(int.from_bytes(data, "big", signed=False))
        if tag == 2:  # Gauge32 / Unsigned32
            return str(int.from_bytes(data, "big", signed=False))
        if tag == 3:  # TimeTicks
            ticks = int.from_bytes(data, "big", signed=False)
            secs = ticks / 100
            days = int(secs // 86400)
            hrs = int((secs % 86400) // 3600)
            mins = int((secs % 3600) // 60)
            s = int(secs % 60)
            return f"{ticks} ({days}d {hrs}h {mins}m {s}s)"
        if tag == 6:  # Counter64
            return str(int.from_bytes(data, "big", signed=False))
    if cls == 2:  # Context
        if tag == 0:  # noSuchObject
            return "[noSuchObject]"
        if tag == 1:  # noSuchInstance
            return "[noSuchInstance]"
        if tag == 2:  # endOfMibView
            return "[endOfMibView]"
    # Fallback
    if data and all(32 <= b < 127 or b in (9, 10, 13) for b in data):
        return data.decode("ascii", errors="replace")
    return "0x" + data.hex() if data else ""
