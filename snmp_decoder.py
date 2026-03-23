"""
SNMP PCAP Decoder - A PyQt6 GUI tool for decoding SNMP traffic from pcap files.
Supports SNMPv1, v2c, and v3 (with user credentials).
"""

import sys
import json
import re
import struct
import hashlib
import hmac
from datetime import datetime
from pathlib import Path
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from typing import Optional

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QFileDialog, QTreeWidget, QTreeWidgetItem,
    QGroupBox, QLabel, QLineEdit, QComboBox, QSplitter,
    QTextEdit, QHeaderView, QMessageBox, QCheckBox, QStatusBar,
    QProgressDialog,
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QColor

from scapy.all import rdpcap, raw
from scapy.layers.inet import IP, UDP

from pyasn1.type.univ import Sequence, Integer, OctetString, ObjectIdentifier, Null
from pyasn1.codec.ber import decoder as ber_decoder
from pyasn1.error import PyAsn1Error


# ── Well-known OID name mappings ──────────────────────────────────────────────

OID_NAMES: dict[str, str] = {
    "1.3.6.1.2.1.1.1": "sysDescr",
    "1.3.6.1.2.1.1.2": "sysObjectID",
    "1.3.6.1.2.1.1.3": "sysUpTime",
    "1.3.6.1.2.1.1.4": "sysContact",
    "1.3.6.1.2.1.1.5": "sysName",
    "1.3.6.1.2.1.1.6": "sysLocation",
    "1.3.6.1.2.1.1.7": "sysServices",
    "1.3.6.1.2.1.2.1": "ifNumber",
    "1.3.6.1.2.1.2.2.1.1": "ifIndex",
    "1.3.6.1.2.1.2.2.1.2": "ifDescr",
    "1.3.6.1.2.1.2.2.1.3": "ifType",
    "1.3.6.1.2.1.2.2.1.4": "ifMtu",
    "1.3.6.1.2.1.2.2.1.5": "ifSpeed",
    "1.3.6.1.2.1.2.2.1.6": "ifPhysAddress",
    "1.3.6.1.2.1.2.2.1.7": "ifAdminStatus",
    "1.3.6.1.2.1.2.2.1.8": "ifOperStatus",
    "1.3.6.1.2.1.2.2.1.10": "ifInOctets",
    "1.3.6.1.2.1.2.2.1.16": "ifOutOctets",
    "1.3.6.1.2.1.3.1.1.1": "atIfIndex",
    "1.3.6.1.2.1.4.1": "ipForwarding",
    "1.3.6.1.2.1.4.3": "ipInReceives",
    "1.3.6.1.2.1.5.1": "icmpInMsgs",
    "1.3.6.1.2.1.6.5": "tcpActiveOpens",
    "1.3.6.1.2.1.6.10": "tcpInSegs",
    "1.3.6.1.2.1.7.1": "udpInDatagrams",
    "1.3.6.1.2.1.25.1.1": "hrSystemUptime",
    "1.3.6.1.2.1.25.2.2": "hrMemorySize",
    "1.3.6.1.2.1.25.3.3.1.2": "hrProcessorLoad",
    "1.3.6.1.2.1.31.1.1.1.1": "ifName",
    "1.3.6.1.2.1.31.1.1.1.6": "ifHCInOctets",
    "1.3.6.1.2.1.31.1.1.1.10": "ifHCOutOctets",
    "1.3.6.1.2.1.31.1.1.1.18": "ifAlias",
    "1.3.6.1.2.1.47.1.1.1.1.7": "entPhysicalName",
    "1.3.6.1.4.1": "enterprises",
}

# Snapshot of built-in OID names so MIB loading doesn't overwrite them
_BUILTIN_OID_NAMES: dict[str, str] = dict(OID_NAMES)

# Common enterprise prefixes
ENTERPRISE_NAMES: dict[str, str] = {
    "1.3.6.1.4.1.9": "cisco",
    "1.3.6.1.4.1.2021": "ucdavis (net-snmp)",
    "1.3.6.1.4.1.2636": "juniper",
    "1.3.6.1.4.1.25506": "h3c",
    "1.3.6.1.4.1.311": "microsoft",
    "1.3.6.1.4.1.8072": "net-snmp",
    "1.3.6.1.4.1.2011": "huawei",
    "1.3.6.1.4.1.6527": "nokia",
    "1.3.6.1.4.1.12356": "fortinet",
    "1.3.6.1.4.1.30065": "arista",
}

# ── MIB file parser ───────────────────────────────────────────────────────────

# Loaded MIB OID→name mappings (populated at runtime by load_mibs)
MIB_LOADED_OIDS: dict[str, str] = {}


def load_mibs(paths: list[str]) -> tuple[int, list[str]]:
    """
    Parse MIB files and extract OID-to-name mappings.
    Handles standard SMIv1/SMIv2 MIB definitions.

    Returns (count_of_oids_loaded, list_of_errors).

    Supports:
      - OBJECT IDENTIFIER ::= { parent child-oid }
      - OBJECT-TYPE ... ::= { parent child-oid }
      - OBJECT-IDENTITY ... ::= { parent child-oid }
      - MODULE-IDENTITY ... ::= { parent child-oid }
      - NOTIFICATION-TYPE ... ::= { parent child-oid }
      - OBJECT-GROUP ... ::= { parent child-oid }
    """
    # Seed with well-known root OIDs for resolution
    name_to_oid: dict[str, str] = {
        "iso": "1",
        "org": "1.3",
        "dod": "1.3.6",
        "internet": "1.3.6.1",
        "mgmt": "1.3.6.1.2",
        "mib-2": "1.3.6.1.2.1",
        "system": "1.3.6.1.2.1.1",
        "interfaces": "1.3.6.1.2.1.2",
        "at": "1.3.6.1.2.1.3",
        "ip": "1.3.6.1.2.1.4",
        "icmp": "1.3.6.1.2.1.5",
        "tcp": "1.3.6.1.2.1.6",
        "udp": "1.3.6.1.2.1.7",
        "snmp": "1.3.6.1.2.1.11",
        "ifMIB": "1.3.6.1.2.1.31",
        "private": "1.3.6.1.4",
        "enterprises": "1.3.6.1.4.1",
        "experimental": "1.3.6.1.3",
        "directory": "1.3.6.1.1",
        "snmpV2": "1.3.6.1.6",
        "snmpModules": "1.3.6.1.6.3",
        "transmission": "1.3.6.1.2.1.10",
        "host": "1.3.6.1.2.1.25",
        "snmpMIB": "1.3.6.1.6.3.1",
        "snmpFrameworkMIB": "1.3.6.1.6.3.10",
    }

    errors = []
    total_loaded = 0

    # Collect all MIB files (recursive)
    mib_files: list[Path] = []
    skip_extensions = frozenset({
        ".py", ".pyc", ".pyo", ".exe", ".dll", ".so", ".o", ".a",
        ".zip", ".gz", ".tar", ".bz2", ".xz", ".7z", ".rar",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".svg", ".ico",
        ".pdf", ".doc", ".docx", ".xls", ".xlsx",
        ".pcap", ".pcapng", ".cap", ".json", ".xml", ".yaml", ".yml",
        ".md", ".rst", ".html", ".htm", ".css", ".js",
        ".ini", ".cfg", ".conf", ".log", ".bak", ".tmp",
        ".git", ".gitignore", ".DS_Store",
    })

    def _is_mib_candidate(f: Path) -> bool:
        """Check if a file is likely a MIB definition file."""
        if not f.is_file():
            return False
        if f.name.startswith("."):
            return False
        ext = f.suffix.lower()
        # Explicit MIB extensions - always accept
        if ext in (".mib", ".my"):
            return True
        # Skip known non-MIB extensions
        if ext in skip_extensions:
            return False
        # Extensionless files or .txt - accept (common in MIB collections)
        return True

    for p in paths:
        path = Path(p)
        if path.is_file():
            mib_files.append(path)
        elif path.is_dir():
            # Recursively walk the directory tree
            for f in sorted(path.rglob("*")):
                if _is_mib_candidate(f):
                    mib_files.append(f)

    # Pattern to match: objectName OBJECT-TYPE/OBJECT IDENTIFIER/etc ... ::= { parentName subId }
    # We do two passes to handle forward references within the same set of files.
    raw_entries: list[tuple[str, str, str]] = []  # (child_name, parent_name, sub_id)

    # Reserved words that should never be treated as OID names
    _reserved = frozenset({
        "IMPORTS", "EXPORTS", "BEGIN", "END", "FROM", "SEQUENCE", "OF",
        "INTEGER", "OCTET", "STRING", "OBJECT", "IDENTIFIER", "NULL",
        "MODULE", "DEFINITIONS", "SYNTAX", "ACCESS", "STATUS", "DESCRIPTION",
        "INDEX", "AUGMENTS", "DEFVAL", "REFERENCE", "UNITS", "MAX-ACCESS",
        "MIN-ACCESS", "NOTIFICATION", "GROUP", "COMPLIANCE", "MANDATORY-GROUPS",
    })

    assign_pattern = re.compile(
        r'(\w[\w-]*)\s+'
        r'(?:OBJECT[- ](?:TYPE|IDENTITY|IDENTIFIER|GROUP)|MODULE-IDENTITY|NOTIFICATION-TYPE|MODULE-COMPLIANCE)'
        r'[\s\S]*?::=\s*\{\s*(\w[\w-]*)\s+(\d+)\s*\}',
        re.MULTILINE
    )
    # Simpler pattern for plain OBJECT IDENTIFIER assignments:
    #   name OBJECT IDENTIFIER ::= { parent sub }
    simple_pattern = re.compile(
        r'(\w[\w-]*)\s+OBJECT\s+IDENTIFIER\s*::=\s*\{\s*(\w[\w-]*)\s+(\d+)\s*\}',
        re.MULTILINE
    )

    for mib_file in mib_files:
        try:
            content = mib_file.read_text(encoding="utf-8", errors="replace")
            # Strip comments (-- to end of line)
            content = re.sub(r'--.*?(?:\n|$)', '\n', content)
            # Strip IMPORTS blocks (they reference external symbols, not define OIDs)
            content = re.sub(r'IMPORTS\s+[\s\S]*?;', '', content)

            for m in assign_pattern.finditer(content):
                name = m.group(1)
                if name not in _reserved and m.group(2) not in _reserved:
                    raw_entries.append((name, m.group(2), m.group(3)))
            for m in simple_pattern.finditer(content):
                name = m.group(1)
                if name not in _reserved and m.group(2) not in _reserved:
                    raw_entries.append((name, m.group(2), m.group(3)))
        except Exception as e:
            errors.append(f"{mib_file.name}: {e}")

    # Resolve entries iteratively (handle forward refs across files)
    unresolved = raw_entries[:]
    for _pass in range(5):  # max 5 resolution passes
        still_unresolved = []
        for child_name, parent_name, sub_id in unresolved:
            if parent_name in name_to_oid:
                resolved_oid = f"{name_to_oid[parent_name]}.{sub_id}"
                name_to_oid[child_name] = resolved_oid
                total_loaded += 1
            else:
                still_unresolved.append((child_name, parent_name, sub_id))
        unresolved = still_unresolved
        if not unresolved:
            break

    if unresolved:
        errors.append(f"{len(unresolved)} OIDs could not be resolved (unknown parent objects)")

    # Merge into the global maps (don't overwrite built-in well-known names)
    for name, oid in name_to_oid.items():
        MIB_LOADED_OIDS[oid] = name
        if oid not in _BUILTIN_OID_NAMES:
            OID_NAMES[oid] = name

    return total_loaded, errors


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


def resolve_oid(oid_str: str) -> str:
    """Resolve an OID to a human-readable name, trying longest prefix match.
    Checks built-in names, MIB-loaded names, and enterprise prefixes."""
    # Direct lookup in merged map (OID_NAMES includes MIB-loaded)
    if oid_str in OID_NAMES:
        return OID_NAMES[oid_str]
    if oid_str in MIB_LOADED_OIDS:
        return MIB_LOADED_OIDS[oid_str]

    # Try progressively shorter prefixes
    parts = oid_str.split(".")
    for i in range(len(parts), 0, -1):
        prefix = ".".join(parts[:i])
        suffix = ".".join(parts[i:])
        if prefix in OID_NAMES:
            return f"{OID_NAMES[prefix]}.{suffix}" if suffix else OID_NAMES[prefix]
        if prefix in MIB_LOADED_OIDS:
            return f"{MIB_LOADED_OIDS[prefix]}.{suffix}" if suffix else MIB_LOADED_OIDS[prefix]
        if prefix in ENTERPRISE_NAMES:
            return f"{ENTERPRISE_NAMES[prefix]}::{suffix}" if suffix else ENTERPRISE_NAMES[prefix]

    return oid_str


def format_value(val) -> str:
    """Format an ASN.1 value for display."""
    if isinstance(val, OctetString):
        raw_bytes = bytes(val)
        # Check if printable ASCII
        if raw_bytes and all(32 <= b < 127 or b in (9, 10, 13) for b in raw_bytes):
            return raw_bytes.decode("ascii", errors="replace")
        # MAC address (6 bytes)
        if len(raw_bytes) == 6:
            return ":".join(f"{b:02x}" for b in raw_bytes)
        # IP address (4 bytes)
        if len(raw_bytes) == 4:
            return ".".join(str(b) for b in raw_bytes)
        return "0x" + raw_bytes.hex()
    if isinstance(val, ObjectIdentifier):
        oid_str = str(val)
        resolved = resolve_oid(oid_str)
        return f"{resolved} ({oid_str})" if resolved != oid_str else oid_str
    if isinstance(val, Null) or val is None:
        return ""
    return str(val)


# ── ASN.1 / BER manual parsing helpers ───────────────────────────────────────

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


@dataclass
class VarBind:
    oid: str
    oid_name: str
    value: str
    raw_tag: str = ""


@dataclass
class SnmpMessage:
    timestamp: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    version: int  # 0=v1, 1=v2c, 3=v3
    community: str  # or username for v3
    pdu_type: str
    request_id: int
    error_status: str
    error_index: int
    varbinds: list[VarBind] = field(default_factory=list)
    raw_hex: str = ""
    v3_engine_id: str = ""
    v3_context_name: str = ""
    v3_security_level: int = 0
    decode_error: str = ""

    @property
    def version_str(self) -> str:
        return {0: "v1", 1: "v2c", 3: "v3"}.get(self.version, f"?({self.version})")

    @property
    def direction_label(self) -> str:
        return f"{self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"

    def to_dict(self, include_raw: bool = False) -> dict:
        """Convert to a JSON-serializable dictionary."""
        d = {
            "timestamp": self.timestamp,
            "timestamp_iso": datetime.fromtimestamp(self.timestamp).isoformat(),
            "source": {"ip": self.src_ip, "port": self.src_port},
            "destination": {"ip": self.dst_ip, "port": self.dst_port},
            "snmp_version": self.version_str,
            "pdu_type": self.pdu_type,
            "request_id": self.request_id,
        }
        if self.version == 3:
            d["username"] = self.community
            d["engine_id"] = self.v3_engine_id
            d["context_name"] = self.v3_context_name
            sec = {0: "noAuthNoPriv", 1: "authNoPriv", 3: "authPriv"}
            d["security_level"] = sec.get(self.v3_security_level, str(self.v3_security_level))
        else:
            d["community"] = self.community

        if self.error_status != "noError":
            d["error_status"] = self.error_status
            d["error_index"] = self.error_index

        if self.decode_error:
            d["decode_error"] = self.decode_error

        d["varbinds"] = [
            {
                "oid": vb.oid,
                "name": vb.oid_name,
                "value": vb.value,
            }
            for vb in self.varbinds
        ]

        if include_raw:
            d["raw_hex"] = self.raw_hex

        return d


def export_json(messages: list["SnmpMessage"], filepath: str,
                include_raw: bool = False, pretty: bool = True):
    """Export decoded SNMP messages to a JSON file."""
    # Build request/response conversation pairs
    req_map: dict[int, list] = defaultdict(list)
    for msg in messages:
        req_map[msg.request_id].append(msg)

    conversations = []
    seen_ids = set()

    for msg in messages:
        rid = msg.request_id
        if rid in seen_ids:
            continue
        seen_ids.add(rid)

        group = req_map[rid]
        requests = [m for m in group if m.pdu_type in
                    ("GetRequest", "GetNextRequest", "GetBulkRequest", "SetRequest")]
        responses = [m for m in group if m.pdu_type == "GetResponse"]
        others = [m for m in group if m not in requests and m not in responses]

        if requests and responses:
            for req in requests:
                # Find best matching response
                resp = None
                for r in responses:
                    if r.src_ip == req.dst_ip:
                        resp = r
                        break
                conv = {
                    "request_id": rid,
                    "request": req.to_dict(include_raw),
                    "response": resp.to_dict(include_raw) if resp else None,
                }
                conversations.append(conv)
        else:
            # Standalone packets (traps, informs, unmatched, etc.)
            for m in group:
                conversations.append({
                    "request_id": rid,
                    "packet": m.to_dict(include_raw),
                })

    output = {
        "metadata": {
            "exported_at": datetime.now().isoformat(),
            "total_packets": len(messages),
            "conversations": len(conversations),
        },
        "packets": [m.to_dict(include_raw) for m in messages],
        "conversations": conversations,
    }

    indent = 2 if pretty else None
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=indent, ensure_ascii=False)


# ── SNMPv3 decryption helpers ────────────────────────────────────────────────

def _password_to_key_md5(password: str, engine_id: bytes) -> bytes:
    """RFC 3414 password-to-key using MD5."""
    pwd = password.encode("utf-8")
    h = hashlib.md5()
    count = 0
    pwd_idx = 0
    pwd_len = len(pwd)
    buf = bytearray(64)
    while count < 1048576:
        for i in range(64):
            buf[i] = pwd[pwd_idx % pwd_len]
            pwd_idx += 1
        h.update(buf)
        count += 64
    key = h.digest()
    return hashlib.md5(key + engine_id + key).digest()


def _password_to_key_sha(password: str, engine_id: bytes) -> bytes:
    """RFC 3414 password-to-key using SHA-1."""
    pwd = password.encode("utf-8")
    h = hashlib.sha1()
    count = 0
    pwd_idx = 0
    pwd_len = len(pwd)
    buf = bytearray(64)
    while count < 1048576:
        for i in range(64):
            buf[i] = pwd[pwd_idx % pwd_len]
            pwd_idx += 1
        h.update(buf)
        count += 64
    key = h.digest()
    return hashlib.sha1(key + engine_id + key).digest()


def _decrypt_des(priv_key: bytes, engine_boots: int, priv_params: bytes, encrypted: bytes) -> Optional[bytes]:
    """Decrypt SNMPv3 DES (RFC 3414)."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        des_key = priv_key[:8]
        pre_iv = priv_key[8:16]
        if len(priv_params) < 8:
            return None
        iv = bytes(a ^ b for a, b in zip(pre_iv, priv_params[:8]))
        cipher = Cipher(algorithms.TripleDES(des_key), modes.CBC(iv))
        dec = cipher.decryptor()
        plaintext = dec.update(encrypted) + dec.finalize()
        return plaintext
    except Exception:
        return None


def _decrypt_aes(priv_key: bytes, engine_boots: int, engine_time: int,
                 priv_params: bytes, encrypted: bytes) -> Optional[bytes]:
    """Decrypt SNMPv3 AES-128 (RFC 3826)."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        aes_key = priv_key[:16]
        iv = struct.pack(">II", engine_boots, engine_time) + priv_params[:8]
        if len(iv) < 16:
            iv = iv.ljust(16, b"\x00")
        cipher = Cipher(algorithms.AES(aes_key), modes.CFB(iv))
        dec = cipher.decryptor()
        plaintext = dec.update(encrypted) + dec.finalize()
        return plaintext
    except Exception:
        return None


# ── SNMP BER decoder ─────────────────────────────────────────────────────────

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


# ── GUI ───────────────────────────────────────────────────────────────────────

class MibLoaderThread(QThread):
    """Background thread for loading MIB files without freezing the UI."""
    progress = pyqtSignal(str)  # status message
    finished_loading = pyqtSignal(int, list)  # (count, errors)

    def __init__(self, paths: list[str]):
        super().__init__()
        self.paths = paths

    def run(self):
        self.progress.emit("Scanning for MIB files...")
        count, errors = load_mibs(self.paths)
        self.finished_loading.emit(count, errors)


class SnmpDecoderWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("SNMP PCAP Decoder")
        self.setMinimumSize(1100, 700)
        self.messages: list[SnmpMessage] = []
        self._build_ui()

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(8, 8, 8, 8)

        # ── Top bar: file open + v3 credentials ──
        top = QHBoxLayout()

        self.file_label = QLabel("No file loaded")
        self.file_label.setStyleSheet("color: #888;")
        top.addWidget(self.file_label, 1)

        open_btn = QPushButton("Open PCAP")
        open_btn.setFixedWidth(120)
        open_btn.clicked.connect(self._open_file)
        top.addWidget(open_btn)

        self.export_btn = QPushButton("Export JSON")
        self.export_btn.setFixedWidth(120)
        self.export_btn.setEnabled(False)
        self.export_btn.clicked.connect(self._export_json)
        top.addWidget(self.export_btn)

        layout.addLayout(top)

        # ── MIB loading ──
        mib_group = QGroupBox("MIB Files (optional - for richer OID name resolution)")
        mib_layout = QHBoxLayout(mib_group)
        mib_layout.setContentsMargins(8, 4, 8, 4)

        self.mib_path_edit = QLineEdit()
        self.mib_path_edit.setPlaceholderText("Path to MIB file or directory containing MIBs...")
        mib_layout.addWidget(self.mib_path_edit)

        browse_mib_btn = QPushButton("Browse")
        browse_mib_btn.setFixedWidth(80)
        browse_mib_btn.clicked.connect(self._browse_mibs)
        mib_layout.addWidget(browse_mib_btn)

        load_mib_btn = QPushButton("Load MIBs")
        load_mib_btn.setFixedWidth(100)
        load_mib_btn.clicked.connect(self._load_mibs)
        mib_layout.addWidget(load_mib_btn)

        self.mib_status_label = QLabel("")
        self.mib_status_label.setStyleSheet("color: #888; font-size: 9pt;")
        mib_layout.addWidget(self.mib_status_label)

        layout.addWidget(mib_group)

        # ── SNMPv3 credentials group ──
        v3_group = QGroupBox("SNMPv3 Credentials (only needed for encrypted v3 traffic)")
        v3_layout = QHBoxLayout(v3_group)
        v3_layout.setContentsMargins(8, 4, 8, 4)

        v3_layout.addWidget(QLabel("Username:"))
        self.v3_username = QLineEdit()
        self.v3_username.setPlaceholderText("SNMPv3 username")
        self.v3_username.setFixedWidth(140)
        v3_layout.addWidget(self.v3_username)

        v3_layout.addWidget(QLabel("Auth:"))
        self.auth_proto = QComboBox()
        self.auth_proto.addItems(["MD5", "SHA"])
        self.auth_proto.setFixedWidth(70)
        v3_layout.addWidget(self.auth_proto)

        self.auth_pass = QLineEdit()
        self.auth_pass.setPlaceholderText("Auth password")
        self.auth_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.auth_pass.setFixedWidth(160)
        v3_layout.addWidget(self.auth_pass)

        v3_layout.addWidget(QLabel("Priv:"))
        self.priv_proto = QComboBox()
        self.priv_proto.addItems(["DES", "AES"])
        self.priv_proto.setFixedWidth(70)
        v3_layout.addWidget(self.priv_proto)

        self.priv_pass = QLineEdit()
        self.priv_pass.setPlaceholderText("Privacy password")
        self.priv_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.priv_pass.setFixedWidth(160)
        v3_layout.addWidget(self.priv_pass)

        self.show_pass_cb = QCheckBox("Show")
        self.show_pass_cb.toggled.connect(self._toggle_passwords)
        v3_layout.addWidget(self.show_pass_cb)

        v3_layout.addStretch()

        reload_btn = QPushButton("Re-decode")
        reload_btn.setToolTip("Re-decode the current file with updated v3 credentials")
        reload_btn.clicked.connect(self._reload)
        v3_layout.addWidget(reload_btn)

        layout.addWidget(v3_group)

        # ── Filter bar ──
        filter_layout = QHBoxLayout()
        filter_layout.addWidget(QLabel("Filter:"))
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("Type to filter by IP, OID, PDU type, value...")
        self.filter_edit.textChanged.connect(self._apply_filter)
        filter_layout.addWidget(self.filter_edit)

        self.version_filter = QComboBox()
        self.version_filter.addItems(["All Versions", "v1", "v2c", "v3"])
        self.version_filter.currentTextChanged.connect(self._apply_filter)
        self.version_filter.setFixedWidth(110)
        filter_layout.addWidget(self.version_filter)

        self.pdu_filter = QComboBox()
        self.pdu_filter.addItems(["All PDU Types", "GetRequest", "GetNextRequest",
                                   "GetResponse", "SetRequest", "GetBulkRequest",
                                   "Trap", "InformRequest", "Report"])
        self.pdu_filter.currentTextChanged.connect(self._apply_filter)
        self.pdu_filter.setFixedWidth(140)
        filter_layout.addWidget(self.pdu_filter)

        layout.addLayout(filter_layout)

        # ── Splitter: packet list + detail ──
        splitter = QSplitter(Qt.Orientation.Vertical)

        # Packet tree
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["#", "Time", "Source", "Destination", "Ver", "Community/User",
                                    "PDU Type", "ReqID", "OIDs", "Error"])
        self.tree.setRootIsDecorated(False)
        self.tree.setAlternatingRowColors(True)
        header = self.tree.header()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        self.tree.setColumnWidth(0, 40)
        self.tree.setColumnWidth(1, 90)
        self.tree.setColumnWidth(2, 150)
        self.tree.setColumnWidth(3, 150)
        self.tree.setColumnWidth(4, 35)
        self.tree.setColumnWidth(5, 110)
        self.tree.setColumnWidth(6, 120)
        self.tree.setColumnWidth(7, 70)
        self.tree.setColumnWidth(8, 250)
        self.tree.currentItemChanged.connect(self._on_select)

        mono = QFont("Consolas", 9)
        self.tree.setFont(mono)
        splitter.addWidget(self.tree)

        # Detail pane
        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setFont(QFont("Consolas", 10))
        splitter.addWidget(self.detail)

        splitter.setSizes([400, 300])
        layout.addWidget(splitter)

        # Status bar
        self.status = QStatusBar()
        self.setStatusBar(self.status)

        # Color scheme
        self.pdu_colors = {
            "GetRequest": QColor("#2196F3"),
            "GetNextRequest": QColor("#03A9F4"),
            "GetBulkRequest": QColor("#00BCD4"),
            "GetResponse": QColor("#4CAF50"),
            "SetRequest": QColor("#FF9800"),
            "Trap (v1)": QColor("#F44336"),
            "Trap (v2c/v3)": QColor("#F44336"),
            "InformRequest": QColor("#9C27B0"),
            "Report": QColor("#795548"),
        }

    def _toggle_passwords(self, show: bool):
        mode = QLineEdit.EchoMode.Normal if show else QLineEdit.EchoMode.Password
        self.auth_pass.setEchoMode(mode)
        self.priv_pass.setEchoMode(mode)

    def _open_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open PCAP file", "",
            "PCAP files (*.pcap *.pcapng *.cap);;All files (*)"
        )
        if path:
            self._load_file(path)

    def _load_file(self, path: str):
        self._current_file = path
        self.file_label.setText(path)
        self.file_label.setStyleSheet("color: #333;")
        try:
            self.messages = process_pcap(
                path,
                username=self.v3_username.text(),
                auth_proto=self.auth_proto.currentText(),
                auth_pass=self.auth_pass.text(),
                priv_proto=self.priv_proto.currentText(),
                priv_pass=self.priv_pass.text(),
            )
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to read pcap:\n{e}")
            return

        self._populate_tree()
        self.export_btn.setEnabled(bool(self.messages))
        self.status.showMessage(
            f"Loaded {len(self.messages)} SNMP packets from {Path(path).name}"
        )

    def _reload(self):
        if hasattr(self, "_current_file"):
            self._load_file(self._current_file)

    def _export_json(self):
        if not self.messages:
            return
        default_name = ""
        if hasattr(self, "_current_file"):
            default_name = str(Path(self._current_file).with_suffix(".json"))
        path, _ = QFileDialog.getSaveFileName(
            self, "Export as JSON", default_name,
            "JSON files (*.json);;All files (*)"
        )
        if not path:
            return

        # Ask about options via a simple check
        include_raw = False
        reply = QMessageBox.question(
            self, "Export Options",
            "Include raw hex payload in the export?\n\n"
            "Yes = include (larger file, useful for debugging)\n"
            "No = omit (cleaner, human-readable output)",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            include_raw = True

        try:
            export_json(self.messages, path, include_raw=include_raw)
            self.status.showMessage(f"Exported {len(self.messages)} packets to {Path(path).name}")
            QMessageBox.information(self, "Export Complete",
                                    f"Saved {len(self.messages)} decoded SNMP packets to:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Export Error", f"Failed to write JSON:\n{e}")

    def _browse_mibs(self):
        # Let user pick a file or directory
        # Try directory first via a dialog
        path = QFileDialog.getExistingDirectory(
            self, "Select MIB directory",
        )
        if not path:
            # Fall back to file selection
            paths, _ = QFileDialog.getOpenFileNames(
                self, "Select MIB file(s)", "",
                "MIB files (*.mib *.my *.txt);;All files (*)"
            )
            if paths:
                path = "; ".join(paths)
        if path:
            existing = self.mib_path_edit.text().strip()
            if existing:
                self.mib_path_edit.setText(existing + "; " + path)
            else:
                self.mib_path_edit.setText(path)

    def _load_mibs(self):
        raw = self.mib_path_edit.text().strip()
        if not raw:
            QMessageBox.warning(self, "No Path",
                                "Enter or browse to a MIB file or directory first.")
            return

        # Split on semicolons for multiple paths
        paths = [p.strip() for p in raw.split(";") if p.strip()]

        # Show progress dialog and run in background thread
        self._mib_progress = QProgressDialog(
            "Loading MIB files...", "Cancel", 0, 0, self
        )
        self._mib_progress.setWindowTitle("Loading MIBs")
        self._mib_progress.setMinimumDuration(0)
        self._mib_progress.setModal(True)
        self._mib_progress.setValue(0)

        self._mib_thread = MibLoaderThread(paths)
        self._mib_thread.progress.connect(
            lambda msg: self._mib_progress.setLabelText(msg)
        )
        self._mib_thread.finished_loading.connect(self._on_mibs_loaded)
        self._mib_progress.canceled.connect(self._mib_thread.terminate)
        self._mib_thread.start()

    def _on_mibs_loaded(self, count: int, errors: list):
        self._mib_progress.close()

        if errors:
            error_text = "\n".join(errors[:10])
            if len(errors) > 10:
                error_text += f"\n... and {len(errors) - 10} more"
            self.mib_status_label.setText(f"{count:,} OIDs loaded ({len(errors)} warnings)")
            self.mib_status_label.setStyleSheet("color: #FF9800; font-size: 9pt;")
            QMessageBox.warning(self, "MIB Load Warnings",
                                f"Loaded {count:,} OID mappings with warnings:\n\n{error_text}")
        else:
            self.mib_status_label.setText(f"{count:,} OIDs loaded")
            self.mib_status_label.setStyleSheet("color: #4CAF50; font-size: 9pt;")

        self.status.showMessage(f"Loaded {count:,} OID names from MIB files")

        # Re-decode current file if loaded, so new MIB names take effect
        if hasattr(self, "_current_file"):
            self._load_file(self._current_file)

    def _populate_tree(self):
        self.tree.clear()
        self.detail.clear()

        if not self.messages:
            self.status.showMessage("No SNMP packets found in file.")
            return

        # Use first packet time as base
        t0 = self.messages[0].timestamp

        for i, msg in enumerate(self.messages):
            oid_summary = ", ".join(
                vb.oid_name if vb.oid_name != vb.oid else vb.oid
                for vb in msg.varbinds[:3]
            )
            if len(msg.varbinds) > 3:
                oid_summary += f" (+{len(msg.varbinds) - 3} more)"

            error_display = msg.decode_error if msg.decode_error else (
                msg.error_status if msg.error_status != "noError" else ""
            )

            item = QTreeWidgetItem([
                str(i + 1),
                f"{msg.timestamp - t0:.4f}",
                f"{msg.src_ip}:{msg.src_port}",
                f"{msg.dst_ip}:{msg.dst_port}",
                msg.version_str,
                msg.community,
                msg.pdu_type,
                str(msg.request_id),
                oid_summary,
                error_display,
            ])
            item.setData(0, Qt.ItemDataRole.UserRole, i)

            # Color by PDU type
            color = self.pdu_colors.get(msg.pdu_type)
            if color:
                item.setForeground(6, color)
            if error_display and not msg.decode_error:
                item.setForeground(9, QColor("#F44336"))
            if msg.decode_error:
                item.setForeground(9, QColor("#FF9800"))

            self.tree.addTopLevelItem(item)

        self._apply_filter()

    def _apply_filter(self):
        text = self.filter_edit.text().lower()
        ver_filter = self.version_filter.currentText()
        pdu_filter = self.pdu_filter.currentText()

        visible = 0
        for i in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(i)
            idx = item.data(0, Qt.ItemDataRole.UserRole)
            msg = self.messages[idx]

            show = True

            # Version filter
            if ver_filter != "All Versions" and msg.version_str != ver_filter:
                show = False

            # PDU filter
            if pdu_filter != "All PDU Types":
                if pdu_filter == "Trap":
                    if "Trap" not in msg.pdu_type:
                        show = False
                elif msg.pdu_type != pdu_filter:
                    show = False

            # Text filter
            if show and text:
                searchable = " ".join([
                    msg.src_ip, msg.dst_ip, msg.community, msg.pdu_type,
                    msg.version_str, str(msg.request_id),
                ] + [f"{vb.oid} {vb.oid_name} {vb.value}" for vb in msg.varbinds]).lower()
                if text not in searchable:
                    show = False

            item.setHidden(not show)
            if show:
                visible += 1

        self.status.showMessage(f"Showing {visible} of {len(self.messages)} packets")

    def _on_select(self, current, previous):
        if current is None:
            return
        idx = current.data(0, Qt.ItemDataRole.UserRole)
        msg = self.messages[idx]
        self._show_detail(msg)

    def _show_detail(self, msg: SnmpMessage):
        lines = []
        lines.append(f"<b>Packet Detail</b>")
        lines.append(f"<hr>")
        lines.append(f"<b>Direction:</b> {msg.direction_label}")
        lines.append(f"<b>SNMP Version:</b> {msg.version_str}")
        if msg.version == 3:
            lines.append(f"<b>Username:</b> {msg.community}")
            lines.append(f"<b>Engine ID:</b> {msg.v3_engine_id}")
            lines.append(f"<b>Context:</b> {msg.v3_context_name}")
            sec_levels = {0: "noAuthNoPriv", 1: "authNoPriv", 3: "authPriv"}
            lines.append(f"<b>Security Level:</b> {sec_levels.get(msg.v3_security_level, str(msg.v3_security_level))}")
        else:
            lines.append(f"<b>Community:</b> {msg.community}")
        lines.append(f"<b>PDU Type:</b> {msg.pdu_type}")
        lines.append(f"<b>Request ID:</b> {msg.request_id}")
        if msg.error_status != "noError":
            lines.append(f"<b>Error:</b> {msg.error_status} (index {msg.error_index})")
        if msg.decode_error:
            lines.append(f"<b style='color:#FF9800'>Decode note:</b> {msg.decode_error}")

        lines.append(f"<br><b>Variable Bindings ({len(msg.varbinds)}):</b>")
        lines.append('<table style="margin-left:10px; border-collapse:collapse;" cellpadding="3">')
        lines.append('<tr style="background:#f0f0f0;"><th align="left">#</th>'
                     '<th align="left">OID</th><th align="left">Name</th>'
                     '<th align="left">Value</th></tr>')
        for i, vb in enumerate(msg.varbinds):
            bg = "#fafafa" if i % 2 == 0 else "#ffffff"
            oid_display = vb.oid
            name_display = vb.oid_name if vb.oid_name != vb.oid else ""
            val_escaped = (vb.value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                           if vb.value else '<span style="color:#999">(null)</span>')
            lines.append(
                f'<tr style="background:{bg};">'
                f'<td>{i+1}</td>'
                f'<td style="font-family:Consolas,monospace;font-size:9pt;">{oid_display}</td>'
                f'<td style="color:#1565C0;">{name_display}</td>'
                f'<td>{val_escaped}</td></tr>'
            )
        lines.append("</table>")

        # Conversation context: find matching request/response by request_id
        if msg.pdu_type == "GetResponse":
            # Find the matching request
            for other in self.messages:
                if (other.request_id == msg.request_id and
                        other.pdu_type in ("GetRequest", "GetNextRequest", "GetBulkRequest", "SetRequest") and
                        other.dst_ip == msg.src_ip):
                    lines.append(f"<br><b>This is a response to:</b> "
                                 f"{other.pdu_type} from {other.src_ip} "
                                 f"(request ID {other.request_id})")
                    break
        elif msg.pdu_type in ("GetRequest", "GetNextRequest", "GetBulkRequest", "SetRequest"):
            for other in self.messages:
                if (other.request_id == msg.request_id and
                        other.pdu_type == "GetResponse" and
                        other.src_ip == msg.dst_ip):
                    lines.append(f"<br><b>Response from:</b> {other.src_ip}")
                    for vb in other.varbinds:
                        val_escaped = (vb.value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                                       if vb.value else "(null)")
                        name = vb.oid_name if vb.oid_name != vb.oid else vb.oid
                        lines.append(f"&nbsp;&nbsp;{name} = {val_escaped}")
                    break

        self.detail.setHtml("<br>".join(lines))


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

    # Dark-ish modern palette
    from PyQt6.QtGui import QPalette
    palette = app.palette()
    app.setPalette(palette)

    window = SnmpDecoderWindow()
    window.show()

    # Accept file as command-line argument
    if len(sys.argv) > 1:
        window._load_file(sys.argv[1])

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
