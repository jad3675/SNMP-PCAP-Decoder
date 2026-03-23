"""
OID name registry, MIB file parsing, and OID resolution.
"""

import re
from pathlib import Path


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

# Loaded MIB OID->name mappings (populated at runtime by load_mibs)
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
    from pyasn1.type.univ import OctetString, ObjectIdentifier, Null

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
