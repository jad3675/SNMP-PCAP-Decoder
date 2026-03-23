# SNMP PCAP Decoder

A PyQt6 desktop application for decoding and analyzing SNMP traffic from pcap files. Supports SNMPv1, SNMPv2c, and SNMPv3 (including encrypted payloads).

## Features

- **Full SNMP version support** -- v1, v2c, and v3 with automatic version detection
- **SNMPv3 decryption** -- DES and AES-128 privacy decryption with MD5/SHA-1 authentication key derivation (RFC 3414 / RFC 3826)
- **MIB loading** -- parse MIB files (SMIv1/SMIv2) for richer OID-to-name resolution; includes built-in well-known OIDs and enterprise prefixes (Cisco, Juniper, Nokia, Fortinet, etc.)
- **Search and filtering** -- real-time search by IP, OID, community/username, or value; filter by SNMP version and PDU type; matched terms are highlighted in the detail pane
- **JSON export** -- export decoded packets with request/response conversation grouping, with optional raw hex payloads
- **Color-coded PDU types** -- visual identification of GetRequest, GetResponse, SetRequest, Trap, etc.

## Requirements

- Python 3.10+
- [PyQt6](https://pypi.org/project/PyQt6/)
- [scapy](https://pypi.org/project/scapy/)
- [pyasn1](https://pypi.org/project/pyasn1/)
- [cryptography](https://pypi.org/project/cryptography/) (for SNMPv3 decryption)

Install dependencies:

```bash
pip install PyQt6 scapy pyasn1 cryptography
```

## Usage

```bash
python snmp_decoder.py                  # launch the GUI
python snmp_decoder.py capture.pcap     # open a pcap file directly
```

### Keyboard shortcuts

| Shortcut | Action |
|----------|--------|
| Ctrl+F | Focus the search box |
| Escape | Clear the search |

### Decrypting SNMPv3 traffic

1. Enter the SNMPv3 username, auth protocol/password, and priv protocol/password in the credentials bar.
2. Open (or re-decode) a pcap file. Encrypted packets matching the username will be decrypted automatically.

### Loading MIB files

Click **Load MIBs...** in the toolbar to open a dialog where you can add MIB files or directories. Loaded OID names are used throughout the packet list and detail pane.

## Project structure

```
pcap_tool/
  snmp_decoder.py   -- application entry point
  __init__.py        -- package init and public API re-exports
  oid_registry.py   -- OID names, MIB file parser, OID resolution
  ber.py            -- ASN.1/BER TLV parsing helpers
  models.py         -- VarBind and SnmpMessage dataclasses, JSON export
  crypto.py         -- SNMPv3 key derivation (MD5/SHA) and decryption (DES/AES)
  decoder.py        -- SNMP v1/v2c/v3 decoding, PDU parsing, pcap processing
  gui.py            -- PyQt6 GUI (main window, search, MIB dialog, detail pane)
  mibs/             -- directory for MIB files
```

## License

This project is provided as-is for internal/personal use.
