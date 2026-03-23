"""
SNMP PCAP Decoder - A PyQt6 GUI tool for decoding SNMP traffic from pcap files.
Supports SNMPv1, v2c, and v3 (with user credentials).

This is the application entry point. The implementation is split across:
  - oid_registry.py  : OID names, MIB loading, OID resolution
  - ber.py           : ASN.1/BER parsing helpers
  - models.py        : VarBind and SnmpMessage dataclasses, JSON export
  - crypto.py        : SNMPv3 key derivation and decryption
  - decoder.py       : SNMP v1/v2c/v3 decoding, PCAP processing
  - gui.py           : PyQt6 GUI
"""

import sys
import os

# Ensure the parent directory is on sys.path so `pcap_tool` is importable
# when running this file directly (python snmp_decoder.py).
_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _parent not in sys.path:
    sys.path.insert(0, _parent)

from PyQt6.QtWidgets import QApplication

from pcap_tool.gui import SnmpDecoderWindow


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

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
