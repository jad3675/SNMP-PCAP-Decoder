"""
PyQt6 GUI for the SNMP PCAP Decoder.
"""

from pathlib import Path

from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QFileDialog, QTreeWidget, QTreeWidgetItem,
    QGroupBox, QLabel, QLineEdit, QComboBox, QSplitter,
    QTextEdit, QHeaderView, QMessageBox, QCheckBox, QStatusBar,
    QProgressDialog, QDialog, QDialogButtonBox, QListWidget,
    QListWidgetItem, QAbstractItemView,
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt6.QtGui import QFont, QColor, QShortcut, QKeySequence

from .oid_registry import load_mibs
from .models import SnmpMessage, export_json
from .decoder import process_pcap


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


class MibDialog(QDialog):
    """Dialog for browsing, selecting, and loading MIB files."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Load MIB Files")
        self.setMinimumSize(550, 350)
        self._mib_paths: list[str] = []

        layout = QVBoxLayout(self)

        layout.addWidget(QLabel("Add MIB files or directories, then click Load."))

        # Path list
        self.path_list = QListWidget()
        self.path_list.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        layout.addWidget(self.path_list)

        # Buttons row
        btn_row = QHBoxLayout()

        add_file_btn = QPushButton("Add File(s)")
        add_file_btn.clicked.connect(self._add_files)
        btn_row.addWidget(add_file_btn)

        add_dir_btn = QPushButton("Add Directory")
        add_dir_btn.clicked.connect(self._add_directory)
        btn_row.addWidget(add_dir_btn)

        remove_btn = QPushButton("Remove Selected")
        remove_btn.clicked.connect(self._remove_selected)
        btn_row.addWidget(remove_btn)

        btn_row.addStretch()
        layout.addLayout(btn_row)

        # Status label
        self.status_label = QLabel("")
        self.status_label.setStyleSheet("color: #888; font-size: 9pt;")
        layout.addWidget(self.status_label)

        # Dialog buttons
        buttons = QDialogButtonBox()
        self.load_btn = buttons.addButton("Load MIBs", QDialogButtonBox.ButtonRole.AcceptRole)
        buttons.addButton(QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _add_files(self):
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Select MIB file(s)", "",
            "MIB files (*.mib *.my *.txt);;All files (*)"
        )
        for p in paths:
            if p not in self._mib_paths:
                self._mib_paths.append(p)
                self.path_list.addItem(p)
        self._update_status()

    def _add_directory(self):
        path = QFileDialog.getExistingDirectory(self, "Select MIB directory")
        if path and path not in self._mib_paths:
            self._mib_paths.append(path)
            self.path_list.addItem(path)
        self._update_status()

    def _remove_selected(self):
        for item in self.path_list.selectedItems():
            row = self.path_list.row(item)
            self._mib_paths.pop(row)
            self.path_list.takeItem(row)
        self._update_status()

    def _update_status(self):
        n = len(self._mib_paths)
        self.status_label.setText(f"{n} path{'s' if n != 1 else ''} selected")
        self.load_btn.setEnabled(n > 0)

    def get_paths(self) -> list[str]:
        return list(self._mib_paths)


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

        # ── Top bar: file open + MIB + export ──
        top = QHBoxLayout()

        self.file_label = QLabel("No file loaded")
        self.file_label.setStyleSheet("color: #888;")
        top.addWidget(self.file_label, 1)

        open_btn = QPushButton("Open PCAP")
        open_btn.setFixedWidth(120)
        open_btn.clicked.connect(self._open_file)
        top.addWidget(open_btn)

        self.mib_btn = QPushButton("Load MIBs...")
        self.mib_btn.setFixedWidth(110)
        self.mib_btn.setToolTip("Open dialog to load MIB files for richer OID name resolution")
        self.mib_btn.clicked.connect(self._open_mib_dialog)
        top.addWidget(self.mib_btn)

        self.mib_status_label = QLabel("")
        self.mib_status_label.setStyleSheet("color: #888; font-size: 9pt;")
        self.mib_status_label.setFixedWidth(140)
        top.addWidget(self.mib_status_label)

        self.export_btn = QPushButton("Export JSON")
        self.export_btn.setFixedWidth(120)
        self.export_btn.setEnabled(False)
        self.export_btn.clicked.connect(self._export_json)
        top.addWidget(self.export_btn)

        layout.addLayout(top)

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

        # ── Search / filter bar ──
        search_frame = QGroupBox("Search")
        search_layout = QHBoxLayout(search_frame)
        search_layout.setContentsMargins(8, 4, 8, 4)

        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Search by IP address, OID, community/username, value...  (Ctrl+F)")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setFont(QFont("Consolas", 10))
        search_layout.addWidget(self.search_edit)

        # Debounce: apply filter 200ms after the user stops typing
        self._search_timer = QTimer()
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(200)
        self._search_timer.timeout.connect(self._apply_filter)
        self.search_edit.textChanged.connect(lambda: self._search_timer.start())

        self.version_filter = QComboBox()
        self.version_filter.addItems(["All Versions", "v1", "v2c", "v3"])
        self.version_filter.currentTextChanged.connect(self._apply_filter)
        self.version_filter.setFixedWidth(110)
        search_layout.addWidget(self.version_filter)

        self.pdu_filter = QComboBox()
        self.pdu_filter.addItems(["All PDU Types", "GetRequest", "GetNextRequest",
                                   "GetResponse", "SetRequest", "GetBulkRequest",
                                   "Trap", "InformRequest", "Report"])
        self.pdu_filter.currentTextChanged.connect(self._apply_filter)
        self.pdu_filter.setFixedWidth(140)
        search_layout.addWidget(self.pdu_filter)

        layout.addWidget(search_frame)

        # Ctrl+F focuses the search box
        shortcut = QShortcut(QKeySequence("Ctrl+F"), self)
        shortcut.activated.connect(self._focus_search)

        # Escape clears search when focused
        esc_shortcut = QShortcut(QKeySequence("Escape"), self.search_edit)
        esc_shortcut.activated.connect(self._clear_search)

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

    # ── Search helpers ──

    def _focus_search(self):
        self.search_edit.setFocus()
        self.search_edit.selectAll()

    def _clear_search(self):
        self.search_edit.clear()

    # ── Password toggle ──

    def _toggle_passwords(self, show: bool):
        mode = QLineEdit.EchoMode.Normal if show else QLineEdit.EchoMode.Password
        self.auth_pass.setEchoMode(mode)
        self.priv_pass.setEchoMode(mode)

    # ── File operations ──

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

    # ── MIB loading (dialog) ──

    def _open_mib_dialog(self):
        dlg = MibDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            paths = dlg.get_paths()
            if paths:
                self._load_mibs(paths)

    def _load_mibs(self, paths: list[str]):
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
            self.mib_status_label.setText(f"{count:,} OIDs loaded")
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

    # ── Packet tree ──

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

    # ── Filtering ──

    def _apply_filter(self):
        text = self.search_edit.text().lower()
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

            # Text search
            if show and text:
                searchable = " ".join([
                    msg.src_ip, msg.dst_ip, msg.community, msg.pdu_type,
                    msg.version_str, str(msg.request_id),
                    msg.v3_engine_id, msg.v3_context_name,
                ] + [f"{vb.oid} {vb.oid_name} {vb.value}" for vb in msg.varbinds]).lower()
                if text not in searchable:
                    show = False

            item.setHidden(not show)
            if show:
                visible += 1

        self.status.showMessage(f"Showing {visible} of {len(self.messages)} packets")

    # ── Detail pane ──

    def _on_select(self, current, previous):
        if current is None:
            return
        idx = current.data(0, Qt.ItemDataRole.UserRole)
        msg = self.messages[idx]
        self._show_detail(msg)

    def _show_detail(self, msg: SnmpMessage):
        search_text = self.search_edit.text().strip()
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
            oid_display = self._highlight(vb.oid, search_text)
            name_display = self._highlight(vb.oid_name, search_text) if vb.oid_name != vb.oid else ""
            val_escaped = (vb.value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                           if vb.value else '<span style="color:#999">(null)</span>')
            if vb.value and search_text:
                val_escaped = self._highlight(val_escaped, search_text)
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

    @staticmethod
    def _highlight(text: str, term: str) -> str:
        """Wrap occurrences of term in a yellow highlight span (case-insensitive)."""
        if not term:
            return text
        lower = text.lower()
        tl = term.lower()
        if tl not in lower:
            return text
        # Build highlighted string preserving original case
        parts = []
        start = 0
        while True:
            idx = lower.find(tl, start)
            if idx == -1:
                parts.append(text[start:])
                break
            parts.append(text[start:idx])
            parts.append(f'<span style="background:#FFEB3B;color:#000;">{text[idx:idx+len(term)]}</span>')
            start = idx + len(term)
        return "".join(parts)
