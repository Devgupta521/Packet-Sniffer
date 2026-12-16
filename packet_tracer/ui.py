import binascii
from collections import Counter
from PySide6.QtCore import Qt, Signal, QObject, QThread
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel,
    QPushButton, QComboBox, QLineEdit, QTableWidget, QTableWidgetItem,
    QTabWidget, QTextEdit, QFileDialog, QMessageBox, QFrame, QHeaderView,
    QSplitter, QProgressBar
)
from scapy.all import get_if_list
from .capture import CaptureWorker
from .exporter import export_csv, export_pcap
from .tracer import trace_route

class Bridge(QObject):
    packet = Signal(object)
    error = Signal(str)
    stopped = Signal()

class TraceThread(QThread):
    result = Signal(object)
    failed = Signal(str)
    def __init__(self, host):
        super().__init__()
        self.host = host
    def run(self):
        try:
            self.result.emit(trace_route(self.host))
        except Exception as exc:
            self.failed.emit(str(exc))

class StatCard(QFrame):
    def __init__(self, title, value="0"):
        super().__init__()
        self.setObjectName("statCard")
        layout = QVBoxLayout(self)
        self.title = QLabel(title.upper())
        self.title.setObjectName("muted")
        self.value = QLabel(value)
        self.value.setObjectName("statValue")
        layout.addWidget(self.title)
        layout.addWidget(self.value)

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("RD CYBERFORGE | Packet Sniffer & Tracer")
        self.resize(1280, 800)
        self.setStyleSheet("""
            QWidget { background: #0b1220; color: #e5edf7; font-family: Segoe UI, Inter, sans-serif; font-size: 10pt; }
            QMainWindow { background: #0b1220; }
            QLabel#brand { color: #55d6be; font-size: 20pt; font-weight: 800; letter-spacing: 1px; }
            QLabel#muted { color: #8192a9; font-size: 9pt; }
            QLabel#statValue { color: #f4f8ff; font-size: 23pt; font-weight: 700; }
            QLabel#sectionTitle { color: #55d6be; font-size: 15pt; font-weight: 700; }
            QLabel#statusIdle { color: #9aa9bd; font-weight: 700; padding: 8px 12px; border: 1px solid #29374b; border-radius: 8px; }
            QLabel#statusLive { color: #55d6be; font-weight: 700; padding: 8px 12px; border: 1px solid #236b62; border-radius: 8px; }
            QFrame#statCard { background: #111c2d; border: 1px solid #23334a; border-radius: 12px; }
            QTabWidget::pane { border: 1px solid #23334a; border-radius: 9px; top: -1px; }
            QTabBar::tab { background: #111c2d; color: #91a3bb; padding: 11px 18px; margin-right: 5px; border-top-left-radius: 7px; border-top-right-radius: 7px; }
            QTabBar::tab:selected { background: #193044; color: #55d6be; }
            QLineEdit, QComboBox, QTextEdit, QTableWidget { background: #101a2a; border: 1px solid #2a3a52; border-radius: 7px; padding: 8px; selection-background-color: #1d665e; }
            QComboBox QAbstractItemView { background: #101a2a; selection-background-color: #1d665e; }
            QHeaderView::section { background: #17263a; color: #a9bbd1; border: 0; border-bottom: 1px solid #2a3a52; padding: 9px; font-weight: 700; }
            QTableWidget { gridline-color: #1d2b40; alternate-background-color: #132034; }
            QPushButton { background: #1a2940; color: #dce8f7; border: 1px solid #30435f; border-radius: 7px; padding: 9px 13px; font-weight: 600; }
            QPushButton:hover { background: #243a57; }
            QPushButton:disabled { color: #607087; background: #131d2c; }
            QPushButton#primary { background: #147d70; border: 1px solid #2a9d8f; color: white; }
            QPushButton#primary:hover { background: #199484; }
            QSplitter::handle { background: #23334a; height: 4px; }
        """)
        self.records = []
        self.counts = Counter()
        self.worker = None
        self.bridge = Bridge()
        self.bridge.packet.connect(self.add_packet)
        self.bridge.error.connect(self.show_capture_error)
        self.bridge.stopped.connect(self.capture_stopped)
        self._build_ui()
        self._load_interfaces()

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(14)

        header = QHBoxLayout()
        brand = QVBoxLayout()
        title = QLabel("RD CYBERFORGE")
        title.setObjectName("brand")
        subtitle = QLabel("PACKET SNIFFER  /  NETWORK TRACER")
        subtitle.setObjectName("muted")
        brand.addWidget(title)
        brand.addWidget(subtitle)
        header.addLayout(brand)
        header.addStretch()
        self.status = QLabel("● IDLE")
        self.status.setObjectName("statusIdle")
        header.addWidget(self.status)
        root.addLayout(header)

        cards = QGridLayout()
        self.total_card = StatCard("Packets captured")
        self.tcp_card = StatCard("TCP packets")
        self.udp_card = StatCard("UDP packets")
        self.other_card = StatCard("Other protocols")
        for i, card in enumerate([self.total_card, self.tcp_card, self.udp_card, self.other_card]):
            cards.addWidget(card, 0, i)
        root.addLayout(cards)

        controls = QHBoxLayout()
        self.interface = QComboBox()
        self.interface.setMinimumWidth(230)
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("BPF filter (optional), e.g. tcp port 443 or host 192.168.1.10")
        self.start_btn = QPushButton("▶  Start capture")
        self.start_btn.setObjectName("primary")
        self.stop_btn = QPushButton("■  Stop")
        self.stop_btn.setEnabled(False)
        self.refresh_btn = QPushButton("↻")
        self.refresh_btn.setToolTip("Refresh network interfaces")
        controls.addWidget(QLabel("INTERFACE"))
        controls.addWidget(self.interface)
        controls.addWidget(self.filter_edit, 1)
        controls.addWidget(self.refresh_btn)
        controls.addWidget(self.start_btn)
        controls.addWidget(self.stop_btn)
        root.addLayout(controls)

        self.tabs = QTabWidget()
        root.addWidget(self.tabs, 1)
        self._build_capture_tab()
        self._build_tracer_tab()
        self.start_btn.clicked.connect(self.start_capture)
        self.stop_btn.clicked.connect(self.stop_capture)
        self.refresh_btn.clicked.connect(self._load_interfaces)

    def _build_capture_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        split = QSplitter(Qt.Vertical)
        self.packet_table = QTableWidget(0, 8)
        self.packet_table.setHorizontalHeaderLabels(
            ["Time", "Source", "Destination", "Protocol", "Length", "Src Port", "Dst Port", "Info"]
        )
        self.packet_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.packet_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.packet_table.setAlternatingRowColors(True)
        self.packet_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.packet_table.horizontalHeader().setSectionResizeMode(7, QHeaderView.Stretch)
        self.packet_table.itemSelectionChanged.connect(self.show_selected_packet)
        split.addWidget(self.packet_table)

        details = QWidget()
        detail_layout = QVBoxLayout(details)
        detail_head = QHBoxLayout()
        detail_head.addWidget(QLabel("PACKET INSPECTOR"))
        detail_head.addStretch()
        self.export_csv_btn = QPushButton("Export CSV")
        self.export_pcap_btn = QPushButton("Export PCAP")
        detail_head.addWidget(self.export_csv_btn)
        detail_head.addWidget(self.export_pcap_btn)
        detail_layout.addLayout(detail_head)
        self.details = QTextEdit()
        self.details.setReadOnly(True)
        self.details.setPlaceholderText("Select a packet to inspect its decoded metadata and hexadecimal preview.")
        detail_layout.addWidget(self.details)
        split.addWidget(details)
        split.setSizes([440, 220])
        layout.addWidget(split)
        self.tabs.addTab(page, "  Live packets  ")
        self.export_csv_btn.clicked.connect(self.save_csv)
        self.export_pcap_btn.clicked.connect(self.save_pcap)

    def _build_tracer_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        intro = QLabel("TRACE A ROUTE")
        intro.setObjectName("sectionTitle")
        layout.addWidget(intro)
        row = QHBoxLayout()
        self.trace_host = QLineEdit()
        self.trace_host.setPlaceholderText("Destination hostname or IP, e.g. example.com")
        self.trace_btn = QPushButton("Run traceroute")
        self.trace_btn.setObjectName("primary")
        row.addWidget(self.trace_host, 1)
        row.addWidget(self.trace_btn)
        layout.addLayout(row)
        note = QLabel("Uses UDP traceroute. Some routers do not reply; missing hops are normal.")
        note.setObjectName("muted")
        layout.addWidget(note)
        self.trace_table = QTableWidget(0, 3)
        self.trace_table.setHorizontalHeaderLabels(["Hop", "Router / IP", "Round-trip time (ms)"])
        self.trace_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.trace_table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.trace_table, 1)
        self.trace_status = QLabel("Ready.")
        self.trace_status.setObjectName("muted")
        layout.addWidget(self.trace_status)
        self.tabs.addTab(page, "  Network tracer  ")
        self.trace_btn.clicked.connect(self.start_traceroute)

    def _load_interfaces(self):
        current = self.interface.currentText()
        self.interface.clear()
        try:
            names = get_if_list()
        except Exception as exc:
            names = []
            self.show_capture_error(str(exc))
        self.interface.addItems(names)
        if current:
            idx = self.interface.findText(current)
            if idx >= 0:
                self.interface.setCurrentIndex(idx)

    def start_capture(self):
        if self.worker:
            return
        iface = self.interface.currentText()
        if not iface:
            QMessageBox.warning(self, "No interface", "No network interface was found. Check your capture driver installation.")
            return
        self.records.clear()
        self.counts.clear()
        self.packet_table.setRowCount(0)
        self.details.clear()
        self._update_stats()
        self.worker = CaptureWorker(
            iface, self.filter_edit.text(),
            lambda record: self.bridge.packet.emit(record),
            lambda message: self.bridge.error.emit(message),
            lambda: self.bridge.stopped.emit()
        )
        self.worker.start()
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.interface.setEnabled(False)
        self.filter_edit.setEnabled(False)
        self.status.setText("● CAPTURING")
        self.status.setObjectName("statusLive")
        self.status.style().unpolish(self.status)
        self.status.style().polish(self.status)

    def stop_capture(self):
        if self.worker:
            self.worker.stop()
            self.stop_btn.setEnabled(False)

    def capture_stopped(self):
        self.worker = None
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.interface.setEnabled(True)
        self.filter_edit.setEnabled(True)
        self.status.setText("● IDLE")
        self.status.setObjectName("statusIdle")
        self.status.style().unpolish(self.status)
        self.status.style().polish(self.status)

    def add_packet(self, record):
        self.records.append(record)
        self.counts[record["protocol"]] += 1
        row = self.packet_table.rowCount()
        self.packet_table.insertRow(row)
        values = [record["time"], record["src"], record["dst"], record["protocol"],
                  str(record["length"]), record["src_port"], record["dst_port"], record["info"]]
        for col, value in enumerate(values):
            self.packet_table.setItem(row, col, QTableWidgetItem(str(value)))
        self.packet_table.scrollToBottom()
        self._update_stats()

    def _update_stats(self):
        self.total_card.value.setText(str(len(self.records)))
        self.tcp_card.value.setText(str(self.counts["TCP"] + self.counts["TCP6"]))
        self.udp_card.value.setText(str(self.counts["UDP"] + self.counts["UDP6"]))
        self.other_card.value.setText(str(sum(v for k, v in self.counts.items() if k not in ("TCP", "TCP6", "UDP", "UDP6"))))

    def show_selected_packet(self):
        row = self.packet_table.currentRow()
        if row < 0 or row >= len(self.records):
            return
        packet = self.records[row]
        raw = packet["raw"]
        hex_lines = []
        for offset in range(0, min(len(raw), 512), 16):
            chunk = raw[offset:offset + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            hex_lines.append(f"{offset:04x}  {hex_part:<47}  {ascii_part}")
        self.details.setPlainText(
            f"Timestamp: {packet['time']}\\nSource: {packet['src']}\\nDestination: {packet['dst']}\\n"
            f"Protocol: {packet['protocol']}\\nLength: {packet['length']} bytes\\n"
            f"Source port: {packet['src_port'] or '—'}\\nDestination port: {packet['dst_port'] or '—'}\\n"
            f"Summary: {packet['info']}\\n\\nHEX / ASCII PREVIEW (first 512 bytes)\\n"
            + "\\n".join(hex_lines)
        )

    def save_csv(self):
        if not self.records:
            QMessageBox.information(self, "No data", "Capture packets before exporting.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export CSV", "rdcyberforge_capture.csv", "CSV files (*.csv)")
        if path:
            try:
                export_csv(path, self.records)
                QMessageBox.information(self, "Export complete", f"CSV saved to:\\n{path}")
            except Exception as exc:
                QMessageBox.critical(self, "Export failed", str(exc))

    def save_pcap(self):
        if not self.records:
            QMessageBox.information(self, "No data", "Capture packets before exporting.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export PCAP", "rdcyberforge_capture.pcap", "PCAP files (*.pcap)")
        if path:
            try:
                export_pcap(path, self.records)
                QMessageBox.information(self, "Export complete", f"PCAP saved to:\\n{path}")
            except Exception as exc:
                QMessageBox.critical(self, "Export failed", str(exc))

    def start_traceroute(self):
        host = self.trace_host.text().strip()
        if not host:
            QMessageBox.warning(self, "Destination required", "Enter a hostname or IP address.")
            return
        self.trace_btn.setEnabled(False)
        self.trace_status.setText("Tracing route… this may take a little while.")
        self.trace_table.setRowCount(0)
        self.trace_thread = TraceThread(host)
        self.trace_thread.result.connect(self.show_trace_results)
        self.trace_thread.failed.connect(self.trace_failed)
        self.trace_thread.finished.connect(lambda: self.trace_btn.setEnabled(True))
        self.trace_thread.start()

    def show_trace_results(self, hops):
        self.trace_table.setRowCount(0)
        for ttl, addr, rtt in hops:
            row = self.trace_table.rowCount()
            self.trace_table.insertRow(row)
            for col, value in enumerate([ttl, addr, rtt]):
                self.trace_table.setItem(row, col, QTableWidgetItem(str(value)))
        self.trace_status.setText(f"Completed. Responding hops: {len(hops)}")

    def trace_failed(self, message):
        self.trace_status.setText("Traceroute failed.")
        QMessageBox.warning(self, "Traceroute error", message + "\\nTry running with administrator/root privileges.")

    def show_capture_error(self, message):
        self.status.setText("● CAPTURE ERROR")
        QMessageBox.warning(self, "Capture error", message)

    def closeEvent(self, event):
        if self.worker:
            self.worker.stop()
        event.accept()
