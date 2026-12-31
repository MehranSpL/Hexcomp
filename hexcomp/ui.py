from __future__ import annotations

import csv
import json
import os
import re
import sqlite3
import tempfile
import threading
from pathlib import Path

from PySide6.QtCore import QThread, Qt, Signal, QTimer, QPropertyAnimation
from PySide6.QtGui import QFont, QFontDatabase, QColor, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFrame,
    QGridLayout, QHBoxLayout, QLabel, QLineEdit, QMainWindow, QMessageBox,
    QPushButton, QProgressBar, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QWidget, QHeaderView,
    QAbstractItemView, QGraphicsOpacityEffect,
)

from .analyzer import AnalysisCancelled, analyze_pair


APP_STYLESHEET = """
* {
    color: #E9EAF2;
    font-family: "Inter", "Segoe UI", sans-serif;
    font-size: 13px;
}
QMainWindow, QDialog {
    background: #0B0D13;
}
QWidget#root {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 #10131D, stop:0.52 #0B0D13, stop:1 #11101B);
}
QFrame#glassCard, QFrame#subCard {
    background-color: rgba(28, 32, 45, 224);
    border: 1px solid rgba(190, 197, 225, 28);
    border-radius: 18px;
}
QFrame#subCard {
    background-color: rgba(35, 40, 55, 190);
    border-radius: 13px;
}
QLabel#eyebrow {
    color: #9CA4BC;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 2px;
}
QLabel#heading {
    color: #F2F1F8;
    font-size: 27px;
    font-weight: 750;
}
QLabel#subheading {
    color: #A5ACC0;
    font-size: 13px;
}
QLabel#fileName {
    color: #F0F1F7;
    font-size: 17px;
    font-weight: 650;
}
QLabel#muted {
    color: #9099B0;
}
QLabel#metricValue {
    color: #F1F0F7;
    font-size: 24px;
    font-weight: 700;
}
QLabel#metricCaption {
    color: #929BB2;
    font-size: 11px;
    font-weight: 650;
    letter-spacing: 1px;
}
QPushButton {
    background-color: rgba(60, 67, 87, 190);
    color: #E8EAF3;
    border: 1px solid rgba(207, 213, 237, 34);
    border-radius: 10px;
    padding: 10px 16px;
    font-weight: 650;
}
QPushButton:hover {
    background-color: rgba(82, 91, 119, 220);
    border-color: rgba(171, 166, 255, 115);
}
QPushButton:pressed {
    background-color: rgba(74, 69, 111, 230);
}
QPushButton:disabled {
    color: #697187;
    background-color: rgba(37, 41, 54, 150);
    border-color: rgba(150, 158, 185, 15);
}
QPushButton#primaryButton {
    color: #10111B;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #C4BCFF, stop:1 #A7DDF1);
    border: 0;
    font-weight: 800;
    padding: 12px 22px;
}
QPushButton#primaryButton:hover {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #D4CEFF, stop:1 #B8E9FA);
}
QPushButton#textButton {
    background: transparent;
    border: 1px solid rgba(207, 213, 237, 30);
}
QLineEdit, QComboBox {
    background-color: rgba(13, 16, 25, 210);
    border: 1px solid rgba(187, 195, 220, 38);
    border-radius: 9px;
    padding: 9px 11px;
    selection-background-color: #7772C6;
}
QLineEdit:focus, QComboBox:focus {
    border-color: rgba(175, 169, 255, 180);
}
QComboBox::drop-down { border: 0; width: 25px; }
QProgressBar {
    background: rgba(10, 12, 19, 210);
    border: 1px solid rgba(190, 197, 225, 22);
    border-radius: 7px;
    min-height: 10px;
    max-height: 10px;
    text-align: center;
}
QProgressBar::chunk {
    border-radius: 6px;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #AFA5F7, stop:1 #89D4E7);
}
QTableWidget, QTreeWidget {
    background: rgba(15, 18, 27, 225);
    alternate-background-color: rgba(35, 40, 55, 135);
    border: 1px solid rgba(187, 195, 220, 28);
    border-radius: 10px;
    gridline-color: rgba(187, 195, 220, 18);
    selection-background-color: rgba(129, 121, 206, 90);
    selection-color: #FFFFFF;
}
QHeaderView::section {
    background: rgba(39, 44, 60, 245);
    color: #AEB6CD;
    border: 0;
    border-bottom: 1px solid rgba(187, 195, 220, 30);
    padding: 10px 8px;
    font-size: 11px;
    font-weight: 700;
}
QTabWidget::pane {
    border: 1px solid rgba(187, 195, 220, 28);
    border-radius: 10px;
    top: -1px;
    background: rgba(15, 18, 27, 120);
}
QTabBar::tab {
    background: rgba(33, 38, 53, 160);
    color: #9DA6BC;
    border: 1px solid rgba(187, 195, 220, 22);
    padding: 9px 14px;
    margin-right: 4px;
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
}
QTabBar::tab:selected {
    color: #F0EEFF;
    background: rgba(105, 99, 164, 120);
    border-color: rgba(179, 171, 255, 85);
}
QCheckBox { color: #ADB5C9; spacing: 8px; }
QCheckBox::indicator {
    width: 15px; height: 15px;
    border-radius: 4px;
    background: #171B27;
    border: 1px solid #596179;
}
QCheckBox::indicator:checked {
    background: #AFA5F7;
    border-color: #AFA5F7;
}
QScrollBar:vertical { background: transparent; width: 9px; margin: 3px; }
QScrollBar::handle:vertical { background: rgba(145, 151, 180, 90); border-radius: 4px; min-height: 25px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
"""


def _body_font() -> str:
    available = set(QFontDatabase().families())
    for family in ("Inter", "Segoe UI", "Arial"):
        if family in available:
            return family
    return "Sans Serif"


def _heading_font() -> str:
    available = set(QFontDatabase().families())
    for family in ("Nunito", "Arial Rounded MT Bold", "Segoe UI"):
        if family in available:
            return family
    return _body_font()


def _format_bytes(value: int) -> str:
    amount = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if amount < 1024 or unit == "PB":
            return f"{amount:,.0f} {unit}" if unit == "B" else f"{amount:,.2f} {unit}"
        amount /= 1024
    return f"{value:,} B"


def _value(value) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _normalize_digest_reference(value: str) -> str:
    candidate = value.strip()
    candidate = re.sub(
        r"^(?:MD5|SHA-?1|SHA-?256|SHA-?512|SHA3[-_]?256|SHA3[-_]?512|BLAKE2B(?:-(?:256|512))?|CRC32)\s*[:=]\s*",
        "", candidate, flags=re.IGNORECASE,
    )
    candidate = re.sub(r"\s+", "", candidate)
    candidate = candidate[2:] if candidate.lower().startswith("0x") else candidate
    return candidate.replace(":", "").replace("-", "").casefold()


def _flatten(value, prefix="") -> dict:
    output = {}
    if isinstance(value, dict):
        for key, item in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(item, dict):
                output.update(_flatten(item, name))
            else:
                output[name] = item
    else:
        output[prefix] = value
    return output


class ComparisonWorker(QThread):
    progress_changed = Signal(int, str)
    completed = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(self, path_a: str, path_b: str, database_path: str, cancel_event: threading.Event):
        super().__init__()
        self.path_a = path_a
        self.path_b = path_b
        self.database_path = database_path
        self.cancel_event = cancel_event

    def run(self):
        try:
            result = analyze_pair(self.path_a, self.path_b, self.database_path,
                                  self.cancel_event, self.progress_changed.emit)
            self.completed.emit(result)
        except AnalysisCancelled:
            self.cancelled.emit()
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class DetailDialog(QDialog):
    def __init__(self, title: str, parent=None, size=(1000, 700)):
        super().__init__(parent)
        self.setWindowTitle(f"{title} · Hexcomp")
        self.resize(*size)
        self.setMinimumSize(min(size[0], 760), min(size[1], 520))
        self.setModal(True)
        self.root = QVBoxLayout(self)
        self.root.setContentsMargins(22, 20, 22, 20)
        self.root.setSpacing(14)
        header = QHBoxLayout()
        heading = QLabel(title)
        heading.setObjectName("heading")
        heading.setFont(QFont(_heading_font(), 22, QFont.Weight.Bold))
        header.addWidget(heading)
        header.addStretch(1)
        close = QPushButton("Close")
        close.setObjectName("textButton")
        close.clicked.connect(self.accept)
        header.addWidget(close)
        self.root.addLayout(header)

    def showEvent(self, event):
        super().showEvent(event)
        self.setWindowOpacity(0.0)
        self._fade_animation = QPropertyAnimation(self, b"windowOpacity", self)
        self._fade_animation.setDuration(150)
        self._fade_animation.setStartValue(0.0)
        self._fade_animation.setEndValue(1.0)
        self._fade_animation.start()


def _table(parent=None, headers=()):
    table = QTableWidget(parent)
    table.setColumnCount(len(headers))
    table.setHorizontalHeaderLabels(list(headers))
    table.setAlternatingRowColors(True)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.verticalHeader().setVisible(False)
    table.horizontalHeader().setStretchLastSection(True)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    return table


def _set_cell(table: QTableWidget, row: int, column: int, value, tooltip=None):
    item = QTableWidgetItem(_value(value))
    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
    if tooltip:
        item.setToolTip(tooltip)
    table.setItem(row, column, item)


class SearchTableDialog(DetailDialog):
    """Consistent search + differences-only behavior for comparison tables."""
    ROW_LIMIT = 3000

    def __init__(self, title: str, headers, rows, parent=None, size=(1120, 740),
                 differences_only=False, note=""):
        super().__init__(title, parent, size)
        self.headers = tuple(headers)
        self.rows = [tuple(row) for row in rows]
        toolbar = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search properties and values…")
        self.search_input.textChanged.connect(self._populate)
        toolbar.addWidget(self.search_input, 1)
        self.only_changed = QCheckBox("Differences only")
        self.only_changed.setChecked(differences_only)
        self.only_changed.stateChanged.connect(self._populate)
        toolbar.addWidget(self.only_changed)
        self.counter = QLabel()
        self.counter.setObjectName("muted")
        toolbar.addWidget(self.counter)
        self.root.addLayout(toolbar)
        if note:
            note_label = QLabel(note)
            note_label.setObjectName("subheading")
            note_label.setWordWrap(True)
            self.root.addWidget(note_label)
        self.table = _table(self, self.headers)
        self.root.addWidget(self.table, 1)
        self._populate()

    def _populate(self, *_):
        query = self.search_input.text().strip().casefold()
        rows = []
        status_column = len(self.headers) - 1
        for row in self.rows:
            status = _value(row[status_column]).casefold() if row else ""
            changed = status not in ("same", "match", "present in both", "unchanged", "—")
            if self.only_changed.isChecked() and not changed:
                continue
            if query and query not in " ".join(_value(value) for value in row).casefold():
                continue
            rows.append(row)
        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(min(len(rows), self.ROW_LIMIT))
        for row_index, values in enumerate(rows[:self.ROW_LIMIT]):
            changed = _value(values[-1]).casefold() not in ("same", "match", "present in both", "unchanged", "—")
            for column, value in enumerate(values):
                _set_cell(self.table, row_index, column, value)
                if changed:
                    item = self.table.item(row_index, column)
                    item.setBackground(QColor(119, 87, 145, 48))
                    if column == len(values) - 1:
                        item.setForeground(QColor("#E6C7FF"))
        self.table.setUpdatesEnabled(True)
        suffix = f" · display capped at {self.ROW_LIMIT:,}" if len(rows) > self.ROW_LIMIT else ""
        self.counter.setText(f"{len(rows):,} shown{suffix}")


class IntegrityDialog(DetailDialog):
    def __init__(self, result: dict, parent=None):
        super().__init__("Hashes", parent, (1120, 700))
        summary = result["summary"]
        hashes_a = result["files"]["A"]["scan"]["hashes"]
        hashes_b = result["files"]["B"]["scan"]["hashes"]
        self.hash_rows = [(name, hashes_a.get(name, ""), hashes_b.get(name, ""),
                           "Match" if hashes_a.get(name) == hashes_b.get(name) else "Different")
                          for name in hashes_a]
        state = "Matching SHA-256" if summary["same_sha256"] else "Different SHA-256 values"
        note = QLabel(state)
        note.setObjectName("subheading")
        self.root.addWidget(note)
        toolbar = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search algorithm or paste a published hash…")
        self.search_input.textChanged.connect(self._populate)
        toolbar.addWidget(self.search_input, 1)
        self.only_changed = QCheckBox("Differences only")
        self.only_changed.stateChanged.connect(self._populate)
        toolbar.addWidget(self.only_changed)
        self.match_label = QLabel("Paste a reference digest to check it")
        self.match_label.setObjectName("muted")
        toolbar.addWidget(self.match_label)
        self.root.addLayout(toolbar)
        self.table = _table(self, ("Algorithm", "File A", "File B", "Status"))
        self.root.addWidget(self.table, 1)
        row = QHBoxLayout()
        copy_btn = QPushButton("Copy File A digest")
        copy_btn.clicked.connect(self._copy_file_a_digest)
        row.addWidget(copy_btn)
        copy_b_btn = QPushButton("Copy File B digest")
        copy_b_btn.clicked.connect(self._copy_file_b_digest)
        row.addWidget(copy_b_btn)
        row.addStretch(1)
        self.root.addLayout(row)
        self._populate()

    def _copy_file_a_digest(self):
        row = self.table.currentRow()
        if row >= 0 and self.table.item(row, 1):
            QApplication.clipboard().setText(self.table.item(row, 1).text())

    def _copy_file_b_digest(self):
        row = self.table.currentRow()
        if row >= 0 and self.table.item(row, 2):
            QApplication.clipboard().setText(self.table.item(row, 2).text())

    def _populate(self, *_):
        query = self.search_input.text().strip().casefold()
        reference = _normalize_digest_reference(self.search_input.text())
        matches = []
        for algorithm, value_a, value_b, _status in self.hash_rows:
            if reference and len(reference) >= 8 and re.fullmatch(r"[0-9a-f]+", reference):
                if value_a.casefold() == reference:
                    matches.append(f"File A · {algorithm}")
                if value_b.casefold() == reference:
                    matches.append(f"File B · {algorithm}")
        self.match_label.setText("Matches: " + ", ".join(matches) if matches else
                                 ("No exact digest match" if len(reference) >= 8 else "Paste a reference digest to check it"))
        is_digest_query = bool(reference and len(reference) >= 8 and re.fullmatch(r"[0-9a-f]+", reference))
        rows = []
        for row in self.hash_rows:
            different = row[1] != row[2]
            if self.only_changed.isChecked() and not different:
                continue
            if is_digest_query:
                if row[1].casefold() != reference and row[2].casefold() != reference:
                    continue
            elif query and query not in " ".join(map(str, row)).casefold():
                continue
            rows.append(row)
        self.table.setRowCount(len(rows))
        for row_index, values in enumerate(rows):
            for column, value in enumerate(values):
                _set_cell(self.table, row_index, column, value)
                if values[-1] == "Different":
                    self.table.item(row_index, column).setBackground(QColor(119, 87, 145, 48))


class MetadataDialog(SearchTableDialog):
    def __init__(self, result: dict, parent=None):
        file_a, file_b = result["files"]["A"], result["files"]["B"]
        a = {"Path": file_a["path"], **_flatten(file_a["metadata"])}
        b = {"Path": file_b["path"], **_flatten(file_b["metadata"])}
        keys = sorted(set(a) | set(b), key=str.casefold)
        rows = [(key, a.get(key), b.get(key), "Same" if _value(a.get(key)) == _value(b.get(key)) else "Changed")
                for key in keys]
        super().__init__("Metadata", ("Property", "File A", "File B", "Status"), rows, parent)


def _pair_rows(data_a: dict, data_b: dict, prefix=""):
    flat_a, flat_b = _flatten(data_a), _flatten(data_b)
    keys = sorted(set(flat_a) | set(flat_b), key=str.casefold)
    return [(f"{prefix}{key}", flat_a.get(key), flat_b.get(key),
             "Same" if _value(flat_a.get(key)) == _value(flat_b.get(key)) else "Changed")
            for key in keys]


class VersionInfoDialog(SearchTableDialog):
    def __init__(self, result: dict, parent=None):
        formats = [result["files"][label]["format"] for label in ("A", "B")]
        info_a = formats[0].get("version_info", {}) if formats[0].get("format") == "PE" else {}
        info_b = formats[1].get("version_info", {}) if formats[1].get("format") == "PE" else {}
        note = "PE files only. VERSIONINFO strings are queried through Windows; other systems show this section as unavailable."
        rows = _pair_rows(info_a, info_b)
        super().__init__("Version info", ("Property", "File A", "File B", "Status"), rows,
                         parent, note=note)


class ProgramFlagsDialog(SearchTableDialog):
    INCLUDE = {
        "format", "architecture", "program_type", "machine", "bitness", "optional_header", "linker_version",
        "timestamp_utc", "link_time_utc", "timestamp_unix", "entry_point", "entry_point_rva", "image_base", "subsystem",
        "class", "byte_order", "os_abi", "abi_version", "type", "header_flags", "elf_flags",
        "program_header_offset", "section_header_offset", "program_header_count", "section_header_count",
        "program_header_entry_size", "section_header_entry_size", "interpreter", "needed_libraries",
        "rpath", "dynamic_flags_1", "soname", "pie", "relro", "full_relro", "nx_stack", "gnu_stack_present", "gnu_relro_present",
        "build_id", "imported_dlls", "imported_symbols", "exported_symbols", "symbols_truncated",
        "symbol_count", "dependencies", "cpu_subtype", "file_type", "mach_flags", "mach_flag_names",
        "load_command_count", "load_commands", "minimum_os", "build_version", "code_signature",
        "entry_point_file_offset", "entry_point_stack_size", "segments", "segment_count", "segments_truncated",
        "program_headers", "program_headers_truncated", "dylib_identity", "uuid", "source_version",
        "load_commands_truncated", "declared_section_count",
        "architectures", "slice_count", "primary_slice", "slice_size", "slice_offset",
        "checksum", "computed_checksum", "checksum_matches", "os_version", "image_version",
        "subsystem_version", "file_characteristics", "dll_characteristics", "large_address_aware",
        "high_entropy_aslr", "aslr", "dep", "cfg", "force_integrity", "no_seh", "appcontainer",
        "terminal_server_aware", "relocations_stripped", "managed_dotnet", "certificate_table_present",
        "import_hash_imphash", "import_fingerprint_sha256", "import_hash_method", "import_hash_note",
        "import_hash_truncated", "imported_symbol_count", "exported_symbol_count",
        "export_hash_md5", "export_fingerprint_sha256", "exported_names_declared",
        "tls_directory_present", "tls_callbacks", "tls_callback_count", "tls_parse_note",
        "overlay_offset", "overlay_size", "overlay_sha256", "debug_paths", "section_signals",
        "analysis_signals", "section_count", "declared_section_count", "sections_truncated",
        "imports_truncated", "exports_truncated", "symbol_table_pointer", "symbol_count",
        "stack_reserve", "stack_commit", "heap_reserve", "heap_commit",
        "authenticode.status", "authenticode.verified", "authenticode.hresult", "authenticode.explanation",
        "authenticode.revocation_checked", "authenticode.method",
        "rich_header.present", "rich_header.decoded", "rich_header.sha256", "rich_header.md5",
        "certificate_details.sha256", "certificate_details.size", "extension_matches_signature",
        "signature_extension_note",
    }

    def __init__(self, result: dict, parent=None):
        formats = [result["files"][label]["format"] for label in ("A", "B")]
        data_a, data_b = formats
        flat_a, flat_b = _flatten(data_a), _flatten(data_b)
        for flat, format_data in ((flat_a, data_a), (flat_b, data_b)):
            for directory in format_data.get("data_directories", []):
                name = directory.get("name", f"Directory {directory.get('index', '?')}")
                flat[f"data_directory.{name}"] = (
                    f"RVA / file offset 0x{directory.get('address', 0):08X} · "
                    f"{directory.get('size', 0):,} bytes"
                )
        for key, value in data_a.get("file_flags", {}).items():
            flat_a[f"file_flags.{key}"] = value
        for key, value in data_b.get("file_flags", {}).items():
            flat_b[f"file_flags.{key}"] = value
        for key, value in data_a.get("dll_flags", {}).items():
            flat_a[f"dll_flags.{key}"] = value
        for key, value in data_b.get("dll_flags", {}).items():
            flat_b[f"dll_flags.{key}"] = value
        keys = sorted((set(flat_a) | set(flat_b)), key=str.casefold)
        rows = []
        for key in keys:
            if key not in self.INCLUDE and not key.startswith(("file_flags.", "dll_flags.")):
                continue
            a, b = flat_a.get(key), flat_b.get(key)
            rows.append((key, a, b, "Same" if _value(a) == _value(b) else "Changed"))
        formats_found = sorted({item.get("format", "Unknown") for item in formats})
        note = ("Executable headers, loader flags and structural indicators: " + ", ".join(formats_found) +
                ". Indicators are leads for review, not a malware verdict. Authenticode trust is checked through "
                "Windows WinVerifyTrust for PE files; other formats and systems show it as unavailable.")
        super().__init__("Program flags", ("Property", "File A", "File B", "Status"), rows,
                         parent, note=note)


class SectionsDialog(SearchTableDialog):
    def __init__(self, result: dict, parent=None):
        fmt_a = result["files"]["A"]["format"]
        fmt_b = result["files"]["B"]["format"]
        sections_a = {item.get("name", f"Section {index}"): item
                      for index, item in enumerate(fmt_a.get("sections", []))}
        sections_b = {item.get("name", f"Section {index}"): item
                      for index, item in enumerate(fmt_b.get("sections", []))}
        rows = []
        for name in sorted(set(sections_a) | set(sections_b), key=str.casefold):
            a, b = sections_a.get(name), sections_b.get(name)
            detail_a = _section_summary(a) if a else "—"
            detail_b = _section_summary(b) if b else "—"
            rows.append((name, detail_a, detail_b,
                         "Same" if a is not None and b is not None and a == b else
                         "Changed" if a is not None and b is not None else "Added" if b else "Removed"))
        note = "Executable sections for PE, ELF and Mach-O files. Each section includes address, size, access rights, entropy and SHA-256."
        super().__init__("Sections", ("Section", "File A", "File B", "Status"), rows,
                         parent, note=note)


def _section_summary(section):
    return (f"VA {section.get('virtual_address')} · raw {section.get('raw_offset')} / "
            f"{section.get('raw_size'):,} B · virtual {section.get('virtual_size'):,} B · "
            f"{section.get('access')} · entropy {section.get('entropy_bits_per_byte')} · "
            f"SHA-256 {section.get('sha256')}")


class ImportsExportsDialog(SearchTableDialog):
    def __init__(self, result: dict, parent=None):
        fmt_a = result["files"]["A"]["format"]
        fmt_b = result["files"]["B"]["format"]
        sets_a = _symbol_sets(fmt_a)
        sets_b = _symbol_sets(fmt_b)
        rows = []
        for kind in ("DLL", "Import", "Export"):
            for name in sorted(sets_a[kind] | sets_b[kind], key=str.casefold):
                in_a, in_b = name in sets_a[kind], name in sets_b[kind]
                rows.append((kind, name, "Yes" if in_a else "No", "Yes" if in_b else "No",
                             "Present in both" if in_a and in_b else "Added in B" if in_b else "Removed from B"))
        notes = []
        for label, fmt in (("A", fmt_a), ("B", fmt_b)):
            if fmt.get("imports_truncated") or fmt.get("exports_truncated"):
                notes.append(f"File {label}: parser result is capped; some symbols may be omitted.")
        supported = sorted({fmt.get("format", "Unknown") for fmt in (fmt_a, fmt_b)
                            if fmt.get("imported_symbols") is not None or fmt.get("exported_symbols") is not None})
        note = "Imported libraries and symbols / exported symbols: " + (
            ", ".join(supported) if supported else "No supported executable symbol tables found"
        ) + ". " + " ".join(notes)
        super().__init__("Imports and exports", ("Kind", "Name", "File A", "File B", "Status"),
                         rows, parent, note=note)


def _symbol_sets(format_data):
    supported = format_data.get("format") in ("PE", "ELF", "Mach-O", "Universal Mach-O")
    return {
        "DLL": set(format_data.get("imported_dlls", [])) if supported else set(),
        "Import": set(format_data.get("imported_symbols", [])) if supported else set(),
        "Export": set(format_data.get("exported_symbols", [])) if supported else set(),
    }


class StringsDialog(SearchTableDialog):
    def __init__(self, result: dict, parent=None):
        strings_a = result["files"]["A"].get("strings", {})
        strings_b = result["files"]["B"].get("strings", {})
        a = {(item["encoding"], item["value"]): item.get("offset")
             for item in strings_a.get("items", [])}
        b = {(item["encoding"], item["value"]): item.get("offset")
             for item in strings_b.get("items", [])}
        rows = []
        for encoding, value in sorted(set(a) | set(b), key=lambda item: (item[0], item[1].casefold())):
            in_a, in_b = (encoding, value) in a, (encoding, value) in b
            offset_a = f"0x{a[(encoding, value)]:X}" if in_a and a[(encoding, value)] is not None else "—"
            offset_b = f"0x{b[(encoding, value)]:X}" if in_b and b[(encoding, value)] is not None else "—"
            status = ("Moved" if in_a and in_b and a[(encoding, value)] != b[(encoding, value)] else
                      "Present in both" if in_a and in_b else "Added in B" if in_b else "Removed from B")
            rows.append((encoding, value, offset_a, offset_b, "Yes" if in_a else "No",
                         "Yes" if in_b else "No", status))
        notes = []
        for label, data in (("A", strings_a), ("B", strings_b)):
            if data.get("truncated"):
                notes.append(f"File {label} reached the {data.get('limit', 2000):,}-string collection limit; results may be incomplete.")
        note = ("Printable ASCII, UTF-16LE and UTF-16BE strings (6+ characters). Offsets show the first match. "
                + " ".join(notes))
        super().__init__("Strings", ("Encoding", "Text", "Offset A", "Offset B", "File A", "File B", "Status"),
                         rows, parent, differences_only=True, note=note)


class ByteDiffDialog(DetailDialog):
    PAGE_SIZE = 100

    def __init__(self, result: dict, parent=None):
        super().__init__("Byte changes", parent, (1180, 820))
        self.result = result
        self.db_path = result["difference_database"]
        self.path_a = result["files"]["A"]["path"]
        self.path_b = result["files"]["B"]["path"]
        self.page = 0
        self.total = 0
        self.rows = []
        try:
            with sqlite3.connect(self.db_path) as db:
                self.total = db.execute("SELECT COUNT(*) FROM diff_ranges").fetchone()[0]
        except sqlite3.Error as exc:
            self.root.addWidget(QLabel(f"Could not open the difference index: {exc}"))
            return

        summary = result["summary"]
        summary_label = QLabel(
            f"{summary['different_byte_positions']:,} changed · "
            f"{summary['bytes_added_in_b']:,} added · "
            f"{summary['bytes_removed_from_a']:,} removed · "
            f"{summary['difference_ranges']:,} ranges"
        )
        summary_label.setObjectName("subheading")
        self.root.addWidget(summary_label)

        info_label = QLabel("Offsets are compared by position. Insertions can shift later bytes and produce broad differences.")
        info_label.setObjectName("muted")
        self.root.addWidget(info_label)

        toolbar = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Filter this page by offset, type or section…")
        self.search_input.textChanged.connect(self._filter_page)
        toolbar.addWidget(self.search_input, 1)
        self.jump_input = QLineEdit()
        self.jump_input.setPlaceholderText("Jump to offset (hex or decimal)")
        self.jump_input.setMaximumWidth(230)
        toolbar.addWidget(self.jump_input)
        self.jump_button = QPushButton("Jump")
        self.jump_button.clicked.connect(self._jump_to_offset)
        self.jump_input.returnPressed.connect(self._jump_to_offset)
        toolbar.addWidget(self.jump_button)
        self.jump_status = QLabel("")
        self.jump_status.setObjectName("muted")
        toolbar.addWidget(self.jump_status)
        self.root.addLayout(toolbar)

        self.table = _table(self, ("Offset", "Type", "Length", "Section", "File A · first bytes", "File B · first bytes"))
        self.table.setColumnWidth(0, 135)
        self.table.setColumnWidth(1, 100)
        self.table.setColumnWidth(2, 100)
        self.table.setColumnWidth(3, 140)
        self.table.setColumnWidth(4, 250)
        self.table.setColumnWidth(5, 250)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        self.root.addWidget(self.table, 1)

        detail_card = QFrame()
        detail_card.setObjectName("subCard")
        detail_layout = QVBoxLayout(detail_card)
        self.detail_title = QLabel("Select a range to inspect its bytes")
        self.detail_title.setObjectName("fileName")
        detail_layout.addWidget(self.detail_title)
        hex_grid = QGridLayout()
        self.hex_a = QLabel("A   —")
        self.hex_b = QLabel("B   —")
        for label in (self.hex_a, self.hex_b):
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            label.setWordWrap(True)
            label.setStyleSheet("font-family: Consolas, monospace; color: #C4CAE0; line-height: 1.4;")
        hex_grid.addWidget(self.hex_a, 0, 0)
        hex_grid.addWidget(self.hex_b, 1, 0)
        detail_layout.addLayout(hex_grid)
        inner_navigation = QHBoxLayout()
        self.inner_previous = QPushButton("Previous 64 bytes")
        self.inner_next = QPushButton("Next 64 bytes")
        self.inner_position = QLabel("")
        self.inner_position.setObjectName("muted")
        self.inner_previous.clicked.connect(self._previous_bytes)
        self.inner_next.clicked.connect(self._next_bytes)
        inner_navigation.addWidget(self.inner_previous)
        inner_navigation.addWidget(self.inner_next)
        inner_navigation.addStretch(1)
        inner_navigation.addWidget(self.inner_position)
        detail_layout.addLayout(inner_navigation)
        self.root.addWidget(detail_card)
        self.selected_range = None
        self.detail_offset = 0
        self.inner_previous.setEnabled(False)
        self.inner_next.setEnabled(False)

        navigation = QHBoxLayout()
        self.previous_btn = QPushButton("Previous")
        self.previous_btn.clicked.connect(self._previous)
        self.next_btn = QPushButton("Next")
        self.next_btn.clicked.connect(self._next)
        self.page_label = QLabel()
        self.page_label.setObjectName("muted")
        self.previous_change_btn = QPushButton("Previous change")
        self.next_change_btn = QPushButton("Next change")
        self.previous_change_btn.clicked.connect(lambda: self._navigate_change(-1))
        self.next_change_btn.clicked.connect(lambda: self._navigate_change(1))
        navigation.addWidget(self.previous_change_btn)
        navigation.addWidget(self.next_change_btn)
        navigation.addSpacing(12)
        navigation.addWidget(self.previous_btn)
        navigation.addWidget(self.next_btn)
        navigation.addStretch(1)
        navigation.addWidget(self.page_label)
        self.root.addLayout(navigation)
        self._load_page()

    def _preview(self, path: str, offset: int, length: int) -> str:
        try:
            with open(path, "rb") as handle:
                handle.seek(offset)
                data = handle.read(length)
            if not data:
                return "—"
            hexadecimal = " ".join(f"{byte:02X}" for byte in data)
            readable = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data)
            return f"{hexadecimal}   |{readable}|"
        except OSError:
            return "Unavailable"

    def _load_page(self):
        start = self.page * self.PAGE_SIZE
        with sqlite3.connect(self.db_path) as db:
            rows = db.execute(
                "SELECT id, start_offset, length, kind FROM diff_ranges ORDER BY start_offset LIMIT ? OFFSET ?",
                (self.PAGE_SIZE, start),
            ).fetchall()
        self.rows = rows
        self.table.setRowCount(len(rows))
        for row_index, (row_id, offset, length, kind) in enumerate(rows):
            _set_cell(self.table, row_index, 0, f"0x{offset:016X}", str(offset))
            _set_cell(self.table, row_index, 1, {"changed": "Changed", "added": "Added", "removed": "Removed"}.get(kind, kind))
            _set_cell(self.table, row_index, 2, f"{length:,} bytes")
            section_a = self._section_at(self.result["files"]["A"]["format"], offset)
            section_b = self._section_at(self.result["files"]["B"]["format"], offset)
            section_label = f"A: {section_a} · B: {section_b}" if section_a or section_b else "—"
            _set_cell(self.table, row_index, 3, section_label)
            data_a = self._preview(self.path_a, offset, 12) if kind != "added" else "—"
            data_b = self._preview(self.path_b, offset, 12) if kind != "removed" else "—"
            _set_cell(self.table, row_index, 4, data_a)
            _set_cell(self.table, row_index, 5, data_b)
            self.table.item(row_index, 0).setData(Qt.ItemDataRole.UserRole, (offset, length, kind))
        pages = max(1, (self.total + self.PAGE_SIZE - 1) // self.PAGE_SIZE)
        self.page_label.setText(f"Page {self.page + 1} of {pages} · {self.total:,} ranges")
        self.previous_btn.setEnabled(self.page > 0)
        self.next_btn.setEnabled((self.page + 1) * self.PAGE_SIZE < self.total)
        self._filter_page()
        if rows:
            self.table.selectRow(0)
        else:
            self.detail_title.setText("No byte differences")
            self.hex_a.setText("A   —")
            self.hex_b.setText("B   —")
        self._update_change_navigation()

    @staticmethod
    def _section_at(format_data, offset):
        base_offset = int(format_data.get("slice_offset", 0) or 0)
        for section in format_data.get("sections", []):
            try:
                raw_offset = section.get("raw_offset", 0)
                start = int(raw_offset, 0) if isinstance(raw_offset, str) else int(raw_offset or 0)
                size = int(section.get("actual_raw_size", section.get("raw_size", 0)) or 0)
                absolute_start = base_offset + start
                if size and absolute_start <= offset < absolute_start + size:
                    return section.get("name", "?")
            except (TypeError, ValueError):
                continue
        if format_data.get("format") == "PE":
            if offset < format_data.get("size_of_headers", 0):
                return "headers"
            overlay_offset = format_data.get("overlay_offset")
            overlay_size = format_data.get("overlay_size", 0) or 0
            if overlay_offset is not None and overlay_size and offset >= overlay_offset:
                return "overlay"
        return "unmapped / padding"

    def _filter_page(self, *_):
        query = self.search_input.text().strip().casefold()
        visible = 0
        for row in range(self.table.rowCount()):
            values = [self.table.item(row, col).text() if self.table.item(row, col) else ""
                      for col in range(self.table.columnCount())]
            match = not query or query in " ".join(values).casefold()
            self.table.setRowHidden(row, not match)
            visible += bool(match)
        if hasattr(self, "page_label"):
            self.page_label.setToolTip(f"{visible} matching rows on this page")

    def _jump_to_offset(self):
        value = self.jump_input.text().strip().replace("_", "")
        try:
            if value.lower().startswith("0x"):
                offset = int(value, 16)
            elif re.search(r"[a-f]", value, re.IGNORECASE):
                offset = int(value, 16)
            else:
                offset = int(value, 10)
            if offset < 0:
                raise ValueError
        except ValueError:
            self.jump_status.setText("Invalid offset")
            return
        with sqlite3.connect(self.db_path) as db:
            row = db.execute(
                "SELECT id, start_offset FROM diff_ranges WHERE start_offset <= ? AND start_offset + length > ? "
                "ORDER BY start_offset DESC LIMIT 1", (offset, offset)
            ).fetchone()
            if row is None:
                row = db.execute(
                    "SELECT id, start_offset FROM diff_ranges WHERE start_offset >= ? ORDER BY start_offset LIMIT 1",
                    (offset,)
                ).fetchone()
            if row is None:
                row = db.execute("SELECT id, start_offset FROM diff_ranges ORDER BY start_offset DESC LIMIT 1").fetchone()
            if row is None:
                self.jump_status.setText("No differences")
                return
            row_id, found_offset = row
            position = db.execute("SELECT COUNT(*) FROM diff_ranges WHERE id <= ?", (row_id,)).fetchone()[0] - 1
        self.search_input.clear()
        self.page = max(0, position // self.PAGE_SIZE)
        self._load_page()
        selected_row = position % self.PAGE_SIZE
        if selected_row < self.table.rowCount():
            self.table.selectRow(selected_row)
        self.jump_status.setText(f"At 0x{found_offset:X}")

    def _navigate_change(self, direction):
        current = self.table.currentRow()
        target = current + direction
        if target < 0:
            if self.page <= 0:
                return
            self.page -= 1
            self._load_page()
            target = self.table.rowCount() - 1
        elif target >= self.table.rowCount():
            if (self.page + 1) * self.PAGE_SIZE >= self.total:
                return
            self.page += 1
            self._load_page()
            target = 0
        if 0 <= target < self.table.rowCount():
            self.table.selectRow(target)

    def _previous(self):
        self.page = max(0, self.page - 1)
        self._load_page()

    def _next(self):
        pages = max(1, (self.total + self.PAGE_SIZE - 1) // self.PAGE_SIZE)
        self.page = min(pages - 1, self.page + 1)
        self._load_page()

    def _selection_changed(self):
        row = self.table.currentRow()
        if row >= 0:
            item = self.table.item(row, 0)
            data = item.data(Qt.ItemDataRole.UserRole) if item else None
            if data:
                self.selected_range = data
                self.detail_offset = 0
                self._update_range_preview()
        self._update_change_navigation()

    def _update_change_navigation(self):
        row = self.table.currentRow() if hasattr(self, "table") else -1
        position = self.page * self.PAGE_SIZE + row if row >= 0 else self.page * self.PAGE_SIZE
        self.previous_change_btn.setEnabled(self.total > 0 and position > 0)
        self.next_change_btn.setEnabled(self.total > 0 and position < self.total - 1)

    def _update_range_preview(self):
        if not self.selected_range:
            return
        start, length, kind = self.selected_range
        current = start + self.detail_offset
        count = min(64, max(0, length - self.detail_offset))
        a = self._preview(self.path_a, current, count) if kind != "added" else "— (no corresponding bytes)"
        b = self._preview(self.path_b, current, count) if kind != "removed" else "— (bytes removed)"
        self.detail_title.setText(f"0x{current:016X}  ·  {kind.upper()}  ·  {length:,} bytes in range")
        self.hex_a.setText(f"A   {a}")
        self.hex_b.setText(f"B   {b}")
        self.inner_position.setText(f"{self.detail_offset:,}–{self.detail_offset + count:,} of {length:,} bytes")
        self.inner_previous.setEnabled(self.detail_offset > 0)
        self.inner_next.setEnabled(self.detail_offset + 64 < length)

    def _previous_bytes(self):
        if self.selected_range:
            self.detail_offset = max(0, self.detail_offset - 64)
            self._update_range_preview()

    def _next_bytes(self):
        if self.selected_range:
            self.detail_offset = min(self.selected_range[1] - 1, self.detail_offset + 64)
            self._update_range_preview()



class MetricCard(QFrame):
    def __init__(self, caption: str, value: str, detail: str = ""):
        super().__init__()
        self.setObjectName("subCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(5)
        cap = QLabel(caption.upper())
        cap.setObjectName("metricCaption")
        val = QLabel(value)
        val.setObjectName("metricValue")
        detail_label = QLabel(detail)
        detail_label.setObjectName("muted")
        detail_label.setWordWrap(True)
        layout.addWidget(cap)
        layout.addWidget(val)
        if detail:
            layout.addWidget(detail_label)


class FileCard(QFrame):
    def __init__(self, label: str, choose_callback, drop_callback):
        super().__init__()
        self.setObjectName("glassCard")
        self.setAcceptDrops(True)
        self.path = None
        self.drop_callback = drop_callback
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(9)
        top = QHBoxLayout()
        eyebrow = QLabel(label)
        eyebrow.setObjectName("eyebrow")
        top.addWidget(eyebrow)
        top.addStretch(1)
        self.size_label = QLabel("NOT SELECTED")
        self.size_label.setObjectName("eyebrow")
        top.addWidget(self.size_label)
        layout.addLayout(top)
        self.name_label = QLabel("Choose a file")
        self.name_label.setObjectName("fileName")
        self.name_label.setWordWrap(True)
        layout.addWidget(self.name_label)
        self.path_label = QLabel("Drop a file here or browse")
        self.path_label.setObjectName("muted")
        self.path_label.setWordWrap(True)
        self.path_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.path_label, 1)
        button = QPushButton("Browse…")
        button.clicked.connect(choose_callback)
        layout.addWidget(button, 0, Qt.AlignmentFlag.AlignLeft)

    def set_file(self, path: str):
        self.path = path
        self.name_label.setText(Path(path).name)
        self.path_label.setText(path)
        self.path_label.setToolTip(path)
        try:
            self.size_label.setText(_format_bytes(os.path.getsize(path)).upper())
        except OSError:
            self.size_label.setText("UNAVAILABLE")

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls() and any(url.isLocalFile() for url in event.mimeData().urls()):
            event.acceptProposedAction()
            self.setStyleSheet("QFrame#glassCard { border: 1px solid rgba(180,173,255,190); background-color: rgba(67,62,104,115); }")
        else:
            event.ignore()

    def dragLeaveEvent(self, event):
        self.setStyleSheet("")
        event.accept()

    def dropEvent(self, event):
        self.setStyleSheet("")
        paths = [url.toLocalFile() for url in event.mimeData().urls() if url.isLocalFile()]
        if paths:
            self.drop_callback(paths[0])
            event.acceptProposedAction()
        else:
            event.ignore()


class HexcompWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Hexcomp")
        self.resize(1240, 900)
        self.setMinimumSize(1000, 760)
        self.file_a = None
        self.file_b = None
        self.worker = None
        self.cancel_event = None
        self.result = None
        self.temp_dir = tempfile.mkdtemp(prefix="hexcomp-")
        self._result_fade = None

        central = QWidget()
        central.setObjectName("root")
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(34, 26, 34, 24)
        root.setSpacing(16)

        header = QHBoxLayout()
        brand_col = QVBoxLayout()
        brand = QLabel("HEXCOMP")
        brand.setObjectName("eyebrow")
        brand.setStyleSheet("color: #C3BDF8; letter-spacing: 4px; font-size: 11px;")
        title = QLabel("File comparison")
        title.setObjectName("heading")
        title.setFont(QFont(_heading_font(), 28, QFont.Weight.Bold))
        subtitle = QLabel("Compare two files down to the byte.")
        subtitle.setObjectName("subheading")
        brand_col.addWidget(brand)
        brand_col.addWidget(title)
        brand_col.addWidget(subtitle)
        header.addLayout(brand_col)
        header.addStretch(1)
        self.status_pill = QLabel("READY")
        self.status_pill.setStyleSheet("background: rgba(133, 129, 190, 38); color: #C9C4F9; border: 1px solid rgba(180,173,255,60); border-radius: 10px; padding: 7px 12px; font-size: 10px; font-weight: 800; letter-spacing: 1px;")
        header.addWidget(self.status_pill, 0, Qt.AlignmentFlag.AlignTop)
        root.addLayout(header)

        files_layout = QGridLayout()
        files_layout.setHorizontalSpacing(14)
        files_layout.setVerticalSpacing(12)
        self.card_a = FileCard("FILE A", self.choose_a, lambda path: self._assign_file("A", path))
        self.card_b = FileCard("FILE B", self.choose_b, lambda path: self._assign_file("B", path))
        files_layout.addWidget(self.card_a, 0, 0)
        files_layout.addWidget(self.card_b, 0, 1)
        root.addLayout(files_layout)

        action_row = QHBoxLayout()
        action_left = QVBoxLayout()
        self.action_title = QLabel("Ready to compare")
        self.action_title.setObjectName("fileName")
        self.progress_text = QLabel("Choose two files or drop them into the panels above.")
        self.progress_text.setObjectName("muted")
        action_left.addWidget(self.action_title)
        action_left.addWidget(self.progress_text)
        action_row.addLayout(action_left, 1)
        self.compare_button = QPushButton("Compare files")
        self.compare_button.setObjectName("primaryButton")
        self.compare_button.clicked.connect(self.start_comparison)
        action_row.addWidget(self.compare_button)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setObjectName("textButton")
        self.cancel_button.clicked.connect(self.cancel_comparison)
        self.cancel_button.hide()
        action_row.addWidget(self.cancel_button)
        root.addLayout(action_row)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.hide()
        root.addWidget(self.progress)

        self.results = QFrame()
        self.results.setObjectName("glassCard")
        self.results_effect = QGraphicsOpacityEffect(self.results)
        self.results_effect.setOpacity(1.0)
        self.results.setGraphicsEffect(self.results_effect)
        results_layout = QVBoxLayout(self.results)
        results_layout.setContentsMargins(20, 18, 20, 18)
        results_layout.setSpacing(12)
        result_header = QHBoxLayout()
        self.result_title = QLabel("Comparison results")
        self.result_title.setObjectName("fileName")
        result_header.addWidget(self.result_title)
        result_header.addStretch(1)
        self.result_subtitle = QLabel("")
        self.result_subtitle.setObjectName("muted")
        result_header.addWidget(self.result_subtitle)
        results_layout.addLayout(result_header)

        self.metrics_layout = QGridLayout()
        self.metrics_layout.setSpacing(10)
        results_layout.addLayout(self.metrics_layout)

        nav_title = QLabel("INSPECT")
        nav_title.setObjectName("eyebrow")
        results_layout.addWidget(nav_title)
        detail_grid = QGridLayout()
        detail_grid.setSpacing(8)
        entries = [
            ("Hashes", self.open_integrity, "Ctrl+1"),
            ("Metadata", self.open_metadata, "Ctrl+2"),
            ("Version info", self.open_version_info, "Ctrl+3"),
            ("Program flags", self.open_program_flags, "Ctrl+4"),
            ("Sections", self.open_sections, "Ctrl+5"),
            ("Imports / exports", self.open_imports_exports, "Ctrl+6"),
            ("Strings", self.open_strings, "Ctrl+7"),
            ("Changed bytes", self.open_bytes, "Ctrl+8"),
        ]
        for index, (label, callback, shortcut) in enumerate(entries):
            button = QPushButton(label)
            button.setToolTip(f"{label} · {shortcut}")
            button.setMinimumHeight(43)
            button.clicked.connect(callback)
            detail_grid.addWidget(button, index // 4, index % 4)
            key = QShortcut(QKeySequence(shortcut), self)
            key.activated.connect(callback)
        results_layout.addLayout(detail_grid)

        export_row = QHBoxLayout()
        self.export_json_button = QPushButton("Export report · JSON")
        self.export_csv_button = QPushButton("Export ranges · CSV")
        self.export_json_button.clicked.connect(self.export_json)
        self.export_csv_button.clicked.connect(self.export_csv)
        export_row.addWidget(self.export_json_button)
        export_row.addWidget(self.export_csv_button)
        export_row.addStretch(1)
        results_layout.addLayout(export_row)
        self.results.hide()
        root.addWidget(self.results, 1)

        footer = QHBoxLayout()
        footer_label = QLabel("READ-ONLY   ·   POSITION-BASED COMPARISON")
        footer_label.setObjectName("eyebrow")
        footer.addWidget(footer_label)
        footer.addStretch(1)
        self.version_label = QLabel("v2.0")
        self.version_label.setObjectName("muted")
        footer.addWidget(self.version_label)
        root.addLayout(footer)
        self.setAcceptDrops(True)

    def _choose_file(self, label):
        path, _ = QFileDialog.getOpenFileName(self, f"Choose file {label}", str(Path.home()), "All files (*)")
        return path

    def _assign_file(self, label, path):
        if not path or not os.path.isfile(path):
            QMessageBox.warning(self, "File unavailable", "Choose a regular file.")
            return
        try:
            if os.path.getsize(path) == 0:
                QMessageBox.information(self, "Empty file", "Empty files are not supported.")
                return
        except OSError as exc:
            QMessageBox.warning(self, "File unavailable", str(exc))
            return
        if label == "A":
            self.file_a = path
            self.card_a.set_file(path)
        else:
            self.file_b = path
            self.card_b.set_file(path)
        self._reset_results()

    def choose_a(self):
        path = self._choose_file("A")
        if path:
            self._assign_file("A", path)

    def choose_b(self):
        path = self._choose_file("B")
        if path:
            self._assign_file("B", path)

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls() and any(url.isLocalFile() for url in event.mimeData().urls()):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event):
        paths = [url.toLocalFile() for url in event.mimeData().urls()
                 if url.isLocalFile() and os.path.isfile(url.toLocalFile())]
        paths = paths[:2]
        if len(paths) == 2:
            self._assign_file("A", paths[0])
            self._assign_file("B", paths[1])
        elif len(paths) == 1:
            target = "A" if not self.file_a else "B"
            self._assign_file(target, paths[0])
        event.acceptProposedAction()

    def _reset_results(self):
        self.result = None
        self.results.hide()
        self.action_title.setText("Ready to compare")
        self.progress_text.setText("Both files selected." if self.file_a and self.file_b else "Choose two files or drop them into the panels above.")
        self.status_pill.setText("READY")
        self.status_pill.setStyleSheet("background: rgba(133, 129, 190, 38); color: #C9C4F9; border: 1px solid rgba(180,173,255,60); border-radius: 10px; padding: 7px 12px; font-size: 10px; font-weight: 800; letter-spacing: 1px;")
        self.progress.hide()

    def start_comparison(self):
        if not self.file_a or not self.file_b:
            QMessageBox.information(self, "Two files required", "Choose File A and File B first.")
            return
        if self.worker and self.worker.isRunning():
            return
        if not os.path.isfile(self.file_a) or not os.path.isfile(self.file_b):
            QMessageBox.warning(self, "File unavailable", "One of the selected files no longer exists.")
            return
        try:
            if os.path.getsize(self.file_a) == 0 or os.path.getsize(self.file_b) == 0:
                QMessageBox.information(self, "Empty file", "Empty files are not supported.")
                return
        except OSError as exc:
            QMessageBox.warning(self, "File unavailable", str(exc))
            return
        self._reset_results()
        self.cancel_event = threading.Event()
        db_path = os.path.join(self.temp_dir, "differences.sqlite")
        self.worker = ComparisonWorker(self.file_a, self.file_b, db_path, self.cancel_event)
        self.worker.progress_changed.connect(self._on_progress)
        self.worker.completed.connect(self._on_completed)
        self.worker.failed.connect(self._on_failed)
        self.worker.cancelled.connect(self._on_cancelled)
        self.compare_button.setEnabled(False)
        self.card_a.setEnabled(False)
        self.card_b.setEnabled(False)
        self.cancel_button.show()
        self.progress.show()
        self.progress.setValue(0)
        self.status_pill.setText("ANALYZING")
        self.action_title.setText("Comparing files")
        self.progress_text.setText("Opening files…")
        self.worker.start()

    def cancel_comparison(self):
        if self.cancel_event:
            self.cancel_event.set()
            self.progress_text.setText("Stopping after the current block…")
            self.cancel_button.setEnabled(False)

    def _finish_worker_ui(self):
        self.compare_button.setEnabled(True)
        self.card_a.setEnabled(True)
        self.card_b.setEnabled(True)
        self.cancel_button.hide()
        self.cancel_button.setEnabled(True)
        self.progress.hide()

    def _on_progress(self, value, message):
        self.progress.setValue(value)
        self.progress_text.setText(message)

    def _on_completed(self, result):
        self._finish_worker_ui()
        self.result = result
        summary = result["summary"]
        if summary["files_changed_during_analysis"]:
            self.status_pill.setText("SOURCE CHANGED")
            self.result_title.setText("A file changed during analysis")
            self.result_subtitle.setText("Some results may be inconsistent. Compare stable copies again.")
        elif summary["identical"]:
            self.status_pill.setText("BYTE MATCH")
            self.result_title.setText("Binary content matches")
            self.result_subtitle.setText("Same length · exact byte match")
        else:
            self.status_pill.setText("BYTE DIFF")
            self.result_title.setText("Binary differences found")
            self.result_subtitle.setText(f"{summary['difference_ranges']:,} ranges across the files")
        self.action_title.setText("Analysis complete")
        self.progress_text.setText("Choose a section to inspect the results.")
        while self.metrics_layout.count():
            item = self.metrics_layout.takeAt(0)
            widget = item.widget()
            if widget:
                widget.deleteLater()
        cards = [
            ("BYTE POSITIONS", f"{summary['different_byte_positions']:,}", "Different values at matching offsets"),
            ("ADDED IN B", _format_bytes(summary["bytes_added_in_b"]), f"{summary['bytes_added_in_b']:,} bytes"),
            ("REMOVED FROM A", _format_bytes(summary["bytes_removed_from_a"]), f"{summary['bytes_removed_from_a']:,} bytes"),
            ("DIFFERENCE RANGES", f"{summary['difference_ranges']:,}", "Contiguous blocks of changes"),
        ]
        for index, (caption, value, detail) in enumerate(cards):
            self.metrics_layout.addWidget(MetricCard(caption, value, detail), 0, index)
        self.results.show()
        self.results_effect.setOpacity(0.0)
        self._result_fade = QPropertyAnimation(self.results_effect, b"opacity", self)
        self._result_fade.setDuration(190)
        self._result_fade.setStartValue(0.0)
        self._result_fade.setEndValue(1.0)
        self._result_fade.start()
        if summary["files_changed_during_analysis"]:
            pill_style = "background: rgba(220, 120, 105, 30); color: #F1A99A; border: 1px solid rgba(220,120,105,70);"
        elif summary["identical"]:
            pill_style = "background: rgba(105, 183, 162, 34); color: #A8E4D1; border: 1px solid rgba(105,183,162,70);"
        else:
            pill_style = "background: rgba(220, 171, 105, 28); color: #F0C58E; border: 1px solid rgba(220,171,105,65);"
        self.status_pill.setStyleSheet(pill_style + " border-radius: 10px; padding: 7px 12px; font-size: 10px; font-weight: 800; letter-spacing: 1px;")
        QApplication.beep()

    def _on_failed(self, error):
        self._finish_worker_ui()
        self.status_pill.setText("ERROR")
        self.action_title.setText("Comparison failed")
        self.progress_text.setText(error)
        QApplication.beep()
        QMessageBox.critical(self, "Comparison failed", error)

    def _on_cancelled(self):
        self._finish_worker_ui()
        self.status_pill.setText("CANCELLED")
        self.action_title.setText("Comparison cancelled")
        self.progress_text.setText("No partial result was kept.")
        QApplication.beep()

    def _open(self, dialog_class):
        if self.result:
            dialog_class(self.result, self).exec()

    def open_bytes(self): self._open(ByteDiffDialog)
    def open_metadata(self): self._open(MetadataDialog)
    def open_integrity(self): self._open(IntegrityDialog)
    def open_version_info(self): self._open(VersionInfoDialog)
    def open_program_flags(self): self._open(ProgramFlagsDialog)
    def open_sections(self): self._open(SectionsDialog)
    def open_imports_exports(self): self._open(ImportsExportsDialog)
    def open_strings(self): self._open(StringsDialog)

    def export_json(self):
        if not self.result:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export report", "hexcomp-report.json", "JSON report (*.json)")
        if not path:
            return
        data = dict(self.result)
        data.pop("difference_database", None)
        try:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2, ensure_ascii=False)
            self.progress_text.setText(f"Report saved: {path}")
        except OSError as exc:
            QMessageBox.critical(self, "Export failed", str(exc))

    def export_csv(self):
        if not self.result:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export difference ranges", "hexcomp-differences.csv", "CSV file (*.csv)")
        if not path:
            return
        try:
            with sqlite3.connect(self.result["difference_database"]) as db, open(path, "w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.writer(handle)
                writer.writerow(("offset_decimal", "offset_hex", "length", "type"))
                for offset, length, kind in db.execute("SELECT start_offset, length, kind FROM diff_ranges ORDER BY start_offset"):
                    writer.writerow((offset, f"0x{offset:016X}", length, kind))
            self.progress_text.setText(f"Difference ranges saved: {path}")
        except (OSError, sqlite3.Error) as exc:
            QMessageBox.critical(self, "Export failed", str(exc))

    def closeEvent(self, event):
        if self.worker and self.worker.isRunning():
            if self.cancel_event:
                self.cancel_event.set()
            self.worker.wait()
        try:
            import shutil
            shutil.rmtree(self.temp_dir, ignore_errors=True)
        except Exception:
            pass
        event.accept()


def run_app():
    app = QApplication.instance() or QApplication([])
    app.setApplicationName("Hexcomp")
    app.setOrganizationName("Hexcomp")
    app.setStyle("Fusion")
    app.setStyleSheet(APP_STYLESHEET)
    app.setFont(QFont(_body_font(), 10))
    window = HexcompWindow()
    window.show()

    def center_window():
        screen = window.screen() or app.primaryScreen()
        if screen:
            geometry = screen.availableGeometry()
            frame = window.frameGeometry()
            frame.moveCenter(geometry.center())
            window.move(frame.topLeft())

    QTimer.singleShot(0, center_window)
    return app.exec()
