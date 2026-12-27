"""PySide6 (Qt6) desktop UI for Rabbit Network Splitter on Windows.

Matches the macOS SwiftUI layout, warm terracotta accent (#994C29),
Light / Dark themes, System Tray background mode, Profiles + JSON backup,
GeoIP Country Bypass, Scan Running Apps, per-row VPN toggle, Auto-Apply,
Wildcard DNS, and serverless GitHub Releases update checker.
"""

from __future__ import annotations

import json
import sys
import threading
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QFileInfo, QMimeData, QObject, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QDrag, QIcon, QPainter, QPixmap
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFileIconProvider,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from . import APP_NAME, REPO_SLUG, __version__
from .geoip import GeoIPManager
from .leak_check import detect_internet_exit, fetch_interface_public_identity, fetch_public_identity
from .leak_ui import LeakCheckDialog, TrayPopover
from .models import (
    AUTO_LAN_DNS_ID,
    AUTO_WIFI_DNS_ID,
    GEO_PRESETS,
    BypassProfile,
    DNSServer,
    GeoBypassRule,
    IPValidator,
    NetworkEndpoint,
    RabbitBackup,
    RouteRule,
    RuleStore,
    country_flag,
    country_name,
    iso_now,
)
from . import network as net

ACCENT = "#994C29"
ACCENT_HOVER = "#B05B35"

DARK_QSS = f"""
QMainWindow, QDialog {{ background-color: #1A1A1C; color: #EAEAEA; font-size: 12px; }}
QWidget {{ color: #EAEAEA; font-size: 12px; }}
QLabel, QCheckBox {{ background: transparent; }}
QGroupBox {{
    border: 1px solid #333336;
    border-radius: 10px;
    margin-top: 10px;
    padding: 10px;
    background-color: #242426;
}}
QGroupBox::title {{ subcontrol-origin: margin; left: 12px; padding: 0 5px; color: #A8A8AE; font-weight: 600; }}
QFrame[frameShape="4"] {{ color: #333336; background-color: #333336; max-height: 1px; border: none; }}
QLineEdit, QComboBox, QPlainTextEdit, QListWidget {{
    background-color: #18181A;
    border: 1px solid #3A3A3E;
    border-radius: 6px;
    padding: 4px 8px;
    color: #EAEAEA;
}}
QLineEdit:focus, QComboBox:focus {{ border: 1px solid {ACCENT}; }}
QComboBox::drop-down {{ border: none; width: 18px; }}
QComboBox QAbstractItemView {{ background-color: #242426; border: 1px solid #3A3A3E; selection-background-color: {ACCENT}; }}
QTableWidget {{
    background-color: #1C1C1E;
    border: 1px solid #333336;
    border-radius: 8px;
    gridline-color: #2C2C2E;
    color: #EAEAEA;
    selection-background-color: rgba(153, 76, 41, 0.25);
}}
QTableWidget::item {{ padding: 4px; border-bottom: 1px solid #2A2A2D; }}
QHeaderView::section {{
    background-color: #2A2A2D;
    color: #B8B8BE;
    border: none;
    border-bottom: 1px solid #38383C;
    padding: 6px 8px;
    font-weight: 600;
}}
QCheckBox::indicator {{
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 1px solid #55555A;
    background-color: #1A1A1C;
}}
QCheckBox::indicator:hover {{ border-color: {ACCENT_HOVER}; }}
QCheckBox::indicator:checked {{
    background-color: {ACCENT};
    border: 1px solid {ACCENT};
}}
QCheckBox::indicator:disabled {{
    background-color: #222225;
    border-color: #36363A;
}}
QPushButton {{
    background-color: #313135;
    border: 1px solid #44444A;
    border-radius: 6px;
    padding: 5px 11px;
    color: #EAEAEA;
}}
QPushButton:hover {{ background-color: #3C3C42; }}
QPushButton#primary {{
    background-color: {ACCENT};
    border: 1px solid {ACCENT};
    color: #FFFFFF;
    font-weight: 600;
}}
QPushButton#primary:hover {{ background-color: {ACCENT_HOVER}; }}
QPushButton#danger {{ color: #FF7B72; border-color: #4D3030; }}
QPushButton#danger:hover {{ background-color: #3D2424; }}
QPushButton#adminOk {{ color: #3FB950; border-color: #2A4A32; background-color: #1F2E23; font-weight: 600; }}
QPushButton#ksOn {{ color: #FFFFFF; border-color: #DA3633; background-color: #B62324; font-weight: 600; }}
QPushButton#ksOn:hover {{ background-color: #C93C37; }}
QPushButton#rowDel {{ background-color: #2E2E32; border: 1px solid #424248; border-radius: 5px; padding: 0px; color: #C8C8CE; font-weight: 700; }}
QPushButton#rowDel:hover {{ background-color: #4A2525; border-color: #FF7B72; color: #FF7B72; }}
QPushButton#linkBlue {{ background: transparent; border: none; color: #58A6FF; font-weight: 600; padding: 0; }}
QPushButton#linkGreen {{ background: transparent; border: none; color: #3FB950; font-weight: 600; padding: 0; }}
"""

LIGHT_QSS = f"""
QMainWindow, QDialog {{ background-color: #F5F5F7; color: #1D1D1F; font-size: 12px; }}
QWidget {{ color: #1D1D1F; font-size: 12px; }}
QLabel, QCheckBox {{ background: transparent; }}
QGroupBox {{
    border: 1px solid #DCDCE0;
    border-radius: 10px;
    margin-top: 10px;
    padding: 10px;
    background-color: #FFFFFF;
}}
QGroupBox::title {{ subcontrol-origin: margin; left: 12px; padding: 0 5px; color: #55555A; font-weight: 600; }}
QFrame[frameShape="4"] {{ color: #E2E2E6; background-color: #E2E2E6; max-height: 1px; border: none; }}
QLineEdit, QComboBox, QPlainTextEdit, QListWidget {{
    background-color: #FFFFFF;
    border: 1px solid #CFCFD6;
    border-radius: 6px;
    padding: 4px 8px;
    color: #1D1D1F;
}}
QLineEdit:focus, QComboBox:focus {{ border: 1px solid {ACCENT}; }}
QTableWidget {{
    background-color: #FFFFFF;
    border: 1px solid #DCDCE0;
    border-radius: 8px;
    gridline-color: #ECECF0;
    color: #1D1D1F;
    selection-background-color: rgba(153, 76, 41, 0.14);
}}
QHeaderView::section {{
    background-color: #F0F0F3;
    color: #55555A;
    border: none;
    border-bottom: 1px solid #DCDCE0;
    padding: 6px 8px;
    font-weight: 600;
}}
QCheckBox::indicator {{
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 1px solid #B8B8C2;
    background-color: #FFFFFF;
}}
QCheckBox::indicator:checked {{
    background-color: {ACCENT};
    border: 1px solid {ACCENT};
}}
QPushButton {{
    background-color: #EFEFF2;
    border: 1px solid #D0D0D6;
    border-radius: 6px;
    padding: 5px 11px;
    color: #1D1D1F;
}}
QPushButton:hover {{ background-color: #E4E4E9; }}
QPushButton#primary {{
    background-color: {ACCENT};
    border: 1px solid {ACCENT};
    color: #FFFFFF;
    font-weight: 600;
}}
QPushButton#primary:hover {{ background-color: {ACCENT_HOVER}; }}
QPushButton#danger {{ color: #C93C37; }}
QPushButton#adminOk {{ color: #1A7F37; border-color: #A2D4AF; background-color: #EAFAF0; font-weight: 600; }}
QPushButton#ksOn {{ color: #FFFFFF; border-color: #CF222E; background-color: #CF222E; font-weight: 600; }}
QPushButton#ksOn:hover {{ background-color: #A40E26; }}
QPushButton#rowDel {{ background-color: #EFEFF2; border: 1px solid #D0D0D6; border-radius: 5px; padding: 0px; color: #55555A; font-weight: 700; }}
QPushButton#rowDel:hover {{ background-color: #FFEBE9; border-color: #C93C37; color: #C93C37; }}
QPushButton#linkBlue {{ background: transparent; border: none; color: #0969DA; font-weight: 600; padding: 0; }}
QPushButton#linkGreen {{ background: transparent; border: none; color: #1A7F37; font-weight: 600; padding: 0; }}
"""


def find_icon_path() -> Optional[Path]:
    names = ("AppIcon.ico", "AppIcon.png") if sys.platform == "win32" else ("AppIcon.png",)
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        for nm in names:
            bundled = Path(meipass) / nm
            if bundled.exists():
                return bundled
    here = Path(__file__).resolve()
    for base in (here.parents[1], here.parents[2] / "Resources", Path(sys.executable).resolve().parent):
        for nm in names:
            candidate = base / nm
            if candidate.exists():
                return candidate
    return None


class Worker(QThread):
    finished_result = Signal(object)

    def __init__(self, fn) -> None:
        super().__init__()
        self._fn = fn

    def run(self) -> None:
        try:
            res = self._fn()
        except Exception as exc:
            res = exc
        self.finished_result.emit(res)


def flag_icon(code: str) -> QIcon:
    """Draw a crisp 20x14 color flag icon for Windows (Segoe UI Emoji has no flag glyphs)."""
    c = code.strip().lower()
    w, h = 24, 16
    pm = QPixmap(w, h)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    # Clip rounded rectangle
    p.setPen(Qt.NoPen)
    p.setBrush(QColor("#3A3A3E"))
    p.drawRoundedRect(0, 0, w, h, 3, 3)

    if c == "ir":
        p.fillRect(0, 0, w, 5, QColor("#239F40"))
        p.fillRect(0, 5, w, 6, QColor("#FFFFFF"))
        p.fillRect(0, 11, w, 5, QColor("#DA0000"))
        p.setBrush(QColor("#DA0000"))
        p.drawEllipse(10, 6, 4, 4)
    elif c == "ru":
        p.fillRect(0, 0, w, 5, QColor("#FFFFFF"))
        p.fillRect(0, 5, w, 6, QColor("#0039A6"))
        p.fillRect(0, 11, w, 5, QColor("#D52B1E"))
    elif c == "de":
        p.fillRect(0, 0, w, 5, QColor("#111111"))
        p.fillRect(0, 5, w, 6, QColor("#DD0000"))
        p.fillRect(0, 11, w, 5, QColor("#FFCE00"))
    elif c == "cn":
        p.fillRect(0, 0, w, h, QColor("#DE2910"))
        p.setBrush(QColor("#FFDE00"))
        p.drawEllipse(4, 3, 4, 4)
        p.drawEllipse(9, 2, 2, 2)
        p.drawEllipse(11, 5, 2, 2)
    elif c == "tr":
        p.fillRect(0, 0, w, h, QColor("#E30A17"))
        p.setBrush(QColor("#FFFFFF"))
        p.drawEllipse(6, 4, 8, 8)
        p.setBrush(QColor("#E30A17"))
        p.drawEllipse(8, 5, 6, 6)
        p.setBrush(QColor("#FFFFFF"))
        p.drawEllipse(15, 6, 3, 3)
    elif c == "ae":
        p.fillRect(6, 0, w - 6, 5, QColor("#00732F"))
        p.fillRect(6, 5, w - 6, 6, QColor("#FFFFFF"))
        p.fillRect(6, 11, w - 6, 5, QColor("#111111"))
        p.fillRect(0, 0, 6, h, QColor("#FF0000"))
    elif c == "gb":
        p.fillRect(0, 0, w, h, QColor("#012169"))
        p.fillRect(0, 6, w, 4, QColor("#FFFFFF"))
        p.fillRect(10, 0, 4, h, QColor("#FFFFFF"))
        p.fillRect(0, 7, w, 2, QColor("#C8102E"))
        p.fillRect(11, 0, 2, h, QColor("#C8102E"))
    elif c == "us":
        p.fillRect(0, 0, w, h, QColor("#B22234"))
        for y in (2, 6, 10, 14):
            p.fillRect(0, y, w, 2, QColor("#FFFFFF"))
        p.fillRect(0, 0, 11, 8, QColor("#3C3B6E"))
    elif c == "fr":
        p.fillRect(0, 0, 8, h, QColor("#0055A4"))
        p.fillRect(8, 0, 8, h, QColor("#FFFFFF"))
        p.fillRect(16, 0, 8, h, QColor("#EF4135"))
    elif c == "it":
        p.fillRect(0, 0, 8, h, QColor("#009246"))
        p.fillRect(8, 0, 8, h, QColor("#FFFFFF"))
        p.fillRect(16, 0, 8, h, QColor("#CE2B37"))
    elif c == "nl":
        p.fillRect(0, 0, w, 5, QColor("#AE1C28"))
        p.fillRect(0, 5, w, 6, QColor("#FFFFFF"))
        p.fillRect(0, 11, w, 5, QColor("#21468B"))
    elif c == "fi":
        p.fillRect(0, 0, w, h, QColor("#FFFFFF"))
        p.fillRect(0, 6, w, 4, QColor("#003580"))
        p.fillRect(7, 0, 4, h, QColor("#003580"))
    elif c == "se":
        p.fillRect(0, 0, w, h, QColor("#006AA7"))
        p.fillRect(0, 6, w, 4, QColor("#FECC00"))
        p.fillRect(7, 0, 4, h, QColor("#FECC00"))
    elif c == "ch":
        p.fillRect(0, 0, w, h, QColor("#DA291C"))
        p.fillRect(10, 3, 4, 10, QColor("#FFFFFF"))
        p.fillRect(7, 6, 10, 4, QColor("#FFFFFF"))
    elif c == "pl":
        p.fillRect(0, 0, w, 8, QColor("#FFFFFF"))
        p.fillRect(0, 8, w, 8, QColor("#DC143C"))
    elif c == "jp":
        p.fillRect(0, 0, w, h, QColor("#FFFFFF"))
        p.setBrush(QColor("#BC002D"))
        p.drawEllipse(8, 4, 8, 8)
    else:
        p.fillRect(0, 0, w, h, QColor("#4A4A52"))
        p.setPen(QColor("#FFFFFF"))
        p.drawText(pm.rect(), Qt.AlignCenter, c.upper()[:2])

    p.setBrush(Qt.NoBrush)
    p.setPen(QColor(255, 255, 255, 45))
    p.drawRoundedRect(0, 0, w - 1, h - 1, 2, 2)
    p.end()
    return QIcon(pm)


class GeoIPDialog(QDialog):
    def __init__(self, parent: MainWindow) -> None:
        super().__init__(parent)
        self.win = parent
        self.setWindowTitle("GeoIP Country Bypass")
        self.resize(670, 510)

        root = QVBoxLayout(self)
        title = QLabel("<b>GeoIP Country Bypass</b>")
        sub = QLabel("Route all IPv4 ranges of selected countries (Iran, China, Russia, etc.) directly over Wi-Fi or LAN.")
        sub.setStyleSheet("color: #9A9AA2;")
        root.addWidget(title)
        root.addWidget(sub)

        # Preset grid
        preset_box = QGroupBox("Quick add countries (Source: ipdeny.com aggregated IPv4 zones)")
        pl = QVBoxLayout(preset_box)
        top_row = QHBoxLayout()
        via_lbl = QLabel("Default via:")
        via_lbl.setStyleSheet("background: transparent;")
        top_row.addWidget(via_lbl)
        self.via_combo = QComboBox()
        self.via_combo.addItems(["Wi-Fi", "LAN"])
        self.via_combo.setCurrentIndex(0 if self.win.wifi_endpoint or not self.win.lan_endpoint else 1)
        top_row.addWidget(self.via_combo)
        top_row.addStretch()
        pl.addLayout(top_row)

        grid = QGridLayout()
        grid.setSpacing(8)
        for idx, p in enumerate(GEO_PRESETS):
            btn = QPushButton(f"  {p['name']} (+)")
            btn.setIcon(flag_icon(p["code"]))
            btn.setIconSize(QSize(20, 14))
            btn.clicked.connect(lambda _, code=p["code"]: self.add_country(code))
            grid.addWidget(btn, idx // 4, idx % 4)
        pl.addLayout(grid)

        custom_row = QHBoxLayout()
        self.custom_input = QLineEdit()
        self.custom_input.setPlaceholderText("Custom 2-letter ISO code (e.g. fr, jp, nl, in)")
        add_btn = QPushButton("Add Country")
        add_btn.clicked.connect(lambda: self.add_country(self.custom_input.text()))
        custom_row.addWidget(self.custom_input)
        custom_row.addWidget(add_btn)
        pl.addLayout(custom_row)
        root.addWidget(preset_box)

        self.list_widget = QListWidget()
        self.list_widget.setIconSize(QSize(22, 15))
        root.addWidget(self.list_widget, 1)

        footer = QHBoxLayout()
        self.count_label = QLabel("0 CIDR ranges enabled")
        self.count_label.setStyleSheet("color: #9A9AA2;")
        rm_btn = QPushButton("Remove Country Routes")
        rm_btn.setObjectName("danger")
        rm_btn.clicked.connect(self.remove_routes)
        del_btn = QPushButton("Delete Selected")
        del_btn.setObjectName("danger")
        del_btn.setToolTip("Remove the selected country from your GeoIP list")
        del_btn.clicked.connect(self.delete_selected)
        apply_btn = QPushButton("Apply Country Routes")
        apply_btn.setObjectName("primary")
        apply_btn.clicked.connect(self.apply_routes)
        done_btn = QPushButton("Done")
        done_btn.clicked.connect(self.accept)

        footer.addWidget(self.count_label)
        footer.addStretch()
        footer.addWidget(del_btn)
        footer.addWidget(rm_btn)
        footer.addWidget(apply_btn)
        footer.addWidget(done_btn)
        root.addLayout(footer)

        self.refresh_list()

    def current_via(self) -> str:
        return "lan" if self.via_combo.currentText() == "LAN" else "wifi"

    def refresh_list(self) -> None:
        self.list_widget.clear()
        total = 0
        for g in self.win.geo_rules:
            if g.is_enabled:
                total += g.cidr_count
            status = "Active" if g.is_active else "Cached"
            item = QListWidgetItem(
                flag_icon(g.country_code),
                f"  {g.name} ({g.country_code.upper()})  —  {g.cidr_count} CIDRs  [{g.route_via.upper()}]  ({status})",
            )
            item.setData(Qt.UserRole, g.country_code)
            self.list_widget.addItem(item)
        self.count_label.setText(f"{total} CIDR range(s) enabled")

    def add_country(self, raw: str) -> None:
        code = raw.strip().lower()
        if not IPValidator.is_valid_country_code(code):
            QMessageBox.warning(self, APP_NAME, "Enter a valid 2-letter ISO country code (e.g. ir, cn, ru).")
            return
        if any(g.country_code == code for g in self.win.geo_rules):
            QMessageBox.information(self, APP_NAME, f"{code.upper()} is already in your GeoIP list.")
            return
        self.custom_input.clear()
        rule = GeoBypassRule(country_code=code, name=country_name(code), route_via=self.current_via())
        self.win.geo_rules.append(rule)
        self.win.save_active_profile()
        self.win.log(f"Downloading GeoIP CIDR zone for {code.upper()}...")
        try:
            cidrs = self.win.geoip.download_zone(code)
            rule.cidr_count = len(cidrs)
            rule.last_updated = iso_now()
            self.win.save_active_profile()
            self.win.log(f"Downloaded {len(cidrs)} CIDR ranges for {code.upper()}.")
        except Exception as exc:
            QMessageBox.warning(self, APP_NAME, str(exc))
            self.win.log(f"GeoIP download failed for {code.upper()}: {exc}")
        self.refresh_list()

    def delete_selected(self) -> None:
        item = self.list_widget.currentItem()
        if not item:
            QMessageBox.information(self, APP_NAME, "Select a country from the list first.")
            return
        code = str(item.data(Qt.UserRole) or "").lower()
        target = next((g for g in self.win.geo_rules if g.country_code.lower() == code), None)
        if not target:
            return
        self.win.geo_rules = [g for g in self.win.geo_rules if g.country_code.lower() != code]
        self.win.save_active_profile()
        self.win.log(f"Removed {target.name} ({code.upper()}) from GeoIP list.")
        if target.is_active:
            cidrs = self.win.geoip.load_cached(code)
            if cidrs:
                threading.Thread(
                    target=lambda: net.execute_route_batch([f"route del {c}" for c in cidrs]),
                    daemon=True,
                ).start()
        self.refresh_list()

    def apply_routes(self) -> None:
        self.win.apply_geo_routes()
        self.refresh_list()

    def remove_routes(self) -> None:
        self.win.remove_geo_routes()
        self.refresh_list()


class ProfilesDialog(QDialog):
    def __init__(self, parent: MainWindow) -> None:
        super().__init__(parent)
        self.win = parent
        self.setWindowTitle("Profiles & Backup")
        self.resize(520, 400)

        root = QVBoxLayout(self)
        root.addWidget(QLabel("<b>Profiles & Backup</b>"))
        sub = QLabel("Keep separate rules, DNS & GeoIP sets for Home, Office, or Travel, and transfer them via JSON.")
        sub.setStyleSheet("color: gray;")
        root.addWidget(sub)

        bar = QHBoxLayout()
        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("New profile name (e.g. Home or Office)")
        btn_empty = QPushButton("New Empty")
        btn_empty.clicked.connect(lambda: self.create(copy_current=False))
        btn_copy = QPushButton("Copy Current")
        btn_copy.setObjectName("primary")
        btn_copy.clicked.connect(lambda: self.create(copy_current=True))
        bar.addWidget(self.name_input)
        bar.addWidget(btn_empty)
        bar.addWidget(btn_copy)
        root.addLayout(bar)

        self.list_widget = QListWidget()
        root.addWidget(self.list_widget, 1)

        row_btns = QHBoxLayout()
        sw_btn = QPushButton("Switch to Selected")
        sw_btn.clicked.connect(self.switch_selected)
        dup_btn = QPushButton("Duplicate")
        dup_btn.clicked.connect(self.dup_selected)
        del_btn = QPushButton("Delete")
        del_btn.setObjectName("danger")
        del_btn.clicked.connect(self.del_selected)
        row_btns.addWidget(sw_btn)
        row_btns.addWidget(dup_btn)
        row_btns.addWidget(del_btn)
        row_btns.addStretch()
        root.addLayout(row_btns)

        footer = QHBoxLayout()
        exp_btn = QPushButton("Export JSON…")
        exp_btn.clicked.connect(self.win.export_backup)
        imp_btn = QPushButton("Import JSON…")
        imp_btn.clicked.connect(lambda: (self.win.import_backup(), self.refresh_list()))
        done_btn = QPushButton("Done")
        done_btn.clicked.connect(self.accept)
        footer.addWidget(exp_btn)
        footer.addWidget(imp_btn)
        footer.addStretch()
        footer.addWidget(done_btn)
        root.addLayout(footer)

        self.refresh_list()

    def refresh_list(self) -> None:
        self.list_widget.clear()
        for p in self.win.profiles:
            active_tag = "  [Active]" if p.id == self.win.active_profile_id else ""
            item = QListWidgetItem(f"{p.name}{active_tag}  —  {len(p.rules)} rule(s), {len(p.dns_servers)} DNS, {len(p.geo_rules)} GeoIP")
            item.setData(Qt.UserRole, p.id)
            self.list_widget.addItem(item)

    def create(self, copy_current: bool) -> None:
        name = self.name_input.text().strip()
        if not name:
            return
        if self.win.create_profile(name, copy_current=copy_current):
            self.name_input.clear()
            self.refresh_list()

    def _selected_id(self) -> Optional[str]:
        item = self.list_widget.currentItem()
        return item.data(Qt.UserRole) if item else None

    def switch_selected(self) -> None:
        pid = self._selected_id()
        if pid:
            self.win.switch_profile(pid)
            self.refresh_list()

    def dup_selected(self) -> None:
        pid = self._selected_id()
        if pid:
            self.win.duplicate_profile(pid)
            self.refresh_list()

    def del_selected(self) -> None:
        pid = self._selected_id()
        if pid:
            self.win.delete_profile(pid)
            self.refresh_list()


_ICON_PROVIDER: Optional[QFileIconProvider] = None


def exe_icon(exe_path: str) -> QIcon:
    """Return native Windows icon for an executable path using QFileIconProvider."""
    global _ICON_PROVIDER
    if not exe_path:
        return QIcon()
    info = QFileInfo(exe_path)
    if not info.exists():
        return QIcon()
    if _ICON_PROVIDER is None:
        _ICON_PROVIDER = QFileIconProvider()
    return _ICON_PROVIDER.icon(info)


class ScanAppsDialog(QDialog):
    _scan_done = Signal(list)

    def __init__(self, parent: MainWindow) -> None:
        super().__init__(parent)
        self.win = parent
        self.apps: list[net.ScannedApp] = []
        self._scanning = False
        self._scan_done.connect(self._on_scan_done)
        self.setWindowTitle("Scan Running Apps & Import IPs")
        self.resize(860, 500)

        root = QVBoxLayout(self)
        hdr = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.addWidget(QLabel("<b>Scan Running Apps &amp; Add App Rules</b>"))
        sub = QLabel("Add an entire app as a single dynamic rule, or pick specific active IPv4 connections.")
        sub.setStyleSheet("color: #9A9AA2;")
        title_box.addWidget(sub)
        hdr.addLayout(title_box)
        hdr.addStretch()
        self.rescan_btn = QPushButton("Rescan")
        self.rescan_btn.clicked.connect(self.rescan)
        hdr.addWidget(self.rescan_btn)
        root.addLayout(hdr)

        split = QHBoxLayout()
        self.app_list = QListWidget()
        self.app_list.setFixedWidth(265)
        self.app_list.setIconSize(QSize(20, 20))
        self.app_list.currentRowChanged.connect(self.show_connections)
        split.addWidget(self.app_list)

        self.conn_table = QTableWidget(0, 4)
        self.conn_table.setHorizontalHeaderLabels(["", "Remote IPv4 : Port", "Host / PTR", "Current Route"])
        self.conn_table.verticalHeader().setVisible(False)
        self.conn_table.verticalHeader().setDefaultSectionSize(32)
        self.conn_table.setShowGrid(False)
        self.conn_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.conn_table.setColumnWidth(0, 34)
        self.conn_table.setColumnWidth(1, 165)
        self.conn_table.setColumnWidth(3, 185)
        split.addWidget(self.conn_table, 1)
        root.addLayout(split, 1)

        footer = QHBoxLayout()
        footer.addWidget(QLabel("Via:"))
        self.via_combo = QComboBox()
        self.via_combo.addItems(["Wi-Fi", "LAN"])
        footer.addWidget(self.via_combo)
        footer.addStretch()
        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)
        imp_btn = QPushButton("Import Selected IPs")
        imp_btn.clicked.connect(self.import_selected)
        app_rule_btn = QPushButton("+ Add App Rule")
        app_rule_btn.setObjectName("primary")
        app_rule_btn.setToolTip("Add the selected app as a single row that tracks all its active IPs")
        app_rule_btn.clicked.connect(self.add_app_rule)
        footer.addWidget(cancel_btn)
        footer.addWidget(imp_btn)
        footer.addWidget(app_rule_btn)
        root.addLayout(footer)

        self.rescan()

    def rescan(self) -> None:
        if self._scanning:
            return
        self._scanning = True
        self.rescan_btn.setEnabled(False)
        self.rescan_btn.setText("Scanning…")
        self.app_list.clear()
        self.conn_table.setRowCount(0)
        self.app_list.addItem("Scanning active TCP connections…")
        wdev = self.win.wifi_endpoint.device if self.win.wifi_endpoint else ""
        ldev = self.win.lan_endpoint.device if self.win.lan_endpoint else ""

        def _worker() -> None:
            apps = net.scan_running_apps(wifi_dev=wdev, lan_dev=ldev)
            self._scan_done.emit(apps)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_scan_done(self, apps: list) -> None:
        self._scanning = False
        self.rescan_btn.setEnabled(True)
        self.rescan_btn.setText("Rescan")
        self.apps = list(apps)
        self.app_list.clear()
        for a in self.apps:
            item = QListWidgetItem(exe_icon(a.exe_path), f"  {a.name}  [{a.unique_ip_count}]")
            item.setToolTip(a.exe_path or f"PID {a.pid}")
            self.app_list.addItem(item)
        if self.apps:
            self.app_list.setCurrentRow(0)
        else:
            self.app_list.addItem("No active IPv4 connections found.")

    def show_connections(self, row: int) -> None:
        self.conn_table.setRowCount(0)
        if row < 0 or row >= len(self.apps):
            return
        app = self.apps[row]
        self.conn_table.setRowCount(len(app.connections))
        for i, conn in enumerate(app.connections):
            chk = QTableWidgetItem()
            chk.setCheckState(Qt.Unchecked)
            chk.setData(Qt.UserRole, conn.ip)
            self.conn_table.setItem(i, 0, chk)
            self.conn_table.setItem(i, 1, QTableWidgetItem(f"{conn.ip}:{conn.port}"))
            self.conn_table.setItem(i, 2, QTableWidgetItem(conn.host or "—"))
            route_item = QTableWidgetItem(conn.route_desc)
            route_item.setToolTip(conn.route_desc)
            self.conn_table.setItem(i, 3, route_item)

    def add_app_rule(self) -> None:
        row = self.app_list.currentRow()
        if row < 0 or row >= len(self.apps):
            return
        a = self.apps[row]
        via = "lan" if self.via_combo.currentText() == "LAN" else "wifi"
        ips = sorted({c.ip for c in a.connections})
        self.win.import_app_rule(a.name, a.exe_path, ips, via)
        self.accept()

    def import_selected(self) -> None:
        row = self.app_list.currentRow()
        if row < 0 or row >= len(self.apps):
            return
        app_name = self.apps[row].name
        via = "lan" if self.via_combo.currentText() == "LAN" else "wifi"
        ips: list[str] = []
        for i in range(self.conn_table.rowCount()):
            item = self.conn_table.item(i, 0)
            if item and item.checkState() == Qt.Checked:
                ip = item.data(Qt.UserRole)
                if ip and ip not in ips:
                    ips.append(ip)
        if ips:
            self.win.import_scanned_ips(ips, app_name, via)
        self.accept()


_RULE_MIME = "application/x-rabbit-rule-id"


class _RuleDragHandle(QLabel):
    def __init__(self, rule_id: str) -> None:
        super().__init__("⋮⋮")
        self.rule_id = rule_id
        self.setFixedWidth(16)
        self.setAlignment(Qt.AlignCenter)
        self.setCursor(Qt.OpenHandCursor)
        self.setToolTip("Drag onto a folder to organize")
        self.setStyleSheet("color: #6E6E73; font-size: 13px; background: transparent;")
        self._start_pos = None

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton:
            self._start_pos = event.position().toPoint()
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:
        if not (event.buttons() & Qt.LeftButton) or self._start_pos is None:
            return
        if (event.position().toPoint() - self._start_pos).manhattanLength() < 6:
            return
        drag = QDrag(self)
        mime = QMimeData()
        mime.setData(_RULE_MIME, self.rule_id.encode("utf-8"))
        drag.setMimeData(mime)
        drag.exec(Qt.MoveAction)


class _DropFolderButton(QPushButton):
    def __init__(self, text: str, folder_name: str, on_drop, on_click) -> None:
        super().__init__(text)
        self.folder_name = folder_name
        self._on_drop = on_drop
        self.setAcceptDrops(True)
        self.setCursor(Qt.PointingHandCursor)
        self._base_style = (
            "text-align: left; background-color: rgba(153,76,41,0.14); border: 1px solid rgba(153,76,41,0.28); "
            "border-radius: 6px; padding: 4px 10px; font-weight: 700; color: #EAEAEA;"
        )
        self._hover_style = (
            "text-align: left; background-color: rgba(153,76,41,0.34); border: 1px solid #B05B35; "
            "border-radius: 6px; padding: 4px 10px; font-weight: 700; color: #FFFFFF;"
        )
        self.setStyleSheet(self._base_style)
        self.clicked.connect(on_click)

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasFormat(_RULE_MIME):
            event.acceptProposedAction()
            self.setStyleSheet(self._hover_style)

    def dragLeaveEvent(self, event) -> None:
        self.setStyleSheet(self._base_style)

    def dropEvent(self, event) -> None:
        self.setStyleSheet(self._base_style)
        if event.mimeData().hasFormat(_RULE_MIME):
            rid = bytes(event.mimeData().data(_RULE_MIME)).decode("utf-8", errors="ignore")
            if rid:
                self._on_drop(rid, self.folder_name)
                event.acceptProposedAction()


class _DropRuleTarget(QWidget):
    """Wrapper widget for rule target cell that also accepts dragged rules (to un-group them)."""

    def __init__(self, on_drop_to_folder) -> None:
        super().__init__()
        self._on_drop = on_drop_to_folder
        self.setAcceptDrops(True)
        self.setStyleSheet("background: transparent;")

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasFormat(_RULE_MIME):
            event.acceptProposedAction()

    def dropEvent(self, event) -> None:
        if event.mimeData().hasFormat(_RULE_MIME):
            rid = bytes(event.mimeData().data(_RULE_MIME)).decode("utf-8", errors="ignore")
            if rid:
                self._on_drop(rid)
                event.acceptProposedAction()


class TrafficLogsDialog(QDialog):
    _flows_done = Signal(list)

    def __init__(self, parent: MainWindow) -> None:
        super().__init__(parent)
        self.win = parent
        self._all_flows: list[dict] = []
        self._filter = "all"
        self._refreshing = False
        self._flows_done.connect(self._on_flows_done)
        self.setWindowTitle("Traffic & Logs")
        self.resize(900, 580)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        hdr = QHBoxLayout()
        tcol = QVBoxLayout()
        tcol.addWidget(QLabel("<b style='font-size:16px'>Traffic &amp; Logs</b>"))
        sub = QLabel("Live routed flows by app & IP, plus searchable activity log history.")
        sub.setStyleSheet("color: #9A9AA2;")
        tcol.addWidget(sub)
        hdr.addLayout(tcol)
        hdr.addStretch()
        self.refresh_btn = QPushButton("Refresh Flows")
        self.refresh_btn.setObjectName("primary")
        self.refresh_btn.clicked.connect(self.refresh_flows)
        hdr.addWidget(self.refresh_btn)
        root.addLayout(hdr)

        self.tabs = QTabWidget()

        # Tab 1: Live Traffic Flows
        flow_tab = QWidget()
        fl = QVBoxLayout(flow_tab)
        fl.setSpacing(8)

        ctrl = QHBoxLayout()
        self.search_in = QLineEdit()
        self.search_in.setPlaceholderText("Search app, IP, port, interface, or status…")
        self.search_in.textChanged.connect(self._apply_filters)
        ctrl.addWidget(self.search_in, 1)

        self._filter_btns: dict[str, QPushButton] = {}
        for key, label in [("all", "All"), ("wifi", "Wi-Fi"), ("lan", "LAN"), ("vpn", "VPN"), ("ks", "Blocked / KS")]:
            b = QPushButton(label)
            b.setCheckable(True)
            b.setChecked(key == "all")
            b.clicked.connect(lambda _, k=key: self._set_filter(k))
            self._filter_btns[key] = b
            ctrl.addWidget(b)
        fl.addLayout(ctrl)

        self.flow_table = QTableWidget(0, 4)
        self.flow_table.setHorizontalHeaderLabels(["App", "Remote IP : Port", "Interface / Route", "Decision"])
        self.flow_table.verticalHeader().setVisible(False)
        self.flow_table.verticalHeader().setDefaultSectionSize(34)
        self.flow_table.setShowGrid(False)
        self.flow_table.setSelectionMode(QTableWidget.NoSelection)
        self.flow_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.flow_table.setColumnWidth(0, 210)
        self.flow_table.setColumnWidth(1, 175)
        self.flow_table.setColumnWidth(3, 150)
        fl.addWidget(self.flow_table, 1)

        self.flow_count_lbl = QLabel("Loading active flows…")
        self.flow_count_lbl.setStyleSheet("color: #9A9AA2; font-size: 11px;")
        fl.addWidget(self.flow_count_lbl)
        self.tabs.addTab(flow_tab, "Live Traffic Flows")

        # Tab 2: Activity Log
        log_tab = QWidget()
        ll = QVBoxLayout(log_tab)
        lctrl = QHBoxLayout()
        self.log_search_in = QLineEdit()
        self.log_search_in.setPlaceholderText("Filter activity log (e.g. error, route, dns, kill switch, admin)…")
        self.log_search_in.textChanged.connect(self._render_log_text)
        clear_btn = QPushButton("Reload Log")
        clear_btn.clicked.connect(self._render_log_text)
        lctrl.addWidget(self.log_search_in, 1)
        lctrl.addWidget(clear_btn)
        ll.addLayout(lctrl)

        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        ll.addWidget(self.log_view, 1)
        self.tabs.addTab(log_tab, "Activity Log")

        root.addWidget(self.tabs, 1)

        footer = QHBoxLayout()
        footer.addStretch()
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        footer.addWidget(close_btn)
        root.addLayout(footer)

        self._render_log_text()
        self.refresh_flows()

    def _set_filter(self, key: str) -> None:
        self._filter = key
        for k, b in self._filter_btns.items():
            b.setChecked(k == key)
        self._apply_filters()

    def refresh_flows(self) -> None:
        if self._refreshing:
            return
        self._refreshing = True
        self.refresh_btn.setEnabled(False)
        self.refresh_btn.setText("Scanning…")
        wdev = self.win.wifi_endpoint.device if self.win.wifi_endpoint else ""
        ldev = self.win.lan_endpoint.device if self.win.lan_endpoint else ""
        ks_ips = {
            ip
            for r in self.win.rules
            if r.is_enabled and r.use_vpn and r.kill_switch
            for ip in r.probe_ips
        }

        def _worker() -> None:
            apps = net.scan_running_apps(wifi_dev=wdev, lan_dev=ldev)
            rows: list[dict] = []
            for a in apps:
                for c in a.connections:
                    rd_l = c.route_desc.lower()
                    if c.ip in ks_ips and not c.is_on_vpn:
                        cat = "ks"
                        decision = "KS Blocked"
                        color = "#FF7B72"
                    elif c.ip in ks_ips and c.is_on_vpn:
                        cat = "vpn"
                        decision = "VPN • KS Protected"
                        color = "#FF7B72"
                    elif c.is_on_vpn:
                        cat = "vpn"
                        decision = "VPN"
                        color = "#58A6FF"
                    elif "wi-fi" in rd_l or "wifi" in rd_l:
                        cat = "wifi"
                        decision = "Wi-Fi"
                        color = "#3FB950"
                    elif "lan" in rd_l or "ethernet" in rd_l:
                        cat = "lan"
                        decision = "LAN"
                        color = "#3FB950"
                    else:
                        cat = "other"
                        decision = c.route_desc
                        color = "#D29922"
                    rows.append({
                        "app": a.name,
                        "exe": a.exe_path,
                        "ip": c.ip,
                        "port": c.port,
                        "route": c.route_desc,
                        "decision": decision,
                        "cat": cat,
                        "color": color,
                    })
            self._flows_done.emit(rows)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_flows_done(self, rows: list) -> None:
        self._refreshing = False
        self.refresh_btn.setEnabled(True)
        self.refresh_btn.setText("Refresh Flows")
        self._all_flows = list(rows)
        self._apply_filters()

    def _apply_filters(self) -> None:
        q = self.search_in.text().strip().lower()
        filtered = []
        for row in self._all_flows:
            if self._filter != "all" and row["cat"] != self._filter:
                if not (self._filter == "ks" and "ks" in row["decision"].lower()):
                    continue
            if q:
                hay = f"{row['app']} {row['ip']} {row['port']} {row['route']} {row['decision']}".lower()
                if q not in hay:
                    continue
            filtered.append(row)

        self.flow_table.clearContents()
        self.flow_table.setRowCount(len(filtered))
        for i, row in enumerate(filtered):
            aw = QWidget()
            aw.setStyleSheet("background: transparent;")
            al = QHBoxLayout(aw)
            al.setContentsMargins(6, 2, 6, 2)
            al.setSpacing(6)
            ic = exe_icon(row["exe"])
            if not ic.isNull():
                il = QLabel()
                il.setPixmap(ic.pixmap(18, 18))
                al.addWidget(il)
            al.addWidget(QLabel(f"<b>{row['app']}</b>"), 1)
            self.flow_table.setCellWidget(i, 0, aw)
            self.flow_table.setItem(i, 1, QTableWidgetItem(f"{row['ip']}:{row['port']}"))
            ri = QTableWidgetItem(row["route"])
            ri.setToolTip(row["route"])
            self.flow_table.setItem(i, 2, ri)
            dl = QLabel(row["decision"])
            dl.setStyleSheet(f"color: {row['color']}; font-weight: 600; padding-left: 6px; background: transparent;")
            self.flow_table.setCellWidget(i, 3, dl)

        self.flow_count_lbl.setText(f"Showing {len(filtered)} of {len(self._all_flows)} active connection(s)")

    def _render_log_text(self) -> None:
        q = self.log_search_in.text().strip().lower()
        try:
            lines = self.win.store.log_file.read_text(encoding="utf-8", errors="ignore").splitlines() if self.win.store.log_file.exists() else []
        except OSError:
            lines = []
        if q:
            lines = [ln for ln in lines if q in ln.lower()]
        self.log_view.setPlainText("\n".join(reversed(lines)))


class MainWindow(QMainWindow):
    _sig_rule_resolved = Signal(str, list)
    _sig_nopass_done = Signal(bool, str)
    _sig_apply_done = Signal(list)
    _sig_update_done = Signal(object, str, bool)
    _sig_net_done = Signal(object, object, int, object)
    _sig_pub_ip_done = Signal(object, object, object, object)

    def __init__(self, start_in_background: bool = False) -> None:
        super().__init__()
        self._busy = False
        self._net_refreshing = False
        self._pub_ip_refreshing = False
        self._static_route_count = 0
        self._dirty_rule_ids: set[str] = set()
        self._collapsed_folders: set[str] = set()
        self._table_row_rules: list[Optional[RouteRule]] = []
        self._last_hosts_sig: Optional[tuple] = None
        self._last_ks_sig: Optional[tuple] = None
        self._sig_rule_resolved.connect(self._on_rule_resolved)
        self._sig_nopass_done.connect(self._on_nopass_done)
        self._sig_apply_done.connect(self._on_apply_done)
        self._sig_update_done.connect(self._on_update_done)
        self._sig_net_done.connect(self._on_network_refreshed)
        self._sig_pub_ip_done.connect(self._on_public_ip_refreshed)
        self.store = RuleStore()
        self.geoip = GeoIPManager(self.store.geoip_dir)
        self.settings = self.store.load_settings()

        self.theme_mode: str = self.settings.get("themeMode", "dark")
        self.auto_apply: bool = bool(self.settings.get("autoApply", False))
        self.wifi_endpoint: Optional[NetworkEndpoint] = None
        self.lan_endpoint: Optional[NetworkEndpoint] = None
        self.profiles: list[BypassProfile] = []
        self.active_profile_id: str = ""
        self.rules: list[RouteRule] = []
        self.dns_servers: list[DNSServer] = []
        self.geo_rules: list[GeoBypassRule] = []
        self.update_info: Optional[dict] = None

        self._auto_timer = QTimer(self)
        self._auto_timer.setSingleShot(True)
        self._auto_timer.setInterval(350)
        self._auto_timer.timeout.connect(self.apply_routes)

        self.setWindowTitle(APP_NAME)
        self.resize(960, 650)

        icon_path = find_icon_path()
        self.app_icon = QIcon(str(icon_path)) if icon_path else QIcon()
        if not self.app_icon.isNull():
            self.setWindowIcon(self.app_icon)

        self._load_profiles()
        self._build_ui()
        self._setup_tray()
        self.apply_theme()
        self.refresh_network()

        if start_in_background and QSystemTrayIcon.isSystemTrayAvailable():
            self.hide()
        else:
            self.show()

        QTimer.singleShot(2500, lambda: self.check_updates(silent=True))

    # MARK: - Persistence

    def _load_profiles(self) -> None:
        backup = self.store.load_profiles()
        if backup and backup.profiles:
            self.profiles = backup.profiles
            selected = next((p for p in self.profiles if p.id == backup.active_profile_id), self.profiles[0])
        else:
            selected = BypassProfile(
                name="Default",
                dns_servers=[DNSServer(name="Google DNS", ip="8.8.8.8")],
            )
            self.profiles = [selected]
        self.active_profile_id = selected.id
        self.rules = selected.rules
        self.dns_servers = selected.dns_servers
        self.geo_rules = selected.geo_rules
        self.save_active_profile()

    def save_active_profile(self) -> None:
        for p in self.profiles:
            if p.id == self.active_profile_id:
                p.rules = self.rules
                p.dns_servers = self.dns_servers
                p.geo_rules = self.geo_rules
        self.store.save_profiles(
            RabbitBackup(version=1, exported_at=iso_now(), active_profile_id=self.active_profile_id, profiles=self.profiles)
        )

    def _save_settings(self) -> None:
        self.settings["themeMode"] = self.theme_mode
        self.settings["autoApply"] = self.auto_apply
        self.store.save_settings(self.settings)

    def log(self, message: str) -> None:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] {message}"
        self.store.append_log(line)
        if hasattr(self, "log_view"):
            self.log_view.appendPlainText(line)

    # MARK: - UI

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        main = QVBoxLayout(central)
        main.setContentsMargins(16, 14, 16, 12)
        main.setSpacing(10)

        # Header Card
        header_box = QGroupBox()
        hl = QVBoxLayout(header_box)
        top = QHBoxLayout()
        if not self.app_icon.isNull():
            icon_lbl = QLabel()
            icon_lbl.setPixmap(self.app_icon.pixmap(38, 38))
            top.addWidget(icon_lbl)
        title_col = QVBoxLayout()
        t_lbl = QLabel(f"<b style='font-size:15px'>{APP_NAME}</b>")
        s_lbl = QLabel("Route selected IPs, domains & countries over Wi-Fi, LAN, or VPN (Windows Beta)")
        s_lbl.setStyleSheet("color: gray; font-size: 11px;")
        title_col.addWidget(t_lbl)
        title_col.addWidget(s_lbl)
        top.addLayout(title_col)
        top.addStretch()

        self.nopass_btn = QPushButton("Admin")
        self.nopass_btn.clicked.connect(self.enable_passwordless)
        self.profile_combo = QComboBox()
        self.profile_combo.currentIndexChanged.connect(self._on_profile_combo_changed)
        manage_prof_btn = QPushButton("Profiles")
        manage_prof_btn.clicked.connect(self.open_profiles_dialog)
        geo_btn = QPushButton("GeoIP")
        geo_btn.clicked.connect(self.open_geoip_dialog)
        leak_btn = QPushButton("Leak Check")
        leak_btn.clicked.connect(self.open_leak_check_dialog)
        scan_btn = QPushButton("Scan Apps")
        scan_btn.clicked.connect(self.open_scan_dialog)
        self.dns_toggle_btn = QPushButton("DNS List")
        self.dns_toggle_btn.setCheckable(True)
        self.dns_toggle_btn.toggled.connect(lambda v: self.dns_box.setVisible(v))
        theme_btn = QPushButton("Theme")
        theme_btn.clicked.connect(self.cycle_theme)
        ref_btn = QPushButton("Refresh")
        ref_btn.clicked.connect(self.refresh_network)

        for w in [self.nopass_btn, self.profile_combo, manage_prof_btn, geo_btn, leak_btn, scan_btn, self.dns_toggle_btn, theme_btn, ref_btn]:
            top.addWidget(w)
        hl.addLayout(top)

        line = QFrame()
        line.setFrameShape(QFrame.HLine)
        hl.addWidget(line)

        ep_row = QHBoxLayout()
        ep_row.setSpacing(10)

        def _vsep() -> QFrame:
            sep = QFrame()
            sep.setFrameShape(QFrame.VLine)
            sep.setFixedWidth(1)
            sep.setFixedHeight(20)
            sep.setStyleSheet("background-color: #3A3A3E; border: none;")
            return sep

        def _make_ep_stack(prefix: str) -> tuple[QVBoxLayout, QLabel, QLabel, QWidget, QLabel, QLabel, QLabel]:
            col = QVBoxLayout()
            col.setSpacing(2)
            col.setContentsMargins(0, 0, 0, 0)
            top_l = QHBoxLayout()
            top_l.setSpacing(6)
            dot = QLabel("●")
            dot.setStyleSheet("color: #6E6E73; font-size: 10px;")
            lbl = QLabel(f"{prefix}: Detecting…")
            top_l.addWidget(dot)
            top_l.addWidget(lbl)
            col.addLayout(top_l)

            sub_w = QWidget()
            sub_w.setStyleSheet("background: transparent;")
            sub_l = QHBoxLayout(sub_w)
            sub_l.setContentsMargins(12, 0, 0, 0)
            sub_l.setSpacing(5)
            arrow = QLabel("↳")
            arrow.setStyleSheet("color: #6E6E73; font-size: 11px;")
            flag_l = QLabel()
            ip_l = QLabel("")
            ip_l.setStyleSheet("color: #B8B8BE; font-size: 11px;")
            cc_l = QLabel("")
            cc_l.setStyleSheet(
                "background-color: rgba(128,128,128,0.22); color: #A8A8AE; border-radius: 4px; padding: 0px 5px; font-size: 10px; font-weight: 700;"
            )
            sub_l.addWidget(arrow)
            sub_l.addWidget(flag_l)
            sub_l.addWidget(ip_l)
            sub_l.addWidget(cc_l)
            sub_w.setVisible(False)
            col.addWidget(sub_w)
            return col, dot, lbl, sub_w, flag_l, ip_l, cc_l

        wifi_col, self.wifi_dot, self.wifi_lbl, self.wifi_pub_row, self.wifi_flag_lbl, self.wifi_pub_ip_lbl, self.wifi_cc_badge = _make_ep_stack("Wi-Fi")
        lan_col, self.lan_dot, self.lan_lbl, self.lan_pub_row, self.lan_flag_lbl, self.lan_pub_ip_lbl, self.lan_cc_badge = _make_ep_stack("LAN")

        self.vpn_dot = QLabel("🔒")
        self.vpn_dot.setStyleSheet("font-size: 11px;")
        self.vpn_dot.setVisible(False)
        self.vpn_lbl = QLabel("")
        self.vpn_flag_lbl = QLabel()
        self.vpn_flag_lbl.setVisible(False)
        self.vpn_ip_lbl = QLabel("")
        self.vpn_ip_lbl.setStyleSheet("font-weight: 600;")
        self.vpn_cc_badge = QLabel("")
        self.vpn_cc_badge.setVisible(False)

        self.manual_gw_chk = QCheckBox("Manual GW")
        self.manual_gw_chk.toggled.connect(self._toggle_manual_gw)
        self.manual_wifi_input = QLineEdit()
        self.manual_wifi_input.setPlaceholderText("Wi-Fi GW")
        self.manual_wifi_input.setFixedWidth(120)
        self.manual_wifi_input.setVisible(False)
        self.manual_lan_input = QLineEdit()
        self.manual_lan_input.setPlaceholderText("LAN GW")
        self.manual_lan_input.setFixedWidth(120)
        self.manual_lan_input.setVisible(False)

        ep_row.addLayout(wifi_col)
        ep_row.addWidget(_vsep())
        ep_row.addLayout(lan_col)
        ep_row.addWidget(_vsep())
        ep_row.addWidget(self.vpn_dot)
        ep_row.addWidget(self.vpn_lbl)
        ep_row.addWidget(self.vpn_flag_lbl)
        ep_row.addWidget(self.vpn_ip_lbl)
        ep_row.addWidget(self.vpn_cc_badge)
        ep_row.addStretch()
        ep_row.addWidget(self.manual_wifi_input)
        ep_row.addWidget(self.manual_lan_input)
        ep_row.addWidget(self.manual_gw_chk)
        hl.addLayout(ep_row)
        main.addWidget(header_box)

        # Collapsible DNS List Card
        self.dns_box = QGroupBox("Custom DNS Servers")
        dl = QVBoxLayout(self.dns_box)
        drow = QHBoxLayout()
        self.dns_name_in = QLineEdit()
        self.dns_name_in.setPlaceholderText("Name (e.g. Google DNS)")
        self.dns_ip_in = QLineEdit()
        self.dns_ip_in.setPlaceholderText("DNS IP (e.g. 8.8.8.8)")
        add_dns_btn = QPushButton("+ Add DNS")
        add_dns_btn.setObjectName("primary")
        add_dns_btn.clicked.connect(self.add_dns_clicked)
        drow.addWidget(self.dns_name_in)
        drow.addWidget(self.dns_ip_in)
        drow.addWidget(add_dns_btn)
        dl.addLayout(drow)
        self.dns_list_widget = QListWidget()
        self.dns_list_widget.setMaximumHeight(95)
        dl.addWidget(self.dns_list_widget)
        self.dns_box.setVisible(False)
        main.addWidget(self.dns_box)

        # Add Rule Card
        add_box = QGroupBox()
        al = QVBoxLayout(add_box)
        arow = QHBoxLayout()
        self.target_in = QLineEdit()
        self.target_in.setPlaceholderText("IP, CIDR, domain, or wildcard (e.g. 192.168.10.0/24, app.example.com, *.ir)")
        self.target_in.returnPressed.connect(self.add_rule_clicked)
        self.via_in = QComboBox()
        self.via_in.addItems(["Wi-Fi", "LAN"])
        self.dns_in = QComboBox()
        self.note_in = QLineEdit()
        self.note_in.setPlaceholderText("Note")
        self.note_in.setFixedWidth(120)
        add_btn = QPushButton("+ Add")
        add_btn.setObjectName("primary")
        add_btn.clicked.connect(self.add_rule_clicked)
        arow.addWidget(self.target_in, 1)
        arow.addWidget(self.via_in)
        arow.addWidget(self.dns_in)
        arow.addWidget(self.note_in)
        arow.addWidget(add_btn)
        al.addLayout(arow)

        qrow = QHBoxLayout()
        qrow.addWidget(QLabel("Quick add:"))
        for cidr, note in [("192.168.0.0/16", "Office / LAN"), ("10.0.0.0/8", "Private 10.x"), ("172.16.0.0/12", "Private 172.x")]:
            b = QPushButton(cidr)
            b.clicked.connect(lambda _, c=cidr, n=note: self._add_rule(c, n))
            qrow.addWidget(b)
        qrow.addStretch()
        al.addLayout(qrow)
        main.addWidget(add_box)

        # Rules Table
        self.rules_box = QGroupBox()
        rl = QVBoxLayout(self.rules_box)
        rules_hdr = QHBoxLayout()
        rules_hdr.setContentsMargins(2, 0, 2, 4)
        self.rules_title_lbl = QLabel("<b>Bypass Rules</b>")
        rules_hdr.addWidget(self.rules_title_lbl)
        rules_hdr.addStretch()
        new_folder_btn = QPushButton("+ Folder")
        new_folder_btn.setToolTip("Create a folder or right-click any rule to move it into a folder")
        new_folder_btn.clicked.connect(self.create_folder_prompt)
        rules_hdr.addWidget(new_folder_btn)
        rl.addLayout(rules_hdr)

        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(["On", "Target / Resolved", "VPN", "KS", "DNS", "hosts", "Route", "Status / Delete"])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(48)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(False)
        self.table.setSelectionMode(QTableWidget.NoSelection)
        self.table.setFocusPolicy(Qt.NoFocus)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_table_context_menu)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table.setColumnWidth(0, 42)
        self.table.setColumnWidth(2, 48)
        self.table.setColumnWidth(3, 44)
        self.table.setColumnWidth(4, 145)
        self.table.setColumnWidth(5, 50)
        self.table.setColumnWidth(6, 82)
        self.table.setColumnWidth(7, 224)
        rl.addWidget(self.table)
        main.addWidget(self.rules_box, 1)

        # Action Bar
        abar = QHBoxLayout()
        self.apply_btn = QPushButton("Apply Routes")
        self.apply_btn.setObjectName("primary")
        self.apply_btn.clicked.connect(self.apply_routes)
        self.auto_apply_chk = QCheckBox("Auto-Apply")
        self.auto_apply_chk.setChecked(self.auto_apply)
        self.auto_apply_chk.toggled.connect(self._on_auto_apply_toggled)
        rm_btn = QPushButton("Remove Rules")
        rm_btn.clicked.connect(self.remove_rules)
        reset_btn = QPushButton("Reset Static Routes")
        reset_btn.setObjectName("danger")
        reset_btn.clicked.connect(self.reset_static_routes)
        self.logs_btn = QPushButton("Traffic & Logs")
        self.logs_btn.clicked.connect(lambda: TrafficLogsDialog(self).exec())

        abar.addWidget(self.apply_btn)
        abar.addWidget(self.auto_apply_chk)
        abar.addWidget(rm_btn)
        abar.addWidget(reset_btn)
        abar.addStretch()
        abar.addWidget(self.logs_btn)
        main.addLayout(abar)

        # Collapsible Log Box
        self.log_box = QGroupBox("Activity Log")
        ll = QVBoxLayout(self.log_box)
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumHeight(110)
        ll.addWidget(self.log_view)
        self.log_box.setVisible(False)
        main.addWidget(self.log_box)

        # Footer Bar
        fbar = QHBoxLayout()
        fbar.addWidget(QLabel(f"v{__version__}  •"))
        self.update_btn = QPushButton("Check Update")
        self.update_btn.setObjectName("linkBlue")
        self.update_btn.setCursor(Qt.PointingHandCursor)
        self.update_btn.clicked.connect(lambda: self._on_update_clicked())
        fbar.addWidget(self.update_btn)
        fbar.addWidget(QLabel("•  Made by mohammadsml"))
        fbar.addStretch()
        repo_btn = QPushButton(f"github.com/{REPO_SLUG}")
        repo_btn.setObjectName("linkBlue")
        repo_btn.setCursor(Qt.PointingHandCursor)
        repo_btn.clicked.connect(lambda: webbrowser.open(f"https://github.com/{REPO_SLUG}"))
        fbar.addWidget(repo_btn)
        main.addLayout(fbar)

        self._refresh_profile_combo()
        self._refresh_dns_ui()
        self._refresh_rules_table()

    def _setup_tray(self) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(self.app_icon, self)
        self.tray.setToolTip(APP_NAME)
        self.tray_popover = TrayPopover(
            get_profile_name=lambda: next((p.name for p in self.profiles if p.id == self.active_profile_id), "Default"),
            get_routes_count=lambda: sum(1 for r in self.rules if r.is_enabled),
            on_open_main=self._show_window,
            on_open_leak_check=self.open_leak_check_dialog,
            on_refresh=self.refresh_network,
        )
        menu = QMenu()
        menu.addAction(f"Open {APP_NAME}", self._show_window)
        menu.addAction("IP & Speed Popover", self.tray_popover.show_near_cursor)
        menu.addAction("Leak Check & Lookup", self.open_leak_check_dialog)
        menu.addSeparator()
        menu.addAction("Apply Routes", self.apply_routes)
        menu.addAction("Remove Rules", self.remove_rules)
        menu.addAction("Refresh Status", self.refresh_network)
        menu.addSeparator()
        menu.addAction("Check for Updates...", lambda: self.check_updates(silent=False))
        menu.addSeparator()
        menu.addAction("Quit", QApplication.instance().quit)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.show()

    def _on_tray_activated(self, reason) -> None:
        if reason == QSystemTrayIcon.Trigger:
            if self.tray_popover.isVisible():
                self.tray_popover.hide()
            else:
                self.tray_popover.show_near_cursor()
        elif reason == QSystemTrayIcon.DoubleClick:
            self._show_window()

    def open_leak_check_dialog(self) -> None:
        LeakCheckDialog(self).exec()

    def _show_window(self) -> None:
        self.show()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, event) -> None:
        if hasattr(self, "tray") and self.tray.isVisible():
            event.ignore()
            self.hide()
        else:
            event.accept()

    # MARK: - Theme

    def _ensure_check_icon_url(self) -> str:
        from PySide6.QtGui import QPen
        path = self.store.dir / "check_white.png"
        if not path.exists():
            pm = QPixmap(16, 16)
            pm.fill(Qt.transparent)
            p = QPainter(pm)
            p.setRenderHint(QPainter.Antialiasing)
            pen = QPen(QColor("#FFFFFF"))
            pen.setWidthF(2.2)
            pen.setCapStyle(Qt.RoundCap)
            pen.setJoinStyle(Qt.RoundJoin)
            p.setPen(pen)
            p.drawLine(3, 8, 6, 11)
            p.drawLine(6, 11, 13, 4)
            p.end()
            pm.save(str(path), "PNG")
        return path.as_posix()

    def apply_theme(self) -> None:
        app = QApplication.instance()
        qss = LIGHT_QSS if self.theme_mode == "light" else DARK_QSS
        chk_url = self._ensure_check_icon_url()
        qss += f"\nQCheckBox::indicator:checked {{ image: url(\"{chk_url}\"); }}\n"
        app.setStyleSheet(qss)

    def cycle_theme(self) -> None:
        self.theme_mode = "light" if self.theme_mode == "dark" else "dark"
        self._save_settings()
        self.apply_theme()

    # MARK: - Profiles & Backup

    def _refresh_profile_combo(self) -> None:
        self.profile_combo.blockSignals(True)
        self.profile_combo.clear()
        for p in self.profiles:
            self.profile_combo.addItem(p.name, p.id)
            if p.id == self.active_profile_id:
                self.profile_combo.setCurrentIndex(self.profile_combo.count() - 1)
        self.profile_combo.blockSignals(False)

    def _on_profile_combo_changed(self, index: int) -> None:
        if index >= 0:
            pid = self.profile_combo.itemData(index)
            if pid and pid != self.active_profile_id:
                self.switch_profile(pid)

    def switch_profile(self, pid: str) -> None:
        target = next((p for p in self.profiles if p.id == pid), None)
        if not target:
            return
        self.save_active_profile()
        self.active_profile_id = target.id
        self.rules = target.rules
        self.dns_servers = target.dns_servers
        self.geo_rules = target.geo_rules
        self.store.save_profiles(
            RabbitBackup(version=1, exported_at=iso_now(), active_profile_id=self.active_profile_id, profiles=self.profiles)
        )
        self._refresh_profile_combo()
        self._refresh_dns_ui()
        self._refresh_rules_table()
        self.log(f'Switched profile to "{target.name}"')
        self.schedule_auto_apply()

    def create_profile(self, name: str, copy_current: bool) -> bool:
        if any(p.name.lower() == name.lower() for p in self.profiles):
            QMessageBox.warning(self, APP_NAME, f'Profile "{name}" already exists.')
            return False
        self.save_active_profile()
        prof = BypassProfile(
            name=name,
            rules=[RouteRule.from_dict(r.to_dict()) for r in self.rules] if copy_current else [],
            dns_servers=[DNSServer.from_dict(d.to_dict()) for d in self.dns_servers],
            geo_rules=[GeoBypassRule.from_dict(g.to_dict()) for g in self.geo_rules] if copy_current else [],
        )
        self.profiles.append(prof)
        self.active_profile_id = prof.id
        self.rules = prof.rules
        self.dns_servers = prof.dns_servers
        self.geo_rules = prof.geo_rules
        self.save_active_profile()
        self._refresh_profile_combo()
        self._refresh_dns_ui()
        self._refresh_rules_table()
        return True

    def duplicate_profile(self, pid: str) -> None:
        src = next((p for p in self.profiles if p.id == pid), None)
        if not src:
            return
        dup = BypassProfile(
            name=f"{src.name} Copy",
            rules=[RouteRule.from_dict(r.to_dict()) for r in src.rules],
            dns_servers=[DNSServer.from_dict(d.to_dict()) for d in src.dns_servers],
            geo_rules=[GeoBypassRule.from_dict(g.to_dict()) for g in src.geo_rules],
        )
        self.profiles.append(dup)
        self.save_active_profile()
        self._refresh_profile_combo()

    def delete_profile(self, pid: str) -> None:
        if len(self.profiles) <= 1:
            return
        self.profiles = [p for p in self.profiles if p.id != pid]
        if self.active_profile_id == pid:
            fb = self.profiles[0]
            self.active_profile_id = fb.id
            self.rules = fb.rules
            self.dns_servers = fb.dns_servers
            self.geo_rules = fb.geo_rules
        self.save_active_profile()
        self._refresh_profile_combo()
        self._refresh_dns_ui()
        self._refresh_rules_table()

    def export_backup(self) -> None:
        self.save_active_profile()
        path, _ = QFileDialog.getSaveFileName(self, "Export Settings", "rabbit-network-splitter-backup.json", "JSON (*.json)")
        if not path:
            return
        backup = RabbitBackup(version=1, exported_at=iso_now(), active_profile_id=self.active_profile_id, profiles=self.profiles)
        Path(path).write_text(json.dumps(backup.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
        self.log(f"Exported {len(self.profiles)} profile(s) to {Path(path).name}")

    def import_backup(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Import Settings", "", "JSON (*.json)")
        if not path:
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            backup = RabbitBackup.from_dict(data)
            if not backup.profiles:
                raise ValueError("No profiles found in backup file.")
            for inc in backup.profiles:
                existing = next((i for i, p in enumerate(self.profiles) if p.id == inc.id), None)
                if existing is not None:
                    self.profiles[existing] = inc
                else:
                    if any(p.name.lower() == inc.name.lower() for p in self.profiles):
                        inc.name = f"{inc.name} (Imported)"
                    self.profiles.append(inc)
            target = next((p for p in self.profiles if p.id == backup.active_profile_id), self.profiles[0])
            self.active_profile_id = target.id
            self.rules = target.rules
            self.dns_servers = target.dns_servers
            self.geo_rules = target.geo_rules
            self.save_active_profile()
            self._refresh_profile_combo()
            self._refresh_dns_ui()
            self._refresh_rules_table()
            self.log(f"Imported {len(backup.profiles)} profile(s) from {Path(path).name}")
        except Exception as exc:
            QMessageBox.warning(self, APP_NAME, f"Import failed: {exc}")

    # MARK: - Network & DNS

    def _toggle_manual_gw(self, checked: bool) -> None:
        self.manual_wifi_input.setVisible(checked)
        self.manual_lan_input.setVisible(checked)

    def active_gateway(self, via: str) -> str:
        if self.manual_gw_chk.isChecked():
            return (self.manual_lan_input.text() if via == "lan" else self.manual_wifi_input.text()).strip()
        ep = self.lan_endpoint if via == "lan" else self.wifi_endpoint
        return ep.gateway if ep else ""

    def refresh_network(self) -> None:
        if self._net_refreshing:
            return
        self._net_refreshing = True
        rules_snap = [
            (r.id, r.is_enabled, r.use_vpn, r.is_wildcard_domain, r.route_via, list(r.probe_ips))
            for r in self.rules
        ]

        def _worker() -> None:
            wifi, lan = net.detect_endpoints()
            count = net.count_static_routes()
            all_ips = sorted({ip for _, en, _, wc, _, ips in rules_snap if en and not wc for ip in ips})
            route_map = net.inspect_routes_batch(all_ips) if all_ips else {}
            meta_map = net.get_adapter_meta_map() if all_ips else {}
            status_map: dict[str, tuple[bool, str]] = {}

            for rid, enabled, use_vpn, is_wc, route_via, probe_ips in rules_snap:
                if not enabled:
                    status_map[rid] = (False, "Disabled")
                    continue
                if use_vpn:
                    status_map[rid] = (True, "Via VPN")
                    continue
                if is_wc:
                    status_map[rid] = (True, "NRPT DNS")
                    continue
                if not probe_ips:
                    status_map[rid] = (False, "Not resolved")
                    continue
                ep = lan if route_via == "lan" else wifi
                target_dev = ep.device.lower() if ep and ep.device else ""
                target_gw = ep.gateway if ep and ep.gateway else ""
                gw, dev = route_map.get(probe_ips[0], ("", ""))
                if not dev:
                    status_map[rid] = (False, "Not applied")
                elif net.is_vpn_interface(dev, meta_map):
                    status_map[rid] = (False, f"VPN ({dev})")
                elif (target_gw and gw == target_gw) or (target_dev and dev.lower() == target_dev):
                    label = "LAN" if route_via == "lan" else "Wi-Fi"
                    status_map[rid] = (True, f"{label} ({gw or dev})")
                else:
                    status_map[rid] = (False, f"Via {dev}")

            self._sig_net_done.emit(wifi, lan, count, status_map)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_network_refreshed(self, wifi: object, lan: object, static_count: int, status_map: object) -> None:
        self._net_refreshing = False
        self.wifi_endpoint = wifi  # type: ignore[assignment]
        self.lan_endpoint = lan  # type: ignore[assignment]
        self._static_route_count = int(static_count)
        if isinstance(status_map, dict):
            for r in self.rules:
                if r.id in status_map:
                    active, desc = status_map[r.id]
                    r.is_active = bool(active)
                    r.actual_route_desc = str(desc)
        if self.wifi_endpoint and self.wifi_endpoint.gateway:
            w_name = "Wi-Fi" if self.wifi_endpoint.device.lower() == "wi-fi" else f"Wi-Fi ({self.wifi_endpoint.device})"
            self.wifi_dot.setStyleSheet("color: #3FB950; font-size: 10px;")
            self.wifi_lbl.setText(f"<span style='color:#9A9AA2'>{w_name}:</span> <b>{self.wifi_endpoint.gateway}</b>")
        else:
            self.wifi_dot.setStyleSheet("color: #6E6E73; font-size: 10px;")
            self.wifi_lbl.setText("<span style='color:#9A9AA2'>Wi-Fi: Not detected</span>")

        if self.lan_endpoint and self.lan_endpoint.gateway:
            l_name = "LAN" if self.lan_endpoint.device.lower() in ("lan", "ethernet") else f"LAN ({self.lan_endpoint.device})"
            self.lan_dot.setStyleSheet("color: #3FB950; font-size: 10px;")
            self.lan_lbl.setText(f"<span style='color:#9A9AA2'>{l_name}:</span> <b>{self.lan_endpoint.gateway}</b>")
        else:
            self.lan_dot.setStyleSheet("color: #6E6E73; font-size: 10px;")
            self.lan_lbl.setText("<span style='color:#9A9AA2'>LAN: Not detected</span>")

        self._refresh_public_ip_async()

        # Auto-sync Wi-Fi/LAN DHCP DNS
        changed = False
        for uid, name, ip in [
            (AUTO_WIFI_DNS_ID, "Wi-Fi DNS (auto)", self.wifi_endpoint.dns_ip if self.wifi_endpoint else ""),
            (AUTO_LAN_DNS_ID, "LAN DNS (auto)", self.lan_endpoint.dns_ip if self.lan_endpoint else ""),
        ]:
            if not IPValidator.is_valid_ipv4(ip):
                continue
            existing = next((d for d in self.dns_servers if d.id == uid), None)
            if existing:
                if existing.ip != ip:
                    existing.ip = ip
                    changed = True
            else:
                self.dns_servers.insert(0, DNSServer(id=uid, name=name, ip=ip, is_auto=True))
                changed = True
        if changed:
            self.save_active_profile()

        nopass = net.has_passwordless_mode()
        self.nopass_btn.setText("Admin ✓" if nopass else "Admin")
        self.nopass_btn.setObjectName("adminOk" if nopass else "")
        self.nopass_btn.style().unpolish(self.nopass_btn)
        self.nopass_btn.style().polish(self.nopass_btn)
        self._refresh_dns_ui()
        self._refresh_rules_table()

    def _refresh_public_ip_async(self) -> None:
        if self._pub_ip_refreshing:
            return
        self._pub_ip_refreshing = True
        wifi_dev = self.wifi_endpoint.device if self.wifi_endpoint and self.wifi_endpoint.gateway else ""
        lan_dev = self.lan_endpoint.device if self.lan_endpoint and self.lan_endpoint.gateway else ""

        def _worker() -> None:
            try:
                exit_info = detect_internet_exit()
                identity = fetch_public_identity(timeout=6)
                wifi_id = fetch_interface_public_identity(wifi_dev, timeout=4) if wifi_dev else None
                lan_id = fetch_interface_public_identity(lan_dev, timeout=4) if lan_dev else None
            except Exception:
                exit_info = None
                identity = None
                wifi_id = None
                lan_id = None
            self._sig_pub_ip_done.emit(exit_info, identity, wifi_id, lan_id)

        threading.Thread(target=_worker, daemon=True).start()

    def _apply_ep_pub_row(self, row: QWidget, flag_lbl: QLabel, ip_lbl: QLabel, cc_badge: QLabel, identity: object) -> None:
        if identity and getattr(identity, "ip", ""):
            ip = str(getattr(identity, "ip", ""))
            cc = str(getattr(identity, "country_code", "") or "").upper()
            ip_lbl.setText(ip)
            if cc:
                flag_lbl.setPixmap(flag_icon(cc).pixmap(16, 11))
                flag_lbl.setVisible(True)
                cc_badge.setText(cc)
                cc_badge.setVisible(True)
            else:
                flag_lbl.setVisible(False)
                cc_badge.setVisible(False)
            row.setVisible(True)
        else:
            row.setVisible(False)

    def _on_public_ip_refreshed(self, exit_info: object, identity: object, wifi_id: object, lan_id: object) -> None:
        self._pub_ip_refreshing = False
        self._apply_ep_pub_row(self.wifi_pub_row, self.wifi_flag_lbl, self.wifi_pub_ip_lbl, self.wifi_cc_badge, wifi_id)
        self._apply_ep_pub_row(self.lan_pub_row, self.lan_flag_lbl, self.lan_pub_ip_lbl, self.lan_cc_badge, lan_id)
        dev = ""
        is_vpn = False
        if isinstance(exit_info, tuple) and len(exit_info) >= 3:
            _, dev, is_vpn = exit_info[0], str(exit_info[1] or ""), bool(exit_info[2])

        self.vpn_dot.setVisible(True)
        if is_vpn:
            self.vpn_dot.setText("🔒")
            self.vpn_lbl.setText(f"<span style='color:#9A9AA2'>VPN ({dev}):</span>")
        else:
            self.vpn_dot.setText("🌐")
            label = f"Public ({dev}):" if dev else "Public:"
            self.vpn_lbl.setText(f"<span style='color:#9A9AA2'>{label}</span>")

        if identity and getattr(identity, "ip", ""):
            cc = str(getattr(identity, "country_code", "") or "").upper()
            ip = str(getattr(identity, "ip", ""))
            if cc:
                self.vpn_flag_lbl.setPixmap(flag_icon(cc).pixmap(18, 12))
                self.vpn_flag_lbl.setVisible(True)
                self.vpn_cc_badge.setText(cc)
                if is_vpn:
                    self.vpn_cc_badge.setStyleSheet(
                        "background-color: rgba(46,160,67,0.22); color: #3FB950; border-radius: 5px; padding: 1px 6px; font-size: 10px; font-weight: 700;"
                    )
                else:
                    self.vpn_cc_badge.setStyleSheet(
                        "background-color: rgba(128,128,128,0.22); color: #B8B8BE; border-radius: 5px; padding: 1px 6px; font-size: 10px; font-weight: 700;"
                    )
                self.vpn_cc_badge.setVisible(True)
            else:
                self.vpn_flag_lbl.setVisible(False)
                self.vpn_cc_badge.setVisible(False)
            self.vpn_ip_lbl.setText(ip)
        else:
            self.vpn_flag_lbl.setVisible(False)
            self.vpn_cc_badge.setVisible(False)
            self.vpn_ip_lbl.setText("Unavailable")

    def _refresh_dns_ui(self) -> None:
        self.dns_toggle_btn.setText(f"DNS List ({len(self.dns_servers)})")
        self.dns_list_widget.clear()
        for d in self.dns_servers:
            tag = " [auto]" if d.is_auto else ""
            self.dns_list_widget.addItem(f"{d.name} ({d.ip}){tag}")
        self.dns_in.clear()
        self.dns_in.addItem("System DNS", None)
        for d in self.dns_servers:
            self.dns_in.addItem(d.name, d.id)

    def add_dns_clicked(self) -> None:
        name = self.dns_name_in.text().strip()
        ip = self.dns_ip_in.text().strip()
        if not name or not IPValidator.is_valid_ipv4(ip):
            QMessageBox.warning(self, APP_NAME, "Enter a valid DNS name and IPv4 address.")
            return
        if any(d.ip == ip for d in self.dns_servers):
            return
        self.dns_servers.append(DNSServer(name=name, ip=ip))
        self.dns_name_in.clear()
        self.dns_ip_in.clear()
        self.save_active_profile()
        self._refresh_dns_ui()

    # MARK: - Rules Table

    def add_rule_clicked(self) -> None:
        self._add_rule(self.target_in.text(), self.note_in.text())
        self.target_in.clear()
        self.note_in.clear()

    def _add_rule(self, raw: str, note: str = "") -> None:
        classified = IPValidator.classify(raw)
        if not classified:
            QMessageBox.warning(self, APP_NAME, "Invalid IP, CIDR, domain, or wildcard (e.g. 192.168.10.0/24, app.example.com, *.ir).")
            return
        kind, value = classified
        if any(r.target == value for r in self.rules):
            return
        via = "lan" if self.via_in.currentText() == "LAN" else "wifi"
        dns_id = self.dns_in.currentData() if kind in ("domain", "wildcard") else None
        rule = RouteRule(target=value, note=note.strip(), route_via=via, dns_server_id=dns_id, sync_hosts=kind in ("domain", "wildcard"))
        self.rules.append(rule)
        self.save_active_profile()
        self._refresh_rules_table()
        if kind == "domain":
            dns = next((d for d in self.dns_servers if d.id == dns_id), None)
            dns_ip = dns.ip if dns else None
            rule_id = rule.id

            def _resolve_bg() -> None:
                ips = net.resolve_ipv4(value, dns_ip)
                self._sig_rule_resolved.emit(rule_id, ips)

            threading.Thread(target=_resolve_bg, daemon=True).start()
        else:
            self.schedule_auto_apply()

    def _on_rule_resolved(self, rule_id: str, ips: list) -> None:
        for r in self.rules:
            if r.id == rule_id:
                r.resolved_ips = list(ips)
                break
        self.save_active_profile()
        self._refresh_rules_table()
        self.schedule_auto_apply()

    def import_app_rule(self, app_name: str, exe_path: str, ips: list[str], via: str) -> None:
        existing = next((r for r in self.rules if r.is_app_rule and r.target.lower() == app_name.lower()), None)
        if existing:
            existing.resolved_ips = sorted(set(existing.resolved_ips) | set(ips))
            existing.app_exe_path = exe_path or existing.app_exe_path
            existing.route_via = via
            self._dirty_rule_ids.add(existing.id)
            self.log(f"Updated App Rule for {app_name} ({len(existing.resolved_ips)} IP(s))")
        else:
            rule = RouteRule(
                target=app_name,
                note="App Rule",
                route_via=via,
                sync_hosts=False,
                is_app_rule=True,
                app_exe_path=exe_path,
                resolved_ips=sorted(set(ips)),
            )
            self.rules.append(rule)
            self._dirty_rule_ids.add(rule.id)
            self.log(f"Added App Rule for {app_name} ({len(ips)} active IP(s)) via {via.upper()}")
        self.save_active_profile()
        self._refresh_rules_table()
        self.schedule_auto_apply()

    def import_scanned_ips(self, ips: list[str], app_name: str, via: str) -> None:
        added = 0
        for ip in ips:
            if not any(r.target == ip for r in self.rules):
                rule = RouteRule(target=ip, note=app_name, route_via=via, sync_hosts=False, folder=app_name)
                self.rules.append(rule)
                self._dirty_rule_ids.add(rule.id)
                added += 1
        if added:
            self.save_active_profile()
            self._refresh_rules_table()
            self.log(f"Imported {added} IP(s) from {app_name} into folder '{app_name}' via {via.upper()}")

    def _existing_folders(self) -> list[str]:
        seen: list[str] = []
        for r in self.rules:
            f = (r.folder or "").strip()
            if f and f not in seen:
                seen.append(f)
        return sorted(seen, key=str.lower)

    def create_folder_prompt(self, rule: Optional[RouteRule] = None) -> None:
        name, ok = QInputDialog.getText(self, "New Folder", "Folder name (e.g. Work, Games, Telegram):")
        if not ok or not name.strip():
            return
        folder = name.strip()
        if rule is not None:
            self._move_rule_to_folder(rule, folder)
        elif self.rules:
            # Offer quick tip or assign to last unfoldered rule
            self.log(f"Created folder '{folder}'. Right-click any rule to move it into '{folder}'.")
            self._collapsed_folders.discard(folder)
            QMessageBox.information(
                self,
                APP_NAME,
                f"Folder '{folder}' ready.\nRight-click any rule in the table → Move to Folder to organize rules.",
            )

    def _move_rule_to_folder(self, rule: RouteRule, folder: str) -> None:
        rule.folder = folder.strip()
        self.save_active_profile()
        self._refresh_rules_table()

    def _toggle_folder(self, folder: str) -> None:
        if folder in self._collapsed_folders:
            self._collapsed_folders.discard(folder)
        else:
            self._collapsed_folders.add(folder)
        self._refresh_rules_table()

    def _on_table_context_menu(self, pos) -> None:
        row = self.table.rowAt(pos.y())
        if row < 0 or row >= len(self._table_row_rules):
            return
        rule = self._table_row_rules[row]
        if rule is None:
            return
        menu = QMenu(self)
        move_menu = menu.addMenu("Move to Folder")
        existing = self._existing_folders()
        for f in existing:
            act = move_menu.addAction(f"📁  {f}")
            act.triggered.connect(lambda _, r=rule, fn=f: self._move_rule_to_folder(r, fn))
        if existing:
            move_menu.addSeparator()
        new_act = move_menu.addAction("+ New Folder…")
        new_act.triggered.connect(lambda _, r=rule: self.create_folder_prompt(r))
        if rule.folder:
            rm_folder_act = menu.addAction("Remove from Folder")
            rm_folder_act.triggered.connect(lambda _, r=rule: self._move_rule_to_folder(r, ""))
        menu.addSeparator()
        del_act = menu.addAction("Delete Rule")
        del_act.triggered.connect(lambda _, r=rule: self._delete_rule(r))
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _move_rule_id_to_folder(self, rule_id: str, folder: str) -> None:
        for r in self.rules:
            if r.id == rule_id:
                if r.folder != folder.strip():
                    self._move_rule_to_folder(r, folder)
                return

    def _refresh_rules_table(self) -> None:
        # Build display entries: collapsible folder groups FIRST, then ungrouped rules
        ungrouped = [r for r in self.rules if not (r.folder or "").strip()]
        folder_map: dict[str, list[RouteRule]] = {}
        for r in self.rules:
            fn = (r.folder or "").strip()
            if fn:
                folder_map.setdefault(fn, []).append(r)

        display_rows: list[tuple[str, object]] = []
        for fn in sorted(folder_map.keys(), key=str.lower):
            display_rows.append(("folder", (fn, folder_map[fn])))
            if fn not in self._collapsed_folders:
                for r in folder_map[fn]:
                    display_rows.append(("rule", r))
        for r in ungrouped:
            display_rows.append(("rule", r))

        self.table.clearSpans()
        self.table.clearContents()
        self.table.setRowCount(0)
        self.table.setRowCount(len(display_rows))
        self._table_row_rules = []

        for i, (kind, payload) in enumerate(display_rows):
            if kind == "folder":
                fn, members = payload  # type: ignore[misc]
                self._table_row_rules.append(None)
                collapsed = fn in self._collapsed_folders
                arrow = "▶" if collapsed else "▼"
                hdr_btn = _DropFolderButton(
                    f"  {arrow}  📁  {fn}   ({len(members)} rule{'s' if len(members) != 1 else ''})",
                    folder_name=fn,
                    on_drop=self._move_rule_id_to_folder,
                    on_click=lambda _, f=fn: self._toggle_folder(f),
                )
                self.table.setSpan(i, 0, 1, 8)
                self.table.setCellWidget(i, 0, hdr_btn)
                self.table.setRowHeight(i, 36)
                continue

            r: RouteRule = payload  # type: ignore[assignment]
            self._table_row_rules.append(r)

            # 0: Enabled
            on_chk = QCheckBox()
            on_chk.setChecked(r.is_enabled)
            on_chk.toggled.connect(lambda v, rule=r: self._on_rule_changed(rule, "enabled", v))
            self.table.setCellWidget(i, 0, self._center(on_chk))

            # 1: Target + drag handle + info (with real icon for App Rules!)
            sub = ""
            if r.is_app_rule:
                sub = f"App Rule • {len(r.resolved_ips)} active IP(s)"
            elif r.is_wildcard_domain:
                sub = f"Wildcard DNS • NRPT (.{r.wildcard_suffix}) (DNS only)"
            elif r.is_domain:
                sub = "→ " + (", ".join(r.resolved_ips) if r.resolved_ips else "DNS not resolved")
            if r.note and not r.is_app_rule:
                sub = f"{sub}  [{r.note}]" if sub else r.note

            t_box = _DropRuleTarget(on_drop_to_folder=lambda rid, target_folder=r.folder: self._move_rule_id_to_folder(rid, target_folder))
            if r.folder:
                t_box.setObjectName("folderChild")
                t_box.setStyleSheet("#folderChild { background-color: rgba(153,76,41,0.06); border-left: 2px solid rgba(153,76,41,0.55); }")
            tl = QHBoxLayout(t_box)
            tl.setContentsMargins(4 if not r.folder else 22, 1 if r.folder else 2, 6, 1 if r.folder else 2)
            tl.setSpacing(6)
            if r.folder:
                tree_lbl = QLabel("└")
                tree_lbl.setStyleSheet("color: rgba(153,76,41,0.65); font-size: 11px; background: transparent;")
                tl.addWidget(tree_lbl)
            tl.addWidget(_RuleDragHandle(r.id))
            if r.is_app_rule:
                ic = exe_icon(r.app_exe_path)
                if not ic.isNull():
                    ic_lbl = QLabel()
                    ic_size = 17 if r.folder else 20
                    ic_lbl.setPixmap(ic.pixmap(ic_size, ic_size))
                    ic_lbl.setStyleSheet("background: transparent;")
                    tl.addWidget(ic_lbl)
            f_size = "9.5px" if r.folder else "10px"
            lbl = QLabel(f"<b>{r.target}</b><br><span style='color:#9A9AA2;font-size:{f_size}'>{sub}</span>" if sub else f"<b>{r.target}</b>")
            lbl.setStyleSheet("background: transparent;")
            lbl.setToolTip(r.app_exe_path if r.is_app_rule else sub or r.target)
            tl.addWidget(lbl, 1)
            self.table.setCellWidget(i, 1, t_box)

            # 2: VPN toggle
            vpn_chk = QCheckBox()
            vpn_chk.setChecked(r.use_vpn)
            vpn_chk.toggled.connect(lambda v, rule=r: self._on_rule_changed(rule, "vpn", v))
            self.table.setCellWidget(i, 2, self._center(vpn_chk))

            # 3: Per-route Kill Switch (KS) toggle
            ks_chk = QCheckBox()
            ks_chk.setChecked(r.kill_switch and r.use_vpn)
            ks_chk.setEnabled(r.use_vpn and not r.is_wildcard_domain)
            ks_chk.setToolTip("Per-route Kill Switch: block direct Wi-Fi/LAN traffic ONLY to this rule's IP(s)")
            ks_chk.toggled.connect(lambda v, rule=r: self._on_rule_changed(rule, "ks", v))
            self.table.setCellWidget(i, 3, self._center(ks_chk))

            # 4: DNS selector
            dns_combo = QComboBox()
            dns_combo.addItem("System", None)
            for d in self.dns_servers:
                dns_combo.addItem(d.name, d.id)
                if d.id == r.dns_server_id:
                    dns_combo.setCurrentIndex(dns_combo.count() - 1)
            dns_combo.setEnabled((r.is_domain or r.is_wildcard_domain) and not r.use_vpn)
            dns_combo.currentIndexChanged.connect(lambda _, rule=r, cb=dns_combo: self._on_rule_changed(rule, "dns", cb.currentData()))
            self.table.setCellWidget(i, 4, dns_combo)

            # 5: hosts checkbox
            h_chk = QCheckBox()
            h_chk.setChecked(r.sync_hosts)
            h_chk.setEnabled(r.is_domain and not r.use_vpn)
            h_chk.toggled.connect(lambda v, rule=r: self._on_rule_changed(rule, "hosts", v))
            self.table.setCellWidget(i, 5, self._center(h_chk))

            # 6: Route selector
            via_combo = QComboBox()
            via_combo.addItems(["Wi-Fi", "LAN"])
            via_combo.setCurrentIndex(1 if r.route_via == "lan" else 0)
            via_combo.setEnabled(not r.is_wildcard_domain and not r.use_vpn)
            via_combo.currentIndexChanged.connect(lambda idx, rule=r: self._on_rule_changed(rule, "via", "lan" if idx == 1 else "wifi"))
            self.table.setCellWidget(i, 6, via_combo)

            # 7: Status + Delete
            box = QWidget()
            box.setStyleSheet("background: transparent;")
            bl = QHBoxLayout(box)
            bl.setContentsMargins(6, 2, 6, 2)
            bl.setSpacing(6)
            status_text = ("Via VPN • KS" if (r.use_vpn and r.kill_switch) else ("Via VPN" if r.use_vpn else (r.actual_route_desc or "Not applied")))
            st_lbl = QLabel(status_text)
            st_lbl.setToolTip(status_text)
            st_color = "#FF7B72" if (r.use_vpn and r.kill_switch) else ("#58A6FF" if r.use_vpn else ("#3FB950" if r.is_active else "#D29922"))
            st_lbl.setStyleSheet(f"color: {st_color}; font-weight: 600; background: transparent;")
            del_btn = QPushButton("×")
            del_btn.setObjectName("rowDel")
            del_btn.setFixedSize(26, 26)
            del_btn.setCursor(Qt.PointingHandCursor)
            del_btn.setToolTip("Delete rule")
            del_btn.clicked.connect(lambda _, rule=r: self._delete_rule(rule))
            bl.addWidget(st_lbl, 1)
            bl.addWidget(del_btn)
            self.table.setCellWidget(i, 7, box)
            self.table.setRowHeight(i, 40 if r.folder else 48)

        enabled_count = sum(1 for r in self.rules if r.is_enabled)
        self.rules_title_lbl.setText(
            f"<b>Bypass Rules</b> <span style='color:#9A9AA2'>({enabled_count} enabled)  •  Static routes on Windows: {self._static_route_count}</span>"
        )

    def _center(self, w: QWidget) -> QWidget:
        box = QWidget()
        box.setStyleSheet("background: transparent;")
        l = QHBoxLayout(box)
        l.setContentsMargins(0, 0, 0, 0)
        l.setAlignment(Qt.AlignCenter)
        l.addWidget(w)
        return box

    def _on_rule_changed(self, rule: RouteRule, field_name: str, value) -> None:
        if field_name == "enabled":
            rule.is_enabled = bool(value)
        elif field_name == "vpn":
            rule.use_vpn = bool(value)
            if not rule.use_vpn:
                rule.kill_switch = False
        elif field_name == "ks":
            rule.kill_switch = bool(value)
        elif field_name == "dns":
            rule.dns_server_id = value
            if rule.is_domain:
                dns = next((d for d in self.dns_servers if d.id == value), None)
                dns_ip = dns.ip if dns else None
                rule_id = rule.id
                target = rule.target

                def _resolve_bg() -> None:
                    ips = net.resolve_ipv4(target, dns_ip)
                    self._sig_rule_resolved.emit(rule_id, ips)

                threading.Thread(target=_resolve_bg, daemon=True).start()
        elif field_name == "hosts":
            rule.sync_hosts = bool(value)
        elif field_name == "via":
            rule.route_via = str(value)
        self._dirty_rule_ids.add(rule.id)
        self.save_active_profile()
        self._refresh_rules_table()
        self.schedule_auto_apply()

    def _delete_rule(self, rule: RouteRule) -> None:
        self.rules = [r for r in self.rules if r.id != rule.id]
        self.save_active_profile()
        self._refresh_rules_table()

    # MARK: - Apply / Remove / Reset / GeoIP

    def _on_auto_apply_toggled(self, checked: bool) -> None:
        self.auto_apply = checked
        self._save_settings()
        if checked and not net.has_passwordless_mode():
            self.log("Tip: Run as Administrator so routes, hosts & NRPT rules apply silently.")

    def schedule_auto_apply(self) -> None:
        if self.auto_apply and net.has_passwordless_mode():
            self._auto_timer.start()

    def enable_passwordless(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.nopass_btn.setEnabled(False)
        self.nopass_btn.setText("Setting up…")

        def _worker() -> None:
            ok, msg = net.install_passwordless_mode()
            self._sig_nopass_done.emit(ok, msg)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_nopass_done(self, ok: bool, msg: str) -> None:
        self._busy = False
        self.nopass_btn.setEnabled(True)
        self.log(msg)
        is_adm = net.has_passwordless_mode()
        self.nopass_btn.setText("Admin ✓" if is_adm else "Admin")
        self.nopass_btn.setObjectName("adminOk" if is_adm else "")
        self.nopass_btn.style().unpolish(self.nopass_btn)
        self.nopass_btn.style().polish(self.nopass_btn)
        if ok and "relaunching as administrator" in msg.lower():
            QTimer.singleShot(300, QApplication.instance().quit)
        elif not ok:
            QMessageBox.warning(self, APP_NAME, msg)

    def apply_routes(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.apply_btn.setEnabled(False)
        self.apply_btn.setText("Applying…")

        # Snapshot inputs on the UI thread
        dirty_snapshot = set(self._dirty_rule_ids)
        last_hosts_sig = self._last_hosts_sig
        last_ks_sig = self._last_ks_sig
        wifi_dev_ks = self.wifi_endpoint.device if self.wifi_endpoint else ""
        lan_dev_ks = self.lan_endpoint.device if self.lan_endpoint else ""
        rules_snapshot = [
            (
                r.id,
                r.target,
                r.is_enabled,
                r.is_domain,
                r.is_wildcard_domain,
                r.wildcard_suffix,
                r.use_vpn,
                r.kill_switch,
                r.sync_hosts,
                list(r.resolved_ips),
                r.route_via,
                next((d.ip for d in self.dns_servers if d.id == r.dns_server_id), None),
                self.active_gateway(r.route_via),
                (self.lan_endpoint.device if r.route_via == "lan" and self.lan_endpoint else (self.wifi_endpoint.device if r.route_via == "wifi" and self.wifi_endpoint else "")),
                r.is_active,
                r.is_app_rule,
            )
            for r in self.rules
        ]

        def _worker() -> None:
            route_lines: list[str] = []
            hosts_entries: list[str] = []
            resolvers: list[tuple[str, str]] = []
            ks_targets: list[str] = []
            resolved_updates: list[tuple[str, list[str]]] = []
            logs: list[str] = []
            route_ok = True
            hosts_ok = True
            ks_ok = True

            for (rid, target, enabled, is_domain, is_wc, wc_suffix, use_vpn, kill_switch, sync_hosts, resolved_ips, _via, dns_ip, gw, dev, is_active, is_app_rule) in rules_snapshot:
                if not enabled:
                    continue
                is_dirty = rid in dirty_snapshot
                if is_app_rule:
                    live_ips = net.resolve_app_ips(target)
                    merged = sorted(set(resolved_ips) | set(live_ips))
                    if merged != resolved_ips:
                        resolved_ips = merged
                        resolved_updates.append((rid, merged))
                        is_dirty = True
                elif is_domain and not use_vpn:
                    # Only re-resolve if we don't already have cached IPs (changing DNS re-resolves in background)
                    if not resolved_ips:
                        ips = net.resolve_ipv4(target, dns_ip)
                        if ips:
                            resolved_ips = ips
                            resolved_updates.append((rid, ips))
                            is_dirty = True
                    if sync_hosts and resolved_ips:
                        hosts_entries.append(f"{resolved_ips[0]} {target}")
                    if sync_hosts and dns_ip:
                        resolvers.append((target, dns_ip))
                elif is_domain and use_vpn and kill_switch and not resolved_ips:
                    ips = net.resolve_ipv4(target, dns_ip)
                    if ips:
                        resolved_ips = ips
                        resolved_updates.append((rid, ips))
                        is_dirty = True
                elif is_wc and not use_vpn:
                    if dns_ip and wc_suffix:
                        resolvers.append((wc_suffix, dns_ip))

                if is_wc:
                    continue
                targets = resolved_ips if (is_domain or is_app_rule) else [target]
                if use_vpn and kill_switch:
                    for t in targets:
                        if IPValidator.is_valid_target(t):
                            ks_targets.append(t)
                # Skip route.exe calls for unchanged, already-active rules
                if not is_dirty and is_active:
                    continue
                for t in targets:
                    if not IPValidator.is_valid_target(t):
                        continue
                    if use_vpn:
                        route_lines.append(f"route del {t}")
                    elif IPValidator.is_valid_ipv4(gw):
                        dev_part = f" dev {dev}" if dev else ""
                        route_lines.append(f"route replace {t} via {gw}{dev_part}")

            if route_lines:
                route_ok, out = net.execute_route_batch(route_lines)
                logs.append(f"Applied {len(route_lines)} changed route(s)." if route_ok else f"Route error: {out}")

            new_hosts_sig = (tuple(hosts_entries), tuple(resolvers))
            if (hosts_entries or resolvers) and new_hosts_sig != last_hosts_sig:
                hosts_ok, out = net.sync_hosts_and_dns(hosts_entries, resolvers)
                logs.append(out if hosts_ok else f"DNS sync error: {out}")

            new_ks_sig = (tuple(sorted(set(ks_targets))), wifi_dev_ks, lan_dev_ks)
            if new_ks_sig != last_ks_sig and (ks_targets or last_ks_sig is not None or net.is_kill_switch_active()):
                ks_ok, out = net.sync_per_rule_kill_switch(ks_targets, wifi_dev=wifi_dev_ks, lan_dev=lan_dev_ks)
                logs.append(out if ks_ok else f"Kill Switch error: {out}")

            if not logs:
                logs.append("All active rules are already up to date.")

            if route_ok and hosts_ok and ks_ok:
                self._dirty_rule_ids.difference_update(dirty_snapshot)
                self._last_hosts_sig = new_hosts_sig
                self._last_ks_sig = new_ks_sig
            self._sig_apply_done.emit([resolved_updates, logs])

        threading.Thread(target=_worker, daemon=True).start()

    def _on_apply_done(self, payload: list) -> None:
        resolved_updates, logs = payload
        updates_map = dict(resolved_updates)
        for r in self.rules:
            if r.id in updates_map:
                r.resolved_ips = updates_map[r.id]
        for line in logs:
            self.log(line)
        self.save_active_profile()
        self._busy = False
        self.apply_btn.setEnabled(True)
        self.apply_btn.setText("Apply Routes")
        self._refresh_rules_table()
        self.refresh_network()
        if any("administrator privileges required" in line.lower() for line in logs):
            ans = QMessageBox.warning(
                self,
                APP_NAME,
                "Administrator privileges are required to update Windows routes, hosts, and NRPT DNS rules.\n\nRelaunch as Administrator now?",
                QMessageBox.Yes | QMessageBox.No,
            )
            if ans == QMessageBox.Yes:
                self.enable_passwordless()

    def remove_rules(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.apply_btn.setEnabled(False)
        lines: list[str] = []
        for r in self.rules:
            if r.is_wildcard_domain:
                continue
            for t in (r.resolved_ips if (r.is_domain or r.is_app_rule) else [r.target]):
                if IPValidator.is_valid_target(t):
                    lines.append(f"route del {t}")

        def _worker() -> None:
            logs: list[str] = []
            if lines:
                ok, out = net.execute_route_batch(lines)
                logs.append("Removed rule routes." if ok else f"Route removal error: {out}")
            ok_h, out_h = net.sync_hosts_and_dns([], [])
            logs.append("Removed WiFiBypass Windows hosts & NRPT entries." if ok_h else f"Hosts/NRPT cleanup error: {out_h}")
            ok_k, out_k = net.sync_per_rule_kill_switch([])
            logs.append(out_k if ok_k else f"Kill Switch cleanup error: {out_k}")
            self._last_hosts_sig = None
            self._last_ks_sig = None
            self._sig_apply_done.emit([[], logs])

        threading.Thread(target=_worker, daemon=True).start()

    def reset_static_routes(self) -> None:
        if self._busy:
            return
        if QMessageBox.question(self, APP_NAME, "Remove all static routes added on this system?") != QMessageBox.Yes:
            return
        self._busy = True
        self.apply_btn.setEnabled(False)

        def _worker() -> None:
            logs: list[str] = []
            prefixes = net.list_static_routes()
            if prefixes:
                lines = [f"route del {p}" for p in prefixes]
                ok, out = net.execute_route_batch(lines)
                logs.append(f"Reset {len(lines)} static route(s)." if ok else f"Reset error: {out}")
            else:
                logs.append("No static routes found to reset.")
            ok_k, out_k = net.sync_per_rule_kill_switch([])
            if not ok_k:
                logs.append(f"Kill Switch cleanup error: {out_k}")
            self._last_hosts_sig = None
            self._last_ks_sig = None
            self._sig_apply_done.emit([[], logs])

        threading.Thread(target=_worker, daemon=True).start()

    def apply_geo_routes(self) -> None:
        if self._busy:
            return
        lines: list[str] = []
        for g in self.geo_rules:
            if not g.is_enabled:
                continue
            gw = self.active_gateway(g.route_via)
            if not IPValidator.is_valid_ipv4(gw):
                continue
            ep = self.lan_endpoint if g.route_via == "lan" else self.wifi_endpoint
            dev_part = f" dev {ep.device}" if ep else ""
            for cidr in self.geoip.load_cached(g.country_code):
                lines.append(f"route replace {cidr} via {gw}{dev_part}")
            g.is_active = True
        self.save_active_profile()
        if not lines:
            self.log("No GeoIP routes to apply (check gateway and cached zones).")
            self._refresh_rules_table()
            return
        self._busy = True
        self.apply_btn.setEnabled(False)

        def _worker() -> None:
            ok, out = net.execute_route_batch(lines)
            msg = f"Applied {len(lines)} GeoIP CIDR route(s)." if ok else f"GeoIP error: {out}"
            self._sig_apply_done.emit([[], [msg]])

        threading.Thread(target=_worker, daemon=True).start()

    def remove_geo_routes(self) -> None:
        if self._busy:
            return
        lines: list[str] = []
        for g in self.geo_rules:
            for cidr in self.geoip.load_cached(g.country_code):
                lines.append(f"route del {cidr}")
            g.is_active = False
        self.save_active_profile()
        if not lines:
            self._refresh_rules_table()
            return
        self._busy = True
        self.apply_btn.setEnabled(False)

        def _worker() -> None:
            ok, out = net.execute_route_batch(lines)
            msg = f"Removed {len(lines)} GeoIP CIDR route(s)." if ok else f"GeoIP removal error: {out}"
            self._sig_apply_done.emit([[], [msg]])

        threading.Thread(target=_worker, daemon=True).start()

    # MARK: - Dialogs & Updates

    def open_profiles_dialog(self) -> None:
        ProfilesDialog(self).exec()

    def open_geoip_dialog(self) -> None:
        GeoIPDialog(self).exec()

    def open_scan_dialog(self) -> None:
        ScanAppsDialog(self).exec()

    def check_updates(self, silent: bool = False) -> None:
        def _worker() -> None:
            try:
                info = net.check_latest_release()
                self._sig_update_done.emit(info, "", silent)
            except Exception as exc:
                self._sig_update_done.emit(None, str(exc), silent)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_update_done(self, info: object, error: str, silent: bool) -> None:
        if error:
            if not silent:
                QMessageBox.warning(self, APP_NAME, f"Could not check updates: {error}")
            return
        if not info or not isinstance(info, dict):
            return
        self.update_info = info
        if info["is_newer"]:
            self.update_btn.setText(f"Update {info['tag']}")
            self.update_btn.setObjectName("linkGreen")
            self.update_btn.style().unpolish(self.update_btn)
            self.update_btn.style().polish(self.update_btn)
            if not silent:
                QMessageBox.information(self, f"Update Available: {info['tag']}", f"A newer release ({info['tag']}) is available on GitHub.")
        elif not silent:
            QMessageBox.information(self, APP_NAME, f"You're up to date (v{__version__}).")

    def _on_update_clicked(self) -> None:
        if self.update_info and self.update_info.get("is_newer"):
            webbrowser.open(self.update_info["url"])
        else:
            self.check_updates(silent=False)


_SINGLE_INSTANCE_KEY = "RabbitNetworkSplitter-SingleInstance-Win"


def main() -> int:
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("com.mohammadsml.rabbitnetworksplitter")
        except Exception:
            pass
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    icon_path = find_icon_path()
    if icon_path:
        app.setWindowIcon(QIcon(str(icon_path)))
    app.setQuitOnLastWindowClosed(False)

    # Single-instance check: if another copy is running, focus it and exit cleanly
    probe = QLocalSocket()
    probe.connectToServer(_SINGLE_INSTANCE_KEY)
    if probe.waitForConnected(250):
        probe.write(b"SHOW")
        probe.waitForBytesWritten(250)
        probe.disconnectFromServer()
        return 0

    QLocalServer.removeServer(_SINGLE_INSTANCE_KEY)
    server = QLocalServer(app)
    server.listen(_SINGLE_INSTANCE_KEY)

    bg = "--background" in sys.argv
    win = MainWindow(start_in_background=bg)

    def _on_new_instance() -> None:
        conn = server.nextPendingConnection()
        if conn:
            conn.close()
        win._show_window()

    server.newConnection.connect(_on_new_instance)
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
