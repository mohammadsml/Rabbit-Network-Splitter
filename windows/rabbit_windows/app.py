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

from PySide6.QtCore import QObject, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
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
    QVBoxLayout,
    QWidget,
)

from . import APP_NAME, REPO_SLUG, __version__
from .geoip import GeoIPManager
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
QWidget {{ background-color: #1E1E1E; color: #EAEAEA; font-size: 12px; }}
QGroupBox {{
    border: 1px solid #353535;
    border-radius: 8px;
    margin-top: 8px;
    padding: 8px;
    background-color: #252525;
}}
QGroupBox::title {{ subcontrol-origin: margin; left: 10px; padding: 0 4px; color: #B8B8B8; }}
QLineEdit, QComboBox, QPlainTextEdit, QListWidget, QTableWidget {{
    background-color: #1A1A1A;
    border: 1px solid #3D3D3D;
    border-radius: 6px;
    padding: 4px 6px;
    color: #EAEAEA;
}}
QPushButton {{
    background-color: #333333;
    border: 1px solid #474747;
    border-radius: 6px;
    padding: 5px 10px;
    color: #EAEAEA;
}}
QPushButton:hover {{ background-color: #3E3E3E; }}
QPushButton#primary {{
    background-color: {ACCENT};
    border: 1px solid {ACCENT};
    color: #FFFFFF;
    font-weight: 600;
}}
QPushButton#primary:hover {{ background-color: {ACCENT_HOVER}; }}
QPushButton#danger {{ color: #FF7B72; }}
QPushButton#linkBlue {{ background: transparent; border: none; color: #58A6FF; font-weight: 600; padding: 0; }}
QPushButton#linkGreen {{ background: transparent; border: none; color: #3FB950; font-weight: 600; padding: 0; }}
QHeaderView::section {{ background-color: #2B2B2B; color: #BBBBBB; border: none; padding: 5px; }}
"""

LIGHT_QSS = f"""
QWidget {{ background-color: #F5F5F7; color: #1D1D1F; font-size: 12px; }}
QGroupBox {{
    border: 1px solid #DCDCE0;
    border-radius: 8px;
    margin-top: 8px;
    padding: 8px;
    background-color: #FFFFFF;
}}
QGroupBox::title {{ subcontrol-origin: margin; left: 10px; padding: 0 4px; color: #555555; }}
QLineEdit, QComboBox, QPlainTextEdit, QListWidget, QTableWidget {{
    background-color: #FFFFFF;
    border: 1px solid #CFCFD6;
    border-radius: 6px;
    padding: 4px 6px;
    color: #1D1D1F;
}}
QPushButton {{
    background-color: #EFEFF2;
    border: 1px solid #D0D0D6;
    border-radius: 6px;
    padding: 5px 10px;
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
QPushButton#linkBlue {{ background: transparent; border: none; color: #0969DA; font-weight: 600; padding: 0; }}
QPushButton#linkGreen {{ background: transparent; border: none; color: #1A7F37; font-weight: 600; padding: 0; }}
QHeaderView::section {{ background-color: #EFEFF2; color: #555555; border: none; padding: 5px; }}
"""


def find_icon_path() -> Optional[Path]:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "AppIcon.png"
        if bundled.exists():
            return bundled
    here = Path(__file__).resolve()
    for candidate in [
        here.parents[2] / "Resources" / "AppIcon.png",
        here.parents[1] / "AppIcon.png",
        Path(sys.executable).resolve().parent / "AppIcon.png",
    ]:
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


class GeoIPDialog(QDialog):
    def __init__(self, parent: MainWindow) -> None:
        super().__init__(parent)
        self.win = parent
        self.setWindowTitle("GeoIP Country Bypass")
        self.resize(650, 500)

        root = QVBoxLayout(self)
        title = QLabel("<b>GeoIP Country Bypass</b>")
        sub = QLabel("Route all IPv4 ranges of selected countries (Iran, China, Russia, etc.) directly over Wi-Fi or LAN.")
        sub.setStyleSheet("color: gray;")
        root.addWidget(title)
        root.addWidget(sub)

        # Preset grid
        preset_box = QGroupBox("Quick add countries (Source: ipdeny.com aggregated IPv4 zones)")
        pl = QVBoxLayout(preset_box)
        top_row = QHBoxLayout()
        top_row.addWidget(QLabel("Default via:"))
        self.via_combo = QComboBox()
        self.via_combo.addItems(["Wi-Fi", "LAN"])
        top_row.addWidget(self.via_combo)
        top_row.addStretch()
        pl.addLayout(top_row)

        grid = QGridLayout()
        for idx, p in enumerate(GEO_PRESETS):
            btn = QPushButton(f"{p['flag']} {p['name']} (+)")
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
        root.addWidget(self.list_widget, 1)

        footer = QHBoxLayout()
        self.count_label = QLabel("0 CIDR ranges enabled")
        self.count_label.setStyleSheet("color: gray;")
        rm_btn = QPushButton("Remove Country Routes")
        rm_btn.setObjectName("danger")
        rm_btn.clicked.connect(self.remove_routes)
        apply_btn = QPushButton("Apply Country Routes")
        apply_btn.setObjectName("primary")
        apply_btn.clicked.connect(self.apply_routes)
        done_btn = QPushButton("Done")
        done_btn.clicked.connect(self.accept)

        footer.addWidget(self.count_label)
        footer.addStretch()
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
            item = QListWidgetItem(f"{g.flag}  {g.name} ({g.country_code.upper()})  —  {g.cidr_count} CIDRs  [{g.route_via.upper()}]  ({status})")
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


class ScanAppsDialog(QDialog):
    _scan_done = Signal(list)

    def __init__(self, parent: MainWindow) -> None:
        super().__init__(parent)
        self.win = parent
        self.apps: list[net.ScannedApp] = []
        self._scanning = False
        self._scan_done.connect(self._on_scan_done)
        self.setWindowTitle("Scan Running Apps & Import IPs")
        self.resize(760, 480)

        root = QVBoxLayout(self)
        hdr = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.addWidget(QLabel("<b>Scan Running Apps & Import IPs</b>"))
        sub = QLabel("Inspect active IPv4 connections via netstat / tasklist and import them into your bypass list.")
        sub.setStyleSheet("color: gray;")
        title_box.addWidget(sub)
        hdr.addLayout(title_box)
        hdr.addStretch()
        self.rescan_btn = QPushButton("Rescan")
        self.rescan_btn.clicked.connect(self.rescan)
        hdr.addWidget(self.rescan_btn)
        root.addLayout(hdr)

        split = QHBoxLayout()
        self.app_list = QListWidget()
        self.app_list.setFixedWidth(220)
        self.app_list.currentRowChanged.connect(self.show_connections)
        split.addWidget(self.app_list)

        self.conn_table = QTableWidget(0, 4)
        self.conn_table.setHorizontalHeaderLabels(["", "Remote IPv4 : Port", "Host / PTR", "Current Route"])
        self.conn_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.conn_table.setColumnWidth(0, 32)
        self.conn_table.setColumnWidth(1, 165)
        self.conn_table.setColumnWidth(3, 140)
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
        imp_btn.setObjectName("primary")
        imp_btn.clicked.connect(self.import_selected)
        footer.addWidget(cancel_btn)
        footer.addWidget(imp_btn)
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
            self.app_list.addItem(f"{a.name} (PID {a.pid})  [{a.unique_ip_count}]")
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
            self.conn_table.setItem(i, 3, QTableWidgetItem(conn.route_desc))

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


class MainWindow(QMainWindow):
    _sig_rule_resolved = Signal(str, list)
    _sig_nopass_done = Signal(bool, str)
    _sig_apply_done = Signal(list)
    _sig_update_done = Signal(object, str, bool)
    _sig_net_done = Signal(object, object, int)

    def __init__(self, start_in_background: bool = False) -> None:
        super().__init__()
        self._busy = False
        self._net_refreshing = False
        self._static_route_count = 0
        self._sig_rule_resolved.connect(self._on_rule_resolved)
        self._sig_nopass_done.connect(self._on_nopass_done)
        self._sig_apply_done.connect(self._on_apply_done)
        self._sig_update_done.connect(self._on_update_done)
        self._sig_net_done.connect(self._on_network_refreshed)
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
        self.wifi_lbl = QLabel("Wi-Fi: Detecting…")
        self.lan_lbl = QLabel("LAN: Detecting…")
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
        ep_row.addWidget(self.wifi_lbl)
        ep_row.addSpacing(18)
        ep_row.addWidget(self.lan_lbl)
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
        self.rules_box = QGroupBox("Bypass Rules")
        rl = QVBoxLayout(self.rules_box)
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["On", "Target / Resolved", "VPN", "DNS", "hosts", "Route", "Status / Delete"])
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table.setColumnWidth(0, 36)
        self.table.setColumnWidth(2, 54)
        self.table.setColumnWidth(3, 140)
        self.table.setColumnWidth(4, 52)
        self.table.setColumnWidth(5, 86)
        self.table.setColumnWidth(6, 150)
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
        self.logs_btn = QPushButton("Logs")
        self.logs_btn.setCheckable(True)
        self.logs_btn.toggled.connect(lambda v: self.log_box.setVisible(v))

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

    def apply_theme(self) -> None:
        app = QApplication.instance()
        if self.theme_mode == "light":
            app.setStyleSheet(LIGHT_QSS)
        else:
            app.setStyleSheet(DARK_QSS)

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

        def _worker() -> None:
            wifi, lan = net.detect_endpoints()
            count = net.count_static_routes()
            self._sig_net_done.emit(wifi, lan, count)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_network_refreshed(self, wifi: object, lan: object, static_count: int) -> None:
        self._net_refreshing = False
        self.wifi_endpoint = wifi  # type: ignore[assignment]
        self.lan_endpoint = lan  # type: ignore[assignment]
        self._static_route_count = int(static_count)
        w_text = f"Wi-Fi ({self.wifi_endpoint.device}): {self.wifi_endpoint.gateway or 'Not detected'}" if self.wifi_endpoint else "Wi-Fi: Not detected"
        l_text = f"LAN ({self.lan_endpoint.device}): {self.lan_endpoint.gateway or 'Not detected'}" if self.lan_endpoint else "LAN: Not detected"
        self.wifi_lbl.setText(w_text)
        self.lan_lbl.setText(l_text)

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
        self._refresh_dns_ui()
        self._refresh_rules_table()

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

    def import_scanned_ips(self, ips: list[str], app_name: str, via: str) -> None:
        added = 0
        for ip in ips:
            if not any(r.target == ip for r in self.rules):
                self.rules.append(RouteRule(target=ip, note=app_name, route_via=via, sync_hosts=False))
                added += 1
        if added:
            self.save_active_profile()
            self._refresh_rules_table()
            self.log(f"Imported {added} IP(s) from {app_name} via {via.upper()}")

    def _refresh_rules_table(self) -> None:
        self.table.setRowCount(len(self.rules))
        for i, r in enumerate(self.rules):
            # 0: Enabled
            on_chk = QCheckBox()
            on_chk.setChecked(r.is_enabled)
            on_chk.toggled.connect(lambda v, rule=r: self._on_rule_changed(rule, "enabled", v))
            self.table.setCellWidget(i, 0, self._center(on_chk))

            # 1: Target + info
            sub = ""
            if r.is_wildcard_domain:
                sub = f"Wildcard DNS • NRPT (.{r.wildcard_suffix}) (DNS only)"
            elif r.is_domain:
                sub = "→ " + (", ".join(r.resolved_ips) if r.resolved_ips else "DNS not resolved")
            if r.note:
                sub = f"{sub}  [{r.note}]" if sub else r.note
            lbl = QLabel(f"<b>{r.target}</b><br><span style='color:gray;font-size:10px'>{sub}</span>" if sub else f"<b>{r.target}</b>")
            lbl.setContentsMargins(6, 2, 6, 2)
            self.table.setCellWidget(i, 1, lbl)

            # 2: VPN toggle
            vpn_chk = QCheckBox()
            vpn_chk.setChecked(r.use_vpn)
            vpn_chk.toggled.connect(lambda v, rule=r: self._on_rule_changed(rule, "vpn", v))
            self.table.setCellWidget(i, 2, self._center(vpn_chk))

            # 3: DNS selector
            dns_combo = QComboBox()
            dns_combo.addItem("System", None)
            for d in self.dns_servers:
                dns_combo.addItem(d.name, d.id)
                if d.id == r.dns_server_id:
                    dns_combo.setCurrentIndex(dns_combo.count() - 1)
            dns_combo.setEnabled((r.is_domain or r.is_wildcard_domain) and not r.use_vpn)
            dns_combo.currentIndexChanged.connect(lambda _, rule=r, cb=dns_combo: self._on_rule_changed(rule, "dns", cb.currentData()))
            self.table.setCellWidget(i, 3, dns_combo)

            # 4: hosts checkbox
            h_chk = QCheckBox()
            h_chk.setChecked(r.sync_hosts)
            h_chk.setEnabled(r.is_domain and not r.use_vpn)
            h_chk.toggled.connect(lambda v, rule=r: self._on_rule_changed(rule, "hosts", v))
            self.table.setCellWidget(i, 4, self._center(h_chk))

            # 5: Route selector
            via_combo = QComboBox()
            via_combo.addItems(["Wi-Fi", "LAN"])
            via_combo.setCurrentIndex(1 if r.route_via == "lan" else 0)
            via_combo.setEnabled(not r.is_wildcard_domain and not r.use_vpn)
            via_combo.currentIndexChanged.connect(lambda idx, rule=r: self._on_rule_changed(rule, "via", "lan" if idx == 1 else "wifi"))
            self.table.setCellWidget(i, 5, via_combo)

            # 6: Status + Delete
            box = QWidget()
            bl = QHBoxLayout(box)
            bl.setContentsMargins(4, 2, 4, 2)
            status_text = "Via VPN" if r.use_vpn else (r.actual_route_desc or "Not applied")
            st_lbl = QLabel(status_text)
            st_lbl.setStyleSheet("color: #58A6FF;" if r.use_vpn else ("color: #3FB950;" if r.is_active else "color: #D29922;"))
            del_btn = QPushButton("✕")
            del_btn.setFixedWidth(26)
            del_btn.clicked.connect(lambda _, rule=r: self._delete_rule(rule))
            bl.addWidget(st_lbl, 1)
            bl.addWidget(del_btn)
            self.table.setCellWidget(i, 6, box)

        self.table.resizeRowsToContents()
        enabled_count = sum(1 for r in self.rules if r.is_enabled)
        self.rules_box.setTitle(f"Bypass Rules ({enabled_count} enabled)  •  Static routes on Windows: {self._static_route_count}")

    def _center(self, w: QWidget) -> QWidget:
        box = QWidget()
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
        self.nopass_btn.setText("Admin ✓" if net.has_passwordless_mode() else "Admin")
        if not ok:
            QMessageBox.warning(self, APP_NAME, msg)

    def apply_routes(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.apply_btn.setEnabled(False)
        self.apply_btn.setText("Applying…")

        # Snapshot inputs on the UI thread
        rules_snapshot = [
            (
                r.id,
                r.target,
                r.is_enabled,
                r.is_domain,
                r.is_wildcard_domain,
                r.wildcard_suffix,
                r.use_vpn,
                r.sync_hosts,
                list(r.resolved_ips),
                r.route_via,
                next((d.ip for d in self.dns_servers if d.id == r.dns_server_id), None),
                self.active_gateway(r.route_via),
                (self.lan_endpoint.device if r.route_via == "lan" and self.lan_endpoint else (self.wifi_endpoint.device if r.route_via == "wifi" and self.wifi_endpoint else "")),
            )
            for r in self.rules
        ]

        def _worker() -> None:
            route_lines: list[str] = []
            hosts_entries: list[str] = []
            resolvers: list[tuple[str, str]] = []
            resolved_updates: list[tuple[str, list[str]]] = []
            logs: list[str] = []

            for (rid, target, enabled, is_domain, is_wc, wc_suffix, use_vpn, sync_hosts, resolved_ips, _via, dns_ip, gw, dev) in rules_snapshot:
                if not enabled:
                    continue
                if is_domain and not use_vpn:
                    ips = net.resolve_ipv4(target, dns_ip)
                    if ips:
                        resolved_ips = ips
                        resolved_updates.append((rid, ips))
                    if sync_hosts and resolved_ips:
                        hosts_entries.append(f"{resolved_ips[0]} {target}")
                    if sync_hosts and dns_ip:
                        resolvers.append((target, dns_ip))
                elif is_wc and not use_vpn:
                    if dns_ip and wc_suffix:
                        resolvers.append((wc_suffix, dns_ip))

                if is_wc:
                    continue
                targets = resolved_ips if is_domain else [target]
                for t in targets:
                    if not IPValidator.is_valid_target(t):
                        continue
                    if use_vpn:
                        route_lines.append(f"route del {t}")
                    elif IPValidator.is_valid_ipv4(gw):
                        dev_part = f" dev {dev}" if dev else ""
                        route_lines.append(f"route replace {t} via {gw}{dev_part}")

            if route_lines:
                ok, out = net.execute_route_batch(route_lines)
                logs.append("Routes applied." if ok else f"Route error: {out}")
            if hosts_entries or resolvers:
                ok, out = net.sync_hosts_and_dns(hosts_entries, resolvers)
                logs.append(out if ok else f"DNS sync error: {out}")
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

    def remove_rules(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.apply_btn.setEnabled(False)
        lines: list[str] = []
        for r in self.rules:
            if r.is_wildcard_domain:
                continue
            for t in (r.resolved_ips if r.is_domain else [r.target]):
                if IPValidator.is_valid_target(t):
                    lines.append(f"route del {t}")

        def _worker() -> None:
            logs: list[str] = []
            if lines:
                ok, out = net.execute_route_batch(lines)
                logs.append("Removed rule routes." if ok else f"Route removal error: {out}")
            ok_h, out_h = net.sync_hosts_and_dns([], [])
            logs.append("Removed WiFiBypass Windows hosts & NRPT entries." if ok_h else f"Hosts/NRPT cleanup error: {out_h}")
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
            prefixes = net.list_static_routes()
            if not prefixes:
                self._sig_apply_done.emit([[], ["No static routes found to reset."]])
                return
            lines = [f"route del {p}" for p in prefixes]
            ok, out = net.execute_route_batch(lines)
            msg = f"Reset {len(lines)} static route(s)." if ok else f"Reset error: {out}"
            self._sig_apply_done.emit([[], [msg]])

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


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setQuitOnLastWindowClosed(False)
    bg = "--background" in sys.argv
    win = MainWindow(start_in_background=bg)
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
