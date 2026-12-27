"""Leak Check & Lookup dialog and rich System Tray popover for Linux (PySide6)."""

from __future__ import annotations

import threading
from typing import Callable, Optional

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QCursor, QGuiApplication
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from . import APP_NAME
from .leak_check import (
    DNSLeakResult,
    IPIdentity,
    STUNResult,
    TrafficMonitor,
    TrafficSnapshot,
    WhoisLookupResult,
    fetch_public_identity,
    format_rate,
    run_dns_leak_test,
    stun_probe,
    whois_lookup,
)


class _Badge(QLabel):
    def __init__(self, text: str = "Not run", tone: str = "neutral") -> None:
        super().__init__(text)
        self.set_state(text, tone)

    def set_state(self, text: str, tone: str = "neutral") -> None:
        self.setText(text)
        colors = {
            "neutral": ("rgba(128,128,128,0.18)", "#9a9a9a"),
            "ok": ("rgba(46,160,67,0.18)", "#3fb950"),
            "warn": ("rgba(210,153,34,0.20)", "#d29922"),
            "bad": ("rgba(248,81,73,0.20)", "#f85149"),
            "info": ("rgba(56,139,253,0.18)", "#58a6ff"),
        }
        bg, fg = colors.get(tone, colors["neutral"])
        self.setStyleSheet(
            f"background:{bg}; color:{fg}; border-radius:9px; padding:2px 9px; font-size:11px; font-weight:600;"
        )


def _card_frame() -> QFrame:
    f = QFrame()
    f.setObjectName("leakCard")
    f.setStyleSheet(
        "#leakCard { background: rgba(128,128,128,0.09); border: 1px solid rgba(128,128,128,0.22); border-radius: 10px; }"
    )
    return f


class LeakCheckDialog(QDialog):
    _check_done = Signal(object, object, object)
    _whois_done = Signal(object)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Leak Check & Lookup")
        self.resize(780, 640)
        self._running = False
        self._looking_up = False
        self._raw_whois = ""

        self._check_done.connect(self._on_check_done)
        self._whois_done.connect(self._on_whois_done)
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        # Header
        hdr = QHBoxLayout()
        tcol = QVBoxLayout()
        title = QLabel("<b style='font-size:18px'>Leak Check &amp; Lookup</b>")
        sub = QLabel("Test IPv4/IPv6, STUN (WebRTC UDP), and DNS leaks, plus WHOIS / ASN lookup")
        sub.setStyleSheet("color: gray; font-size: 12px;")
        tcol.addWidget(title)
        tcol.addWidget(sub)
        hdr.addLayout(tcol)
        hdr.addStretch()

        self.run_btn = QPushButton("▶ Run Full Check")
        self.run_btn.setStyleSheet(
            "background:#2f81f7; color:white; border:none; border-radius:7px; padding:7px 14px; font-weight:600;"
        )
        self.run_btn.clicked.connect(self.start_full_check)
        hdr.addWidget(self.run_btn)
        root.addLayout(hdr)

        # Scroll area for cards
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        body = QWidget()
        bl = QVBoxLayout(body)
        bl.setContentsMargins(0, 0, 4, 0)
        bl.setSpacing(12)

        # Verdict banner (hidden until run)
        self.verdict_banner = QLabel("")
        self.verdict_banner.setWordWrap(True)
        self.verdict_banner.hide()
        bl.addWidget(self.verdict_banner)

        # Card 1: IPv4 & IPv6 Identity
        ip_card = _card_frame()
        il = QVBoxLayout(ip_card)
        ih = QHBoxLayout()
        ih.addWidget(QLabel("🌐 <b>IPv4 &amp; IPv6 Identity</b>"))
        ih.addStretch()
        self.ip_badge = _Badge("Not run", "neutral")
        ih.addWidget(self.ip_badge)
        il.addLayout(ih)
        self.ip_body = QLabel(
            "Click Run Full Check to inspect your public IPv4, IPv6, Reverse DNS (PTR), location, and ASN."
        )
        self.ip_body.setWordWrap(True)
        self.ip_body.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.ip_body.setStyleSheet("color: gray; font-size: 12px;")
        il.addWidget(self.ip_body)
        bl.addWidget(ip_card)

        # Card 2: WebRTC / STUN UDP Leak Test
        stun_card = _card_frame()
        sl = QVBoxLayout(stun_card)
        sh = QHBoxLayout()
        sh.addWidget(QLabel("📡 <b>WebRTC / STUN UDP Leak Test</b>"))
        sh.addStretch()
        self.stun_badge = _Badge("Not run", "neutral")
        sh.addWidget(self.stun_badge)
        sl.addLayout(sh)
        self.stun_body = QLabel(
            "Sends a native RFC 5389 STUN Binding Request over UDP (the same mechanism WebRTC uses) "
            "to verify whether UDP traffic leaks your real IP outside the VPN."
        )
        self.stun_body.setWordWrap(True)
        self.stun_body.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.stun_body.setStyleSheet("color: gray; font-size: 12px;")
        sl.addWidget(self.stun_body)
        bl.addWidget(stun_card)

        # Card 3: DNS Leak Test
        dns_card = _card_frame()
        dl = QVBoxLayout(dns_card)
        dh = QHBoxLayout()
        dh.addWidget(QLabel("🛡️ <b>DNS Leak Test</b>"))
        dh.addStretch()
        self.dns_badge = _Badge("Not run", "neutral")
        dh.addWidget(self.dns_badge)
        dl.addLayout(dh)
        self.dns_body = QLabel(
            "Resolves unique test hostnames via bash.ws to see which DNS resolvers actually handle your queries."
        )
        self.dns_body.setWordWrap(True)
        self.dns_body.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.dns_body.setStyleSheet("color: gray; font-size: 12px;")
        dl.addWidget(self.dns_body)
        bl.addWidget(dns_card)

        # Card 4: IP / Domain Lookup & WHOIS
        whois_card = _card_frame()
        wl = QVBoxLayout(whois_card)
        wl.addWidget(QLabel("🔍 <b>IP / Domain Lookup &amp; WHOIS</b>"))
        wsub = QLabel("Inspect geolocation, ASN, Reverse DNS (PTR), and WHOIS ownership for any IP address or domain.")
        wsub.setStyleSheet("color: gray; font-size: 12px;")
        wl.addWidget(wsub)

        row = QHBoxLayout()
        self.lookup_input = QLineEdit()
        self.lookup_input.setPlaceholderText("IP or domain (e.g. 1.1.1.1 or example.com)")
        self.lookup_input.returnPressed.connect(self.start_lookup)
        self.lookup_btn = QPushButton("Lookup")
        self.lookup_btn.clicked.connect(self.start_lookup)
        row.addWidget(self.lookup_input, 1)
        row.addWidget(self.lookup_btn)
        wl.addLayout(row)

        self.whois_body = QLabel("")
        self.whois_body.setWordWrap(True)
        self.whois_body.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.whois_body.setStyleSheet("font-size: 12px;")
        self.whois_body.hide()
        wl.addWidget(self.whois_body)

        self.raw_toggle_btn = QPushButton("Show raw WHOIS")
        self.raw_toggle_btn.setCheckable(True)
        self.raw_toggle_btn.hide()
        self.raw_toggle_btn.toggled.connect(lambda v: self.raw_whois_edit.setVisible(v))
        wl.addWidget(self.raw_toggle_btn, alignment=Qt.AlignLeft)

        self.raw_whois_edit = QPlainTextEdit()
        self.raw_whois_edit.setReadOnly(True)
        self.raw_whois_edit.setMaximumHeight(160)
        self.raw_whois_edit.hide()
        wl.addWidget(self.raw_whois_edit)
        bl.addWidget(whois_card)

        bl.addStretch()
        scroll.setWidget(body)
        root.addWidget(scroll, 1)

        footer = QHBoxLayout()
        footer.addStretch()
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        footer.addWidget(close_btn)
        root.addLayout(footer)

    def start_full_check(self) -> None:
        if self._running:
            return
        self._running = True
        self.run_btn.setEnabled(False)
        self.run_btn.setText("Checking…")
        self.verdict_banner.hide()
        self.ip_badge.set_state("Checking…", "info")
        self.stun_badge.set_state("Checking…", "info")
        self.dns_badge.set_state("Checking…", "info")

        def _worker() -> None:
            identity = fetch_public_identity()
            stun = stun_probe()
            dns = run_dns_leak_test()
            self._check_done.emit(identity, stun, dns)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_check_done(
        self,
        identity: Optional[IPIdentity],
        stun: STUNResult,
        dns: DNSLeakResult,
    ) -> None:
        self._running = False
        self.run_btn.setEnabled(True)
        self.run_btn.setText("▶ Run Full Check")

        issues: list[str] = []

        # IPv4 / IPv6 card
        if identity:
            v6_text = identity.ipv6 if identity.ipv6 else "Not available"
            if identity.ipv6:
                issues.append("IPv6 address is publicly reachable (check for IPv6 leak if VPN is IPv4-only).")
            self.ip_badge.set_state(identity.country_code.upper() or "OK", "warn" if identity.ipv6 else "ok")
            lines = [
                f"<b>Public IPv4:</b> {identity.flag} {identity.ip}",
                f"<b>Location:</b> {identity.location_text}",
                f"<b>ASN / ISP:</b> {identity.asn_org_text}",
                f"<b>Timezone:</b> {identity.timezone or '—'}",
                f"<b>PTR (Reverse DNS):</b> {identity.ptr or '—'}",
                f"<b>Public IPv6:</b> {v6_text}",
            ]
            self.ip_body.setStyleSheet("font-size: 12px;")
            self.ip_body.setText("<br>".join(lines))
        else:
            self.ip_badge.set_state("Error", "bad")
            self.ip_body.setText("Could not determine public IPv4 address.")

        # STUN card
        if stun.error:
            self.stun_badge.set_state("Blocked / Error", "warn")
            self.stun_body.setStyleSheet("font-size: 12px;")
            self.stun_body.setText(f"Server: {stun.server}<br>Note: {stun.error}")
        else:
            mismatch = bool(identity and stun.mapped_ip and stun.mapped_ip != identity.ip)
            if mismatch:
                issues.append(f"STUN UDP IP ({stun.mapped_ip}) differs from HTTP IPv4 ({identity.ip}).")
                self.stun_badge.set_state("Mismatch", "bad")
            else:
                self.stun_badge.set_state("No Leak", "ok")
            lat = f"{stun.latency_ms:.0f} ms" if stun.latency_ms is not None else "—"
            self.stun_body.setStyleSheet("font-size: 12px;")
            self.stun_body.setText(
                f"<b>Server:</b> {stun.server}<br>"
                f"<b>Mapped UDP IP:</b> {stun.mapped_ip}:{stun.mapped_port}<br>"
                f"<b>Latency:</b> {lat}"
            )

        # DNS Leak card
        if dns.error:
            self.dns_badge.set_state("Error", "bad")
            self.dns_body.setStyleSheet("font-size: 12px;")
            self.dns_body.setText(f"DNS leak test failed: {dns.error}")
        else:
            same_country = all(
                (not identity or not identity.country_code or not s.country or s.country.lower() == identity.country_code.lower())
                for s in dns.servers
            )
            if dns.servers and same_country:
                self.dns_badge.set_state(f"{len(dns.servers)} resolver(s)", "ok")
            elif dns.servers:
                self.dns_badge.set_state("Check resolvers", "warn")
            else:
                self.dns_badge.set_state("No resolvers", "neutral")
            lines = [f"• <b>{s.ip}</b> — {s.country_name or s.country} ({s.asn})" for s in dns.servers[:12]]
            if dns.conclusion:
                lines.append(f"<br><i>{dns.conclusion}</i>")
            self.dns_body.setStyleSheet("font-size: 12px;")
            self.dns_body.setText("<br>".join(lines) if lines else "No DNS resolvers returned.")

        # Verdict banner
        if issues:
            self.verdict_banner.setStyleSheet(
                "background:rgba(248,81,73,0.14); border:1px solid rgba(248,81,73,0.38); "
                "color:#f85149; border-radius:8px; padding:8px 12px; font-size:12px;"
            )
            self.verdict_banner.setText("<b>Attention:</b> " + " • ".join(issues))
        else:
            self.verdict_banner.setStyleSheet(
                "background:rgba(46,160,67,0.14); border:1px solid rgba(46,160,67,0.38); "
                "color:#3fb950; border-radius:8px; padding:8px 12px; font-size:12px;"
            )
            self.verdict_banner.setText("<b>Looks good:</b> No IPv4/UDP mismatch detected.")
        self.verdict_banner.show()

    def start_lookup(self) -> None:
        query = self.lookup_input.text().strip()
        if not query or self._looking_up:
            return
        self._looking_up = True
        self.lookup_btn.setEnabled(False)
        self.lookup_btn.setText("Searching…")

        def _worker() -> None:
            res = whois_lookup(query)
            self._whois_done.emit(res)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_whois_done(self, res: WhoisLookupResult) -> None:
        self._looking_up = False
        self.lookup_btn.setEnabled(True)
        self.lookup_btn.setText("Lookup")

        lines = [f"<b>Query:</b> {res.query}"]
        if res.resolved_ips:
            lines.append(f"<b>Resolved IPs:</b> {', '.join(res.resolved_ips[:6])}")
        if res.ptr:
            lines.append(f"<b>PTR:</b> {res.ptr}")
        if res.identity:
            lines.append(f"<b>Location:</b> {res.identity.flag} {res.identity.location_text}")
            lines.append(f"<b>ASN / ISP:</b> {res.identity.asn_org_text}")
        if res.whois_summary:
            lines.append("<br><b>WHOIS Summary:</b>")
            lines.extend(f"• {row}" for row in res.whois_summary[:10])
        self.whois_body.setText("<br>".join(lines))
        self.whois_body.show()

        self._raw_whois = res.raw_whois
        self.raw_whois_edit.setPlainText(res.raw_whois)
        self.raw_toggle_btn.show()


class TrayPopover(QWidget):
    """Rich system tray popup showing public IP, geo/ASN, live speeds, and quick actions."""

    _identity_ready = Signal(object)

    def __init__(
        self,
        get_profile_name: Callable[[], str],
        get_routes_count: Callable[[], int],
        on_open_main: Callable[[], None],
        on_open_leak_check: Callable[[], None],
        on_refresh: Callable[[], None],
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent, Qt.Popup | Qt.FramelessWindowHint)
        self.setFixedWidth(340)
        self._get_profile_name = get_profile_name
        self._get_routes_count = get_routes_count
        self._on_open_main = on_open_main
        self._on_open_leak_check = on_open_leak_check
        self._on_refresh = on_refresh
        self._monitor = TrafficMonitor()
        self._current_ip = ""
        self._fetching_ip = False

        self._identity_ready.connect(self._on_identity)
        self._build_ui()

        self._timer = QTimer(self)
        self._timer.setInterval(1500)
        self._timer.timeout.connect(self._tick_traffic)

    def _build_ui(self) -> None:
        self.setStyleSheet(
            """
            TrayPopover {
                background: #1c1b1a;
                color: #f0eeeb;
                border: 1px solid #3a3531;
                border-radius: 12px;
            }
            QLabel { color: #e8e5e1; background: transparent; }
            QPushButton {
                background: #2f2c29;
                color: #f0eeeb;
                border: 1px solid #443f3a;
                border-radius: 7px;
                padding: 5px 10px;
                font-size: 11px;
                font-weight: 600;
            }
            QPushButton:hover { background: #3d3834; }
            """
        )
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        # Header
        hdr = QHBoxLayout()
        hdr.addWidget(QLabel(f"<b style='font-size:13px'>{APP_NAME}</b>"))
        hdr.addStretch()
        self.status_pill = _Badge("Checking…", "neutral")
        hdr.addWidget(self.status_pill)
        root.addLayout(hdr)

        # Public IP Card
        ip_card = QFrame()
        ip_card.setStyleSheet(
            "background:#262422; border:1px solid #383430; border-radius:10px;"
        )
        il = QVBoxLayout(ip_card)
        il.setContentsMargins(12, 10, 12, 10)
        il.setSpacing(4)

        top_ip = QHBoxLayout()
        self.flag_lbl = QLabel("🌐")
        self.flag_lbl.setStyleSheet("font-size:24px; border:none;")
        top_ip.addWidget(self.flag_lbl)
        ip_col = QVBoxLayout()
        cap = QLabel("Public IPv4")
        cap.setStyleSheet("color:#9a9690; font-size:10px; border:none;")
        self.ip_lbl = QLabel("Loading…")
        self.ip_lbl.setStyleSheet("font-size:18px; font-weight:700; font-family:monospace; border:none;")
        ip_col.addWidget(cap)
        ip_col.addWidget(self.ip_lbl)
        top_ip.addLayout(ip_col, 1)

        copy_btn = QPushButton("Copy")
        copy_btn.setFixedWidth(50)
        copy_btn.clicked.connect(self._copy_ip)
        top_ip.addWidget(copy_btn)
        il.addLayout(top_ip)

        self.loc_lbl = QLabel("📍 —")
        self.asn_lbl = QLabel("🏢 —")
        self.tz_lbl = QLabel("🕒 —")
        self.v6_lbl = QLabel("⑥ IPv6 not checked")
        for lbl in (self.loc_lbl, self.asn_lbl, self.tz_lbl, self.v6_lbl):
            lbl.setStyleSheet("color:#b8b3ac; font-size:11px; border:none;")
            il.addWidget(lbl)
        root.addWidget(ip_card)

        # Speed cards
        speeds = QHBoxLayout()
        speeds.setSpacing(8)

        dl_card = QFrame()
        dl_card.setStyleSheet("background:#1a2b3d; border:1px solid #26415c; border-radius:9px;")
        dl_l = QVBoxLayout(dl_card)
        dl_l.setContentsMargins(10, 7, 10, 7)
        dl_cap = QLabel("↓ Download")
        dl_cap.setStyleSheet("color:#6cb6ff; font-size:10px; border:none;")
        self.dl_val = QLabel("0 bytes/s")
        self.dl_val.setStyleSheet("color:white; font-size:13px; font-weight:700; border:none;")
        dl_l.addWidget(dl_cap)
        dl_l.addWidget(self.dl_val)
        speeds.addWidget(dl_card)

        ul_card = QFrame()
        ul_card.setStyleSheet("background:#1a3022; border:1px solid #264d33; border-radius:9px;")
        ul_l = QVBoxLayout(ul_card)
        ul_l.setContentsMargins(10, 7, 10, 7)
        ul_cap = QLabel("↑ Upload")
        ul_cap.setStyleSheet("color:#56d364; font-size:10px; border:none;")
        self.ul_val = QLabel("0 bytes/s")
        self.ul_val.setStyleSheet("color:white; font-size:13px; font-weight:700; border:none;")
        ul_l.addWidget(ul_cap)
        ul_l.addWidget(self.ul_val)
        speeds.addWidget(ul_card)
        root.addLayout(speeds)

        # Per-interface breakdown
        self.ifaces_lbl = QLabel("")
        self.ifaces_lbl.setStyleSheet("color:#9a9690; font-size:10px;")
        self.ifaces_lbl.setWordWrap(True)
        root.addWidget(self.ifaces_lbl)

        # Metadata rows
        grid = QGridLayout()
        grid.setVerticalSpacing(4)
        self.via_val = QLabel("—")
        self.local_ip_val = QLabel("—")
        self.prof_val = QLabel("—")
        self.routes_val = QLabel("0")
        for i, (k, w) in enumerate(
            [
                ("↗ Internet via", self.via_val),
                ("💻 Local IP", self.local_ip_val),
                ("🗂 Profile", self.prof_val),
                ("⇄ Managed routes", self.routes_val),
            ]
        ):
            kl = QLabel(k)
            kl.setStyleSheet("color:#9a9690; font-size:11px;")
            w.setStyleSheet("color:#f0eeeb; font-size:11px; font-weight:600;")
            w.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
            grid.addWidget(kl, i, 0)
            grid.addWidget(w, i, 1)
        root.addLayout(grid)

        # Footer buttons
        ftr = QHBoxLayout()
        ftr.setSpacing(6)
        open_btn = QPushButton("Open Rabbit")
        open_btn.clicked.connect(lambda: (self.hide(), self._on_open_main()))
        leak_btn = QPushButton("Leak Check")
        leak_btn.clicked.connect(lambda: (self.hide(), self._on_open_leak_check()))
        ref_btn = QPushButton("↻")
        ref_btn.setFixedWidth(30)
        ref_btn.clicked.connect(self.refresh_all)
        quit_btn = QPushButton("Quit")
        quit_btn.clicked.connect(lambda: QApplication.instance().quit())
        for b in (open_btn, leak_btn, ref_btn, quit_btn):
            ftr.addWidget(b)
        root.addLayout(ftr)

    def show_near_cursor(self) -> None:
        self.refresh_all()
        pos = QCursor.pos()
        screen = QGuiApplication.screenAt(pos) or QGuiApplication.primaryScreen()
        geo = screen.availableGeometry() if screen else None
        self.adjustSize()
        x = pos.x() - self.width() // 2
        y = pos.y() + 8
        if geo:
            x = max(geo.left() + 8, min(x, geo.right() - self.width() - 8))
            if y + self.height() > geo.bottom() - 8:
                y = max(geo.top() + 8, pos.y() - self.height() - 8)
        self.move(x, y)
        self.show()
        self.raise_()
        self._timer.start()

    def hideEvent(self, event) -> None:
        self._timer.stop()
        super().hideEvent(event)

    def refresh_all(self) -> None:
        self.prof_val.setText(self._get_profile_name())
        self.routes_val.setText(str(self._get_routes_count()))
        self._tick_traffic()
        self._on_refresh()
        self._fetch_ip_async()

    def _fetch_ip_async(self) -> None:
        if self._fetching_ip:
            return
        self._fetching_ip = True

        def _worker() -> None:
            ident = fetch_public_identity()
            self._identity_ready.emit(ident)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_identity(self, ident: Optional[IPIdentity]) -> None:
        self._fetching_ip = False
        if not ident:
            self.ip_lbl.setText("Unavailable")
            return
        self._current_ip = ident.ip
        self.flag_lbl.setText(ident.flag)
        self.ip_lbl.setText(ident.ip)
        self.loc_lbl.setText(f"📍 {ident.location_text}")
        self.asn_lbl.setText(f"🏢 {ident.asn_org_text}")
        self.tz_lbl.setText(f"🕒 {ident.timezone or '—'}")
        self.v6_lbl.setText(f"⑥ {ident.ipv6}" if ident.ipv6 else "⑥ IPv6 not available")

    def _tick_traffic(self) -> None:
        snap: TrafficSnapshot = self._monitor.sample()
        self.dl_val.setText(format_rate(snap.total_down_bps))
        self.ul_val.setText(format_rate(snap.total_up_bps))
        self.via_val.setText(snap.internet_via)
        self.local_ip_val.setText(f"{snap.local_ip} · {snap.internet_dev}" if snap.local_ip else (snap.internet_dev or "—"))
        if snap.is_vpn:
            self.status_pill.set_state("VPN Active", "ok")
        else:
            self.status_pill.set_state("Direct", "neutral")

        lines = [
            f"{r.name}:  ↓ {format_rate(r.down_bps)}   ↑ {format_rate(r.up_bps)}"
            for r in snap.interfaces
        ]
        self.ifaces_lbl.setText("\n".join(lines))

    def _copy_ip(self) -> None:
        if self._current_ip:
            QApplication.clipboard().setText(self._current_ip)
