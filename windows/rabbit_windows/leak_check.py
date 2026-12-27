"""Leak Check & Lookup + Live Interface Traffic Monitor for Windows.

Implements:
- Public IPv4 & IPv6 identity, geolocation, ASN/ISP, timezone, and PTR lookup
- Native RFC 5389 STUN (WebRTC UDP) Binding Request leak probe
- DNS Leak Test via bash.ws
- IP / Domain Lookup & WHOIS summary
- Live per-interface Download/Upload byte-rate tracking via PowerShell `Get-NetAdapterStatistics`
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import struct
import subprocess
import time
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import __version__
from .models import IPValidator, country_flag
from .network import get_adapter_bytes_map, get_adapter_meta_map, inspect_route, is_vpn_interface, reverse_dns

STUN_MAGIC_COOKIE = 0x2112A442
USER_AGENT = f"RabbitNetworkSplitter-Windows/{__version__}"


@dataclass
class IPIdentity:
    ip: str
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    asn: str = ""
    isp: str = ""
    timezone: str = ""
    ptr: str = ""
    ipv6: str = ""

    @property
    def flag(self) -> str:
        return country_flag(self.country_code) if self.country_code else "🌐"

    @property
    def location_text(self) -> str:
        parts = [p for p in (self.city, self.region, self.country_code.upper()) if p]
        return ", ".join(parts) if parts else (self.country or "Unknown location")

    @property
    def asn_org_text(self) -> str:
        parts = [p for p in (self.asn, self.isp) if p]
        return " ".join(parts) if parts else "Unknown ISP"


@dataclass
class STUNResult:
    server: str
    mapped_ip: Optional[str] = None
    mapped_port: Optional[int] = None
    latency_ms: Optional[float] = None
    error: Optional[str] = None


@dataclass
class DNSLeakServer:
    ip: str
    country: str = ""
    country_name: str = ""
    asn: str = ""


@dataclass
class DNSLeakResult:
    test_id: str
    servers: list[DNSLeakServer] = field(default_factory=list)
    conclusion: str = ""
    error: Optional[str] = None


@dataclass
class WhoisLookupResult:
    query: str
    resolved_ips: list[str] = field(default_factory=list)
    ptr: str = ""
    identity: Optional[IPIdentity] = None
    whois_summary: list[str] = field(default_factory=list)
    raw_whois: str = ""


@dataclass
class InterfaceRate:
    name: str
    down_bps: float = 0.0
    up_bps: float = 0.0


@dataclass
class TrafficSnapshot:
    total_down_bps: float = 0.0
    total_up_bps: float = 0.0
    interfaces: list[InterfaceRate] = field(default_factory=list)
    internet_via: str = "Unknown"
    internet_dev: str = ""
    is_vpn: bool = False
    local_ip: str = ""


def format_rate(bps: float) -> str:
    val = max(0.0, float(bps))
    if val < 1024:
        return f"{int(round(val))} bytes/s"
    if val < 1024 * 1024:
        kb = val / 1024.0
        s = f"{kb:.0f}" if kb >= 10 else f"{kb:.1f}".rstrip("0").rstrip(".")
        return f"{s} KB/s"
    mb = val / (1024.0 * 1024.0)
    return f"{mb:.2f} MB/s"


def _http_get_text(url: str, timeout: int = 6) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json,text/plain"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace").strip()


def _http_get_json(url: str, timeout: int = 7) -> dict:
    text = _http_get_text(url, timeout=timeout)
    data = json.loads(text)
    return data if isinstance(data, dict) else {}


def geolocate_ip(ip: str, timeout: int = 7) -> Optional[IPIdentity]:
    clean = ip.strip()
    if not clean:
        return None
    # Primary: ipwho.is (no key, HTTPS, includes ASN/ISP/timezone/flag)
    try:
        d = _http_get_json(f"https://ipwho.is/{clean}", timeout=timeout)
        if d.get("success", True) and d.get("ip"):
            conn = d.get("connection") or {}
            tz = d.get("timezone") or {}
            asn_num = conn.get("asn")
            asn_str = f"AS{asn_num}" if asn_num else ""
            return IPIdentity(
                ip=str(d.get("ip", clean)),
                country=str(d.get("country", "")),
                country_code=str(d.get("country_code", "")),
                region=str(d.get("region", "")),
                city=str(d.get("city", "")),
                asn=asn_str,
                isp=str(conn.get("org") or conn.get("isp") or ""),
                timezone=str(tz.get("id", "")) if isinstance(tz, dict) else str(tz),
            )
    except Exception:
        pass

    # Fallback: ipapi.co
    try:
        d = _http_get_json(f"https://ipapi.co/{clean}/json/", timeout=timeout)
        if d.get("ip") and not d.get("error"):
            return IPIdentity(
                ip=str(d.get("ip", clean)),
                country=str(d.get("country_name", "")),
                country_code=str(d.get("country_code", "")),
                region=str(d.get("region", "")),
                city=str(d.get("city", "")),
                asn=str(d.get("asn", "")),
                isp=str(d.get("org", "")),
                timezone=str(d.get("timezone", "")),
            )
    except Exception:
        pass
    return IPIdentity(ip=clean)


def fetch_public_ipv4(timeout: int = 6) -> Optional[str]:
    for url in ("https://api.ipify.org", "https://ipv4.icanhazip.com"):
        try:
            text = _http_get_text(url, timeout=timeout)
            if IPValidator.is_valid_ipv4(text):
                return text
        except Exception:
            continue
    return None


def fetch_public_ipv6(timeout: int = 4) -> str:
    for url in ("https://api6.ipify.org", "https://ipv6.icanhazip.com"):
        try:
            text = _http_get_text(url, timeout=timeout)
            if ":" in text and len(text) <= 64:
                return text
        except Exception:
            continue
    return ""


def fetch_public_identity(timeout: int = 7) -> Optional[IPIdentity]:
    ipv4 = fetch_public_ipv4(timeout=timeout)
    if not ipv4:
        return None
    identity = geolocate_ip(ipv4, timeout=timeout) or IPIdentity(ip=ipv4)
    identity.ptr = reverse_dns(ipv4)
    identity.ipv6 = fetch_public_ipv6(timeout=4)
    return identity


def get_interface_ipv4(device: str) -> str:
    """Return local IPv4 address bound to Windows adapter `device`, if any."""
    if os.name != "nt" or not device:
        return ""
    safe_dev = device.replace("'", "''")
    ps = (
        f"(Get-NetIPAddress -InterfaceAlias '{safe_dev}' -AddressFamily IPv4 -ErrorAction SilentlyContinue "
        "| Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress"
    )
    try:
        kwargs: dict = {
            "capture_output": True,
            "text": True,
            "timeout": 6,
            "check": False,
        }
        if os.name == "nt":
            kwargs["creationflags"] = 0x08000000
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps],
            **kwargs,
        )
        ip = proc.stdout.strip()
        return ip if IPValidator.is_valid_ipv4(ip) else ""
    except Exception:
        return ""


def fetch_interface_public_identity(device: str, timeout: int = 4) -> Optional[IPIdentity]:
    """Attempt to resolve public IPv4 identity egressing specifically via `device`."""
    local_ip = get_interface_ipv4(device)
    if not local_ip:
        return None
    curl_bin = shutil.which("curl.exe") or shutil.which("curl")
    if not curl_bin:
        return None
    kwargs: dict = {
        "capture_output": True,
        "text": True,
        "timeout": timeout + 2,
        "check": False,
    }
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000
    for url in ("https://api.ipify.org", "https://ipv4.icanhazip.com"):
        try:
            proc = subprocess.run(
                [curl_bin, "--interface", local_ip, "-s", "--max-time", str(timeout), url],
                **kwargs,
            )
            ip = (proc.stdout or "").strip()
            if proc.returncode == 0 and IPValidator.is_valid_ipv4(ip):
                return geolocate_ip(ip, timeout=timeout) or IPIdentity(ip=ip)
        except Exception:
            continue
    return None


def parse_stun_binding_response(data: bytes, magic_cookie: int = STUN_MAGIC_COOKIE) -> Optional[tuple[str, int]]:
    """Parse RFC 5389 STUN Binding Success Response for IPv4 mapped address."""
    if len(data) < 20 or data[0] != 0x01 or data[1] != 0x01:
        return None
    msg_len = (data[2] << 8) | data[3]
    end = min(len(data), 20 + msg_len)
    offset = 20
    fallback: Optional[tuple[str, int]] = None

    while offset + 4 <= end:
        attr_type = (data[offset] << 8) | data[offset + 1]
        attr_len = (data[offset + 2] << 8) | data[offset + 3]
        val_start = offset + 4
        if val_start + attr_len > end:
            break
        if attr_type in (0x0020, 0x0001) and attr_len >= 8:
            family = data[val_start + 1]
            if family == 0x01:
                raw_port = (data[val_start + 2] << 8) | data[val_start + 3]
                b0, b1, b2, b3 = data[val_start + 4 : val_start + 8]
                if attr_type == 0x0020:
                    port = raw_port ^ ((magic_cookie >> 16) & 0xFFFF)
                    ip = ".".join(
                        str(b ^ ((magic_cookie >> shift) & 0xFF))
                        for b, shift in ((b0, 24), (b1, 16), (b2, 8), (b3, 0))
                    )
                    return ip, port
                fallback = (f"{b0}.{b1}.{b2}.{b3}", raw_port)
        padded = (attr_len + 3) & ~3
        offset = val_start + padded
    return fallback


def stun_probe(host: str = "stun.cloudflare.com", port: int = 3478, timeout: float = 5.0) -> STUNResult:
    label = f"{host}:{port}"
    tx_id = os.urandom(12)
    packet = struct.pack("!HHI", 0x0001, 0x0000, STUN_MAGIC_COOKIE) + tx_id
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    start = time.monotonic()
    try:
        sock.sendto(packet, (host, port))
        data, _ = sock.recvfrom(2048)
        ms = (time.monotonic() - start) * 1000.0
        parsed = parse_stun_binding_response(data, STUN_MAGIC_COOKIE)
        if not parsed:
            return STUNResult(server=label, error="Invalid STUN response")
        return STUNResult(server=label, mapped_ip=parsed[0], mapped_port=parsed[1], latency_ms=ms)
    except socket.timeout:
        return STUNResult(server=label, error="STUN request timed out (UDP may be blocked)")
    except OSError as exc:
        return STUNResult(server=label, error=str(exc))
    finally:
        sock.close()


def run_dns_leak_test(timeout: int = 8) -> DNSLeakResult:
    """Resolve unique bash.ws test hostnames and fetch discovered DNS resolvers."""
    test_id = str(uuid.uuid4().int % 9_000_000_000 + 1_000_000_000)
    for i in range(1, 5):
        host = f"{i}.{test_id}.bash.ws"
        try:
            socket.getaddrinfo(host, None, socket.AF_INET)
        except OSError:
            pass
    try:
        text = _http_get_text(f"https://bash.ws/dnsleak/test/{test_id}?json", timeout=timeout)
        rows = json.loads(text)
        if not isinstance(rows, list):
            return DNSLeakResult(test_id=test_id, error="Unexpected response from bash.ws")
        servers: list[DNSLeakServer] = []
        conclusion = ""
        for item in rows:
            if not isinstance(item, dict):
                continue
            kind = str(item.get("type", ""))
            if kind == "dns":
                servers.append(
                    DNSLeakServer(
                        ip=str(item.get("ip", "")),
                        country=str(item.get("country", "")),
                        country_name=str(item.get("country_name", "")),
                        asn=str(item.get("asn", "")),
                    )
                )
            elif kind == "conclusion":
                conclusion = str(item.get("ip", ""))
        return DNSLeakResult(test_id=test_id, servers=servers, conclusion=conclusion)
    except Exception as exc:
        return DNSLeakResult(test_id=test_id, error=str(exc))


def whois_lookup(query: str) -> WhoisLookupResult:
    cleaned = query.strip()
    resolved: list[str] = []
    target_ip = ""

    if IPValidator.is_valid_ipv4(cleaned) or (":" in cleaned and " " not in cleaned):
        target_ip = cleaned
        resolved = [cleaned]
    else:
        try:
            infos = socket.getaddrinfo(cleaned, None, socket.AF_INET, socket.SOCK_STREAM)
            seen: set[str] = set()
            for info in infos:
                ip = info[4][0]
                if IPValidator.is_valid_ipv4(ip) and ip not in seen:
                    seen.add(ip)
                    resolved.append(ip)
            target_ip = resolved[0] if resolved else ""
        except OSError:
            pass

    identity = geolocate_ip(target_ip) if target_ip else None
    ptr = reverse_dns(target_ip) if target_ip and IPValidator.is_valid_ipv4(target_ip) else ""

    raw_whois = ""
    whois_bin = shutil.which("whois")
    if whois_bin:
        try:
            proc = subprocess.run(
                [whois_bin, target_ip or cleaned],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            raw_whois = (proc.stdout or proc.stderr).strip()
        except Exception as exc:
            raw_whois = f"whois error: {exc}"
    else:
        raw_whois = "Install `whois` package for raw WHOIS output."

    interesting = (
        "orgname:", "org-name:", "organization:", "netname:", "cidr:",
        "inetnum:", "country:", "originas:", "origin:", "registrar:",
        "creation date:", "registry expiry date:",
    )
    summary: list[str] = []
    seen_keys: set[str] = set()
    for line in raw_whois.splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith(("%", "#")):
            continue
        lower = trimmed.lower()
        for key in interesting:
            if lower.startswith(key) and key not in seen_keys:
                seen_keys.add(key)
                summary.append(trimmed)
                break

    return WhoisLookupResult(
        query=cleaned,
        resolved_ips=resolved,
        ptr=ptr,
        identity=identity,
        whois_summary=summary,
        raw_whois=raw_whois,
    )


def parse_proc_net_dev(content: str) -> dict[str, tuple[int, int]]:
    """Parse Linux `/proc/net/dev` into `{iface: (rx_bytes, tx_bytes)}`."""
    result: dict[str, tuple[int, int]] = {}
    for line in content.splitlines()[2:]:
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        iface = name.strip()
        if not iface or iface == "lo":
            continue
        cols = rest.split()
        if len(cols) >= 9:
            try:
                result[iface] = (int(cols[0]), int(cols[8]))
            except ValueError:
                pass
    return result


def detect_internet_exit() -> tuple[str, str, bool, str]:
    """Return (display_label, device, is_vpn, local_ip)."""
    _, dev = inspect_route("1.1.1.1")
    meta_map = get_adapter_meta_map() if os.name == "nt" else {}
    info = meta_map.get(dev, {})
    desc = str(info.get("desc") or "").lower()
    media = str(info.get("media") or "").lower()
    dev_l = dev.lower()

    is_vpn = is_vpn_interface(dev, meta_map) if dev else False
    if is_vpn:
        label = f"Full-tunnel VPN ({dev})"
    elif "802.11" in media or "wireless" in media or "wi-fi" in dev_l or "wifi" in dev_l or "wlan" in dev_l or "wireless" in desc or dev_l.startswith(("wl", "wlan")):
        label = f"Wi-Fi ({dev})"
    elif "802.3" in media or "ethernet" in dev_l or "ethernet" in desc or "lan" in dev_l or dev_l.startswith(("en", "eth")):
        label = f"LAN ({dev})"
    else:
        label = dev or "Unknown"

    local_ip = ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 80))
        local_ip = s.getsockname()[0]
        s.close()
    except OSError:
        pass
    return label, dev, is_vpn, local_ip


class TrafficMonitor:
    """Computes live per-interface download/upload bytes/sec via Windows adapter stats (or `/proc/net/dev` fallback)."""

    def __init__(self) -> None:
        self._last_sample: dict[str, tuple[int, int]] = {}
        self._last_ts: float = 0.0

    def sample(self) -> TrafficSnapshot:
        via_label, via_dev, is_vpn, local_ip = detect_internet_exit()
        now = time.monotonic()
        current: dict[str, tuple[int, int]] = {}
        if os.name == "nt":
            current = get_adapter_bytes_map()
        else:
            proc_path = Path("/proc/net/dev")
            if proc_path.exists():
                try:
                    current = parse_proc_net_dev(proc_path.read_text(encoding="utf-8"))
                except OSError:
                    current = {}

        if not current:
            return TrafficSnapshot(
                internet_via=via_label,
                internet_dev=via_dev,
                is_vpn=is_vpn,
                local_ip=local_ip,
            )

        rates: list[InterfaceRate] = []
        dt = now - self._last_ts if self._last_ts > 0 else 0.0
        total_down = 0.0
        total_up = 0.0
        if dt > 0.2 and self._last_sample:
            for iface, (rx, tx) in current.items():
                if iface in self._last_sample:
                    prev_rx, prev_tx = self._last_sample[iface]
                    d_bps = max(0.0, (rx - prev_rx) / dt)
                    u_bps = max(0.0, (tx - prev_tx) / dt)
                    if iface == via_dev:
                        total_down = d_bps
                        total_up = u_bps
                    if iface == via_dev or d_bps > 0 or u_bps > 0:
                        rates.append(InterfaceRate(name=iface, down_bps=d_bps, up_bps=u_bps))

        self._last_sample = current
        self._last_ts = now
        rates.sort(key=lambda r: (0 if r.name == via_dev else 1, -(r.down_bps + r.up_bps), r.name))
        if total_down == 0.0 and total_up == 0.0 and rates:
            top = max(rates, key=lambda r: r.down_bps + r.up_bps)
            total_down = top.down_bps
            total_up = top.up_bps
        return TrafficSnapshot(
            total_down_bps=total_down,
            total_up_bps=total_up,
            interfaces=rates[:4],
            internet_via=via_label,
            internet_dev=via_dev,
            is_vpn=is_vpn,
            local_ip=local_ip,
        )
