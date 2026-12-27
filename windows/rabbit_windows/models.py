"""Data models, IPv4/CIDR/Domain/Wildcard validation, and JSON persistence.

Uses the exact same JSON schema (`RabbitBackup`, `BypassProfile`, `RouteRule`,
`DNSServer`, `GeoBypassRule`) as the macOS app so backups are cross-platform.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

RouteInterfaceOption = Literal["wifi", "lan"]

AUTO_WIFI_DNS_ID = "00000000-0000-0000-0000-000000000001"
AUTO_LAN_DNS_ID = "00000000-0000-0000-0000-000000000002"

GEO_PRESETS: list[dict[str, str]] = [
    {"code": "ir", "name": "Iran", "flag": "🇮🇷"},
    {"code": "cn", "name": "China", "flag": "🇨🇳"},
    {"code": "ru", "name": "Russia", "flag": "🇷🇺"},
    {"code": "tr", "name": "Turkey", "flag": "🇹🇷"},
    {"code": "ae", "name": "UAE", "flag": "🇦🇪"},
    {"code": "de", "name": "Germany", "flag": "🇩🇪"},
    {"code": "gb", "name": "United Kingdom", "flag": "🇬🇧"},
    {"code": "us", "name": "United States", "flag": "🇺🇸"},
]

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def iso_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def country_flag(code: str) -> str:
    for p in GEO_PRESETS:
        if p["code"] == code.lower():
            return p["flag"]
    upper = code.upper()
    if len(upper) == 2 and upper.isalpha() and upper.isascii():
        return "".join(chr(127397 + ord(ch)) for ch in upper)
    return "🌐"


def country_name(code: str) -> str:
    c = code.lower()
    for p in GEO_PRESETS:
        if p["code"] == c:
            return p["name"]
    return c.upper()


class IPValidator:
    @staticmethod
    def is_valid_ipv4(value: str) -> bool:
        try:
            ipaddress.IPv4Address(value.strip())
            return True
        except ValueError:
            return False

    @staticmethod
    def is_valid_target(value: str) -> bool:
        trimmed = value.strip()
        if "/" in trimmed:
            try:
                net = ipaddress.IPv4Network(trimmed, strict=False)
                return 1 <= net.prefixlen <= 32
            except ValueError:
                return False
        return IPValidator.is_valid_ipv4(trimmed)

    @staticmethod
    def normalize_target(value: str) -> Optional[str]:
        trimmed = value.strip()
        if not IPValidator.is_valid_target(trimmed):
            return None
        if "/" in trimmed:
            net = ipaddress.IPv4Network(trimmed, strict=False)
            return str(net)
        return str(ipaddress.IPv4Address(trimmed))

    @staticmethod
    def extract_host(value: str) -> str:
        s = value.strip().lower()
        if s.startswith(("http://", "https://")):
            s = s.split("://", 1)[1]
        if "/" in s and not IPValidator.is_valid_target(s):
            s = s.split("/", 1)[0]
        if ":" in s:
            s = s.split(":", 1)[0]
        return s.rstrip(".")

    @staticmethod
    def is_valid_resolver_suffix(suffix: str) -> bool:
        s = suffix.strip().lower()
        if not s or len(s) > 253 or IPValidator.is_valid_ipv4(s):
            return False
        labels = s.split(".")
        if not all(_LABEL_RE.match(lbl) for lbl in labels):
            return False
        if len(labels) == 1 and not any(ch.isalpha() for ch in s):
            return False
        return True

    @staticmethod
    def extract_wildcard_suffix(value: str) -> Optional[str]:
        s = value.strip().lower()
        if s.startswith("*."):
            s = s[2:]
        elif s.startswith("."):
            s = s[1:]
        else:
            return None
        s = s.rstrip(".")
        return s if IPValidator.is_valid_resolver_suffix(s) else None

    @staticmethod
    def is_valid_wildcard_domain(value: str) -> bool:
        return IPValidator.extract_wildcard_suffix(value) is not None

    @staticmethod
    def is_valid_domain(value: str) -> bool:
        host = IPValidator.extract_host(value)
        if not host or len(host) > 253 or IPValidator.is_valid_ipv4(host):
            return False
        if "." not in host:
            return False
        labels = host.split(".")
        return len(labels) >= 2 and all(_LABEL_RE.match(lbl) for lbl in labels)

    @staticmethod
    def is_valid_country_code(code: str) -> bool:
        c = code.strip().lower()
        return len(c) == 2 and c.isascii() and c.isalpha()

    @staticmethod
    def classify(value: str) -> Optional[tuple[str, str]]:
        """Return (kind, normalized_value) where kind in {'ip', 'domain', 'wildcard'}."""
        trimmed = value.strip()
        suffix = IPValidator.extract_wildcard_suffix(trimmed)
        if suffix:
            return ("wildcard", f"*.{suffix}")
        normalized = IPValidator.normalize_target(trimmed)
        if normalized:
            return ("ip", normalized)
        host = IPValidator.extract_host(trimmed)
        if IPValidator.is_valid_domain(host):
            return ("domain", host)
        return None


@dataclass
class DNSServer:
    name: str
    ip: str
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    is_auto: bool = False

    @property
    def display_label(self) -> str:
        return f"{self.name} ({self.ip})"

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "ip": self.ip, "isAuto": self.is_auto}

    @classmethod
    def from_dict(cls, data: dict) -> DNSServer:
        return cls(
            id=str(data.get("id") or uuid.uuid4()),
            name=str(data.get("name", "")),
            ip=str(data.get("ip", "")),
            is_auto=bool(data.get("isAuto", False)),
        )


@dataclass
class NetworkEndpoint:
    kind: RouteInterfaceOption
    service_name: str
    device: str
    gateway: str
    dns_ip: str = ""

    @property
    def is_active(self) -> bool:
        return bool(self.gateway)


@dataclass
class RouteRule:
    target: str
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    note: str = ""
    is_enabled: bool = True
    use_vpn: bool = False
    route_via: RouteInterfaceOption = "wifi"
    dns_server_id: Optional[str] = None
    sync_hosts: bool = True
    kill_switch: bool = False
    folder: str = ""
    is_app_rule: bool = False
    app_exe_path: str = ""
    resolved_ips: list[str] = field(default_factory=list)
    # Runtime-only fields
    is_active: bool = False
    actual_route_desc: str = ""

    @property
    def is_wildcard_domain(self) -> bool:
        return IPValidator.is_valid_wildcard_domain(self.target)

    @property
    def wildcard_suffix(self) -> Optional[str]:
        return IPValidator.extract_wildcard_suffix(self.target)

    @property
    def is_domain(self) -> bool:
        return (
            not self.is_app_rule
            and not self.is_wildcard_domain
            and not IPValidator.is_valid_target(self.target)
            and IPValidator.is_valid_domain(self.target)
        )

    @property
    def probe_ips(self) -> list[str]:
        if self.is_wildcard_domain:
            return []
        if self.is_domain or self.is_app_rule:
            return [ip for ip in self.resolved_ips if IPValidator.is_valid_ipv4(ip)]
        if "/" in self.target:
            ip = self.target.split("/", 1)[0]
            return [ip] if IPValidator.is_valid_ipv4(ip) else []
        return [self.target] if IPValidator.is_valid_ipv4(self.target) else []

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "target": self.target,
            "note": self.note,
            "isEnabled": self.is_enabled,
            "useVPN": self.use_vpn,
            "routeVia": self.route_via,
            "dnsServerID": self.dns_server_id,
            "syncHosts": self.sync_hosts,
            "killSwitch": self.kill_switch,
            "folder": self.folder,
            "isAppRule": self.is_app_rule,
            "appExePath": self.app_exe_path,
            "resolvedIPs": self.resolved_ips,
        }

    @classmethod
    def from_dict(cls, data: dict) -> RouteRule:
        via = data.get("routeVia", "wifi")
        return cls(
            id=str(data.get("id") or uuid.uuid4()),
            target=str(data.get("target", "")),
            note=str(data.get("note", "")),
            is_enabled=bool(data.get("isEnabled", True)),
            use_vpn=bool(data.get("useVPN", False)),
            route_via="lan" if via == "lan" else "wifi",
            dns_server_id=data.get("dnsServerID"),
            sync_hosts=bool(data.get("syncHosts", True)),
            kill_switch=bool(data.get("killSwitch", False)),
            folder=str(data.get("folder", "") or ""),
            is_app_rule=bool(data.get("isAppRule", False)),
            app_exe_path=str(data.get("appExePath", "") or ""),
            resolved_ips=[str(ip) for ip in (data.get("resolvedIPs") or [])],
        )


@dataclass
class GeoBypassRule:
    country_code: str
    name: str
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    is_enabled: bool = True
    route_via: RouteInterfaceOption = "wifi"
    cidr_count: int = 0
    last_updated: Optional[str] = None
    is_active: bool = False

    @property
    def flag(self) -> str:
        return country_flag(self.country_code)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "countryCode": self.country_code.lower(),
            "name": self.name,
            "isEnabled": self.is_enabled,
            "routeVia": self.route_via,
            "cidrCount": self.cidr_count,
            "lastUpdated": self.last_updated,
        }

    @classmethod
    def from_dict(cls, data: dict) -> GeoBypassRule:
        code = str(data.get("countryCode", "")).lower()
        via = data.get("routeVia", "wifi")
        return cls(
            id=str(data.get("id") or uuid.uuid4()),
            country_code=code,
            name=str(data.get("name") or country_name(code)),
            is_enabled=bool(data.get("isEnabled", True)),
            route_via="lan" if via == "lan" else "wifi",
            cidr_count=int(data.get("cidrCount", 0) or 0),
            last_updated=data.get("lastUpdated"),
        )


@dataclass
class BypassProfile:
    name: str
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    rules: list[RouteRule] = field(default_factory=list)
    dns_servers: list[DNSServer] = field(default_factory=list)
    geo_rules: list[GeoBypassRule] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "rules": [r.to_dict() for r in self.rules],
            "dnsServers": [d.to_dict() for d in self.dns_servers],
            "geoRules": [g.to_dict() for g in self.geo_rules],
        }

    @classmethod
    def from_dict(cls, data: dict) -> BypassProfile:
        return cls(
            id=str(data.get("id") or uuid.uuid4()),
            name=str(data.get("name", "Default")),
            rules=[RouteRule.from_dict(r) for r in (data.get("rules") or [])],
            dns_servers=[DNSServer.from_dict(d) for d in (data.get("dnsServers") or [])],
            geo_rules=[GeoBypassRule.from_dict(g) for g in (data.get("geoRules") or [])],
        )


@dataclass
class RabbitBackup:
    version: int = 1
    exported_at: str = field(default_factory=iso_now)
    active_profile_id: Optional[str] = None
    profiles: list[BypassProfile] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "exportedAt": self.exported_at,
            "activeProfileID": self.active_profile_id,
            "profiles": [p.to_dict() for p in self.profiles],
        }

    @classmethod
    def from_dict(cls, data: dict) -> RabbitBackup:
        return cls(
            version=int(data.get("version", 1)),
            exported_at=str(data.get("exportedAt") or iso_now()),
            active_profile_id=data.get("activeProfileID"),
            profiles=[BypassProfile.from_dict(p) for p in (data.get("profiles") or [])],
        )


class RuleStore:
    """Stores profiles, settings, GeoIP cache, and logs under %APPDATA% on Windows."""

    def __init__(self, base_dir: Optional[Path] = None) -> None:
        if base_dir is not None:
            self.dir = base_dir
        else:
            appdata = os.environ.get("APPDATA")
            if os.name == "nt" and appdata:
                self.dir = Path(appdata) / "RabbitNetworkSplitter"
            else:
                xdg = os.environ.get("XDG_CONFIG_HOME")
                root = Path(xdg) if xdg else Path.home() / ".config"
                self.dir = root / "rabbit-network-splitter"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.profiles_file = self.dir / "profiles.json"
        self.settings_file = self.dir / "settings.json"
        self.log_file = self.dir / "app.log"
        self.geoip_dir = self.dir / "geoip"
        self.geoip_dir.mkdir(parents=True, exist_ok=True)

    def load_profiles(self) -> Optional[RabbitBackup]:
        if not self.profiles_file.exists():
            return None
        try:
            data = json.loads(self.profiles_file.read_text(encoding="utf-8"))
            return RabbitBackup.from_dict(data)
        except Exception:
            return None

    def save_profiles(self, backup: RabbitBackup) -> None:
        tmp = self.profiles_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(backup.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(self.profiles_file)

    def load_settings(self) -> dict:
        if not self.settings_file.exists():
            return {}
        try:
            return json.loads(self.settings_file.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def save_settings(self, settings: dict) -> None:
        tmp = self.settings_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(settings, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(self.settings_file)

    def append_log(self, line: str) -> None:
        with self.log_file.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
