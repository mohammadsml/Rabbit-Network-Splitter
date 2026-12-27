"""Windows networking backend for Rabbit Network Splitter.

Supports:
- Administrator detection (`IsUserAnAdmin`) & UAC relaunch (`ShellExecuteW runas`)
- Wi-Fi / LAN interface, gateway, and DNS detection via PowerShell JSON cmdlets
- Static route management via `route.exe` (ADD / CHANGE / DELETE)
- Managed Windows hosts file (`C:\\Windows\\System32\\drivers\\etc\\hosts`)
- Split-DNS & Wildcard DNS (`*.ir`, `*.example.com`) via Windows NRPT rules
- Running app active IPv4 connection scanning (`netstat -ano -p TCP` + `tasklist`)
- Serverless GitHub Releases update checker
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from . import REPO_SLUG, __version__
from .models import IPValidator, NetworkEndpoint

HOSTS_BEGIN = "# BEGIN WiFiBypass"
HOSTS_END = "# END WiFiBypass"
NRPT_COMMENT = "RabbitNetworkSplitter"
WINDOWS_HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")

_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
_VPN_NAME_HINTS = ("tun", "tap", "wg", "wireguard", "openvpn", "expressvpn", "wintun", "cisco", "forti", "nordlynx", "proton", "warp", "tailscale", "zerotier")


def _run(cmd: list[str], timeout: int = 15) -> tuple[int, str]:
    try:
        kwargs: dict = {
            "capture_output": True,
            "text": True,
            "timeout": timeout,
            "check": False,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if os.name == "nt":
            kwargs["creationflags"] = _CREATE_NO_WINDOW
        proc = subprocess.run(cmd, **kwargs)
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return -1, str(exc)


def _run_ps(script: str, timeout: int = 20) -> tuple[int, str]:
    return _run(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        timeout=timeout,
    )


def ip_binary() -> str:
    return "route"


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def has_passwordless_mode() -> bool:
    """On Windows, running as Administrator provides full passwordless access."""
    return is_admin()


def relaunch_as_admin() -> tuple[bool, str]:
    """Prompt Windows UAC once to relaunch the current executable elevated."""
    if os.name != "nt":
        return False, "Admin elevation is only available on Windows."
    try:
        import ctypes
        if getattr(sys, "frozen", False):
            exe = sys.executable
            params = " ".join(f'"{a}"' for a in sys.argv[1:])
        else:
            exe = sys.executable
            script = os.path.abspath(sys.argv[0])
            params = " ".join([f'"{script}"'] + [f'"{a}"' for a in sys.argv[1:]])
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        if ret > 32:
            return True, "Relaunching as Administrator..."
        return False, f"UAC elevation cancelled or failed (code {ret})."
    except Exception as exc:
        return False, str(exc)


def install_passwordless_mode() -> tuple[bool, str]:
    if is_admin():
        return True, "Already running as Administrator — no extra prompts needed."
    return relaunch_as_admin()


def _is_vpn_adapter(name: str, desc: str) -> bool:
    hay = f"{name} {desc}".lower()
    return any(tok in hay for tok in _VPN_NAME_HINTS)


def parse_endpoints_json(raw_json: str) -> tuple[Optional[NetworkEndpoint], Optional[NetworkEndpoint]]:
    """Parse PowerShell adapter/route/DNS JSON into (wifi_endpoint, lan_endpoint)."""
    raw_json = raw_json.strip()
    if not raw_json:
        return None, None
    data = json.loads(raw_json)
    if isinstance(data, dict):
        items = [data]
    elif isinstance(data, list):
        items = data
    else:
        return None, None

    wifi_candidates: list[NetworkEndpoint] = []
    lan_candidates: list[NetworkEndpoint] = []

    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or item.get("InterfaceAlias") or "").strip()
        desc = str(item.get("InterfaceDescription") or "").strip()
        gw = str(item.get("Gateway") or "").strip()
        if not IPValidator.is_valid_ipv4(gw):
            gw = ""
        dns_list = item.get("DNS") or []
        if isinstance(dns_list, str):
            dns_list = [dns_list]
        dns = next((str(d).strip() for d in dns_list if IPValidator.is_valid_ipv4(str(d).strip())), "")
        if not dns and gw:
            dns = gw

        if not name or _is_vpn_adapter(name, desc):
            continue

        media = str(item.get("PhysicalMediaType") or "").lower()
        name_l = name.lower()
        desc_l = desc.lower()
        is_wifi = (
            "802.11" in media
            or "wireless" in media
            or "wi-fi" in name_l
            or "wifi" in name_l
            or "wlan" in name_l
            or "wi-fi" in desc_l
            or "wireless" in desc_l
        )
        is_lan = not is_wifi and (
            "802.3" in media
            or "ethernet" in name_l
            or "lan" in name_l
            or "ethernet" in desc_l
            or "realtek" in desc_l
            or "intel" in desc_l
        )

        if is_wifi:
            wifi_candidates.append(
                NetworkEndpoint(kind="wifi", service_name="Wi-Fi", device=name, gateway=gw, dns_ip=dns)
            )
        elif is_lan:
            lan_candidates.append(
                NetworkEndpoint(kind="lan", service_name="LAN", device=name, gateway=gw, dns_ip=dns)
            )

    wifi = next((c for c in wifi_candidates if c.is_active), wifi_candidates[0] if wifi_candidates else None)
    lan = next((c for c in lan_candidates if c.is_active), lan_candidates[0] if lan_candidates else None)
    return wifi, lan


def detect_endpoints() -> tuple[Optional[NetworkEndpoint], Optional[NetworkEndpoint]]:
    """Detect active Wi-Fi and Ethernet interfaces, gateways, and DNS on Windows."""
    if os.name != "nt":
        return None, None
    ps = r"""
$adapters = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }
$routes = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue
$out = foreach ($a in $adapters) {
    $r = $routes | Where-Object { $_.ifIndex -eq $a.ifIndex } | Sort-Object RouteMetric | Select-Object -First 1
    $dns = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
    [PSCustomObject]@{
        Name = $a.Name
        ifIndex = $a.ifIndex
        InterfaceDescription = $a.InterfaceDescription
        PhysicalMediaType = [string]$a.PhysicalMediaType
        Gateway = if ($r) { $r.NextHop } else { '' }
        DNS = @($dns)
    }
}
$out | ConvertTo-Json -Compress -Depth 3
"""
    rc, out = _run_ps(ps, timeout=15)
    if rc != 0 or not out:
        return None, None
    try:
        return parse_endpoints_json(out)
    except Exception:
        return None, None


def _get_if_index_map() -> dict[str, int]:
    """Return mapping of adapter name -> Windows interface index."""
    if os.name != "nt":
        return {}
    rc, out = _run_ps(
        "Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name,ifIndex | ConvertTo-Json -Compress",
        timeout=10,
    )
    if rc != 0 or not out:
        return {}
    try:
        data = json.loads(out)
        items = [data] if isinstance(data, dict) else (data if isinstance(data, list) else [])
        return {str(i["Name"]): int(i["ifIndex"]) for i in items if isinstance(i, dict) and "Name" in i and "ifIndex" in i}
    except Exception:
        return {}


def inspect_route(ip: str) -> tuple[str, str]:
    """Return (gateway, interface_alias) used by Windows for destination `ip`."""
    if os.name != "nt" or not IPValidator.is_valid_ipv4(ip):
        return "", ""
    ps = (
        f"$r = Find-NetRoute -RemoteIPAddress '{ip}' -ErrorAction SilentlyContinue | Select-Object -First 1; "
        "if ($r) { [PSCustomObject]@{ NextHop = $r.NextHop; InterfaceAlias = $r.InterfaceAlias } | ConvertTo-Json -Compress }"
    )
    rc, out = _run_ps(ps, timeout=8)
    if rc != 0 or not out:
        return "", ""
    try:
        data = json.loads(out)
        return str(data.get("NextHop") or ""), str(data.get("InterfaceAlias") or "")
    except Exception:
        return "", ""


def count_static_routes() -> int:
    if os.name != "nt":
        return 0
    rc, out = _run(["route", "print", "-4"], timeout=10)
    if rc != 0:
        return 0
    count = 0
    in_active = False
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("Active Routes:"):
            in_active = True
            continue
        if s.startswith("===="):
            if in_active and count > 0:
                break
            continue
        if not in_active:
            continue
        parts = s.split()
        if len(parts) >= 4 and IPValidator.is_valid_ipv4(parts[0]) and parts[0] not in ("0.0.0.0", "127.0.0.0", "224.0.0.0", "255.255.255.255"):
            count += 1
    return count


def resolve_ipv4(domain: str, dns_ip: Optional[str] = None) -> list[str]:
    if os.name == "nt" and dns_ip and IPValidator.is_valid_ipv4(dns_ip):
        safe_dom = domain.replace("'", "")
        ps = (
            f"(Resolve-DnsName -Name '{safe_dom}' -Type A -Server '{dns_ip}' -QuickTimeout -ErrorAction SilentlyContinue "
            "| Where-Object { $_.Type -eq 'A' } | Select-Object -ExpandProperty IPAddress) -join \"`n\""
        )
        rc, out = _run_ps(ps, timeout=8)
        if rc == 0 and out:
            ips = [ln.strip() for ln in out.splitlines() if IPValidator.is_valid_ipv4(ln.strip())]
            if ips:
                return sorted(set(ips))
    try:
        infos = socket.getaddrinfo(domain, None, family=socket.AF_INET)
        return sorted({info[4][0] for info in infos if IPValidator.is_valid_ipv4(info[4][0])})
    except OSError:
        return []


def reverse_dns(ip: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except OSError:
        return ""


def cidr_to_network_mask(cidr: str) -> tuple[str, str]:
    """Convert IPv4 or CIDR string into (network_address, subnet_mask) for `route.exe`."""
    net = ipaddress.IPv4Network(cidr if "/" in cidr else f"{cidr}/32", strict=False)
    return str(net.network_address), str(net.netmask)


def build_route_command_args(line: str, if_map: Optional[dict[str, int]] = None) -> Optional[list[str]]:
    """Translate Linux-style batch line (`route replace <cidr> via <gw> dev <dev>`) into `route.exe` args."""
    parts = line.strip().split()
    if len(parts) < 3 or parts[0] != "route":
        return None
    action = parts[1]
    target = parts[2]
    try:
        network, mask = cidr_to_network_mask(target)
    except ValueError:
        return None

    if action == "del":
        return ["route", "DELETE", network]

    if action == "replace":
        gw = ""
        dev = ""
        if "via" in parts:
            idx = parts.index("via")
            if idx + 1 < len(parts):
                gw = parts[idx + 1]
        if "dev" in parts:
            idx = parts.index("dev")
            if idx + 1 < len(parts):
                dev = parts[idx + 1]
        if not IPValidator.is_valid_ipv4(gw):
            return None
        args = ["route", "ADD", network, "MASK", mask, gw]
        if if_map and dev in if_map:
            args.extend(["IF", str(if_map[dev])])
        return args
    return None


def execute_route_batch(commands: list[str]) -> tuple[bool, str]:
    """Apply or remove IPv4 static routes on Windows using `route.exe`."""
    if not commands:
        return True, "No route changes."
    if os.name != "nt":
        return False, "Windows route execution is only supported on Windows."
    if not is_admin():
        return False, "Administrator privileges required. Click 'Admin' to relaunch elevated."

    if_map = _get_if_index_map()
    errors: list[str] = []
    ok_count = 0

    for line in commands:
        args = build_route_command_args(line, if_map=if_map)
        if not args:
            continue
        rc, out = _run(args, timeout=10)
        # If ADD fails because route already exists, retry with CHANGE
        if rc != 0 and args[1] == "ADD" and ("exists" in out.lower() or "object already exists" in out.lower()):
            change_args = ["route", "CHANGE"] + args[2:]
            rc, out = _run(change_args, timeout=10)
        # Ignore DELETE errors when route is already absent
        if rc != 0 and args[1] == "DELETE" and ("not found" in out.lower() or "element not found" in out.lower()):
            rc = 0
        if rc == 0:
            ok_count += 1
        elif out:
            errors.append(out)

    if not errors:
        return True, f"Applied {ok_count} route operation(s)."
    return False, f"Applied {ok_count}, {len(errors)} error(s): {errors[0]}"


def render_managed_hosts(existing_text: str, entries: list[str | tuple[str, str]]) -> str:
    """Replace or append the managed `# BEGIN WiFiBypass ... # END WiFiBypass` block."""
    out_lines: list[str] = []
    skipping = False
    for line in existing_text.splitlines():
        if line.strip() == HOSTS_BEGIN:
            skipping = True
            continue
        if line.strip() == HOSTS_END:
            skipping = False
            continue
        if not skipping:
            out_lines.append(line)
    while out_lines and not out_lines[-1].strip():
        out_lines.pop()

    normalized: list[str] = []
    for entry in entries:
        if isinstance(entry, tuple) and len(entry) == 2:
            ip, domain = str(entry[0]).strip(), str(entry[1]).strip()
            if IPValidator.is_valid_ipv4(ip) and domain:
                normalized.append(f"{ip} {domain}")
        else:
            text = str(entry).strip()
            parts = text.split()
            if len(parts) >= 2 and IPValidator.is_valid_ipv4(parts[0]):
                normalized.append(f"{parts[0]} {parts[1]}")

    if normalized:
        if out_lines:
            out_lines.append("")
        out_lines.append(HOSTS_BEGIN)
        out_lines.extend(normalized)
        out_lines.append(HOSTS_END)

    return "\r\n".join(out_lines) + "\r\n"


def sync_hosts_and_dns(entries: list[str | tuple[str, str]], resolvers: list[tuple[str, str]]) -> tuple[bool, str]:
    """Update Windows hosts file and NRPT wildcard DNS rules, then flush DNS cache."""
    if os.name != "nt":
        return False, "Windows hosts/NRPT sync is only supported on Windows."
    if not is_admin():
        return False, "Administrator privileges required for hosts & NRPT changes."

    try:
        existing = WINDOWS_HOSTS_PATH.read_text(encoding="utf-8", errors="ignore") if WINDOWS_HOSTS_PATH.exists() else ""
        desired = render_managed_hosts(existing, entries)
        if desired != existing:
            WINDOWS_HOSTS_PATH.write_text(desired, encoding="utf-8")
    except OSError as exc:
        return False, f"Failed to write hosts file: {exc}"

    # Sync NRPT rules (cleanly remove old Rabbit-managed rules first, then re-add valid ones)
    valid_res = [
        (domain.lstrip("."), dns_ip)
        for domain, dns_ip in resolvers
        if IPValidator.is_valid_resolver_suffix(domain) and IPValidator.is_valid_ipv4(dns_ip)
    ]
    ps_lines = [
        f"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object {{ $_.Comment -eq '{NRPT_COMMENT}' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue"
    ]
    for domain, dns_ip in valid_res:
        ps_lines.append(
            f"Add-DnsClientNrptRule -Namespace '.{domain}' -NameServers @('{dns_ip}') -Comment '{NRPT_COMMENT}' -ErrorAction SilentlyContinue | Out-Null"
        )
    rc, out = _run_ps("; ".join(ps_lines), timeout=20)
    _run(["ipconfig", "/flushdns"], timeout=10)

    if rc == 0:
        return True, f"Updated hosts ({len(entries)}) & NRPT DNS rules ({len(valid_res)})."
    return False, out or f"NRPT sync returned code {rc}."


@dataclass
class AppConnection:
    ip: str
    port: str
    proto: str
    host: str = ""
    route_desc: str = ""
    is_on_vpn: bool = False


@dataclass
class ScannedApp:
    pid: int
    name: str
    connections: list[AppConnection]

    @property
    def unique_ip_count(self) -> int:
        return len({c.ip for c in self.connections})


def parse_tasklist_csv(raw_csv: str) -> dict[int, str]:
    """Parse `tasklist /FO CSV /NH` output into {pid: image_name}."""
    pid_map: dict[int, str] = {}
    reader = csv.reader(io.StringIO(raw_csv))
    for row in reader:
        if len(row) >= 2:
            name = row[0].strip()
            pid_s = row[1].strip()
            if pid_s.isdigit():
                pid_map[int(pid_s)] = name
    return pid_map


def parse_netstat_tcp(raw_out: str) -> list[tuple[int, str, str]]:
    """Parse `netstat -ano -p TCP` established connections into [(pid, remote_ip, remote_port)]."""
    results: list[tuple[int, str, str]] = []
    for line in raw_out.splitlines():
        cols = line.split()
        if len(cols) < 5 or cols[0].upper() != "TCP":
            continue
        state = cols[3].upper()
        if state != "ESTABLISHED":
            continue
        remote = cols[2]
        pid_s = cols[4]
        if ":" not in remote or not pid_s.isdigit():
            continue
        remote_ip, remote_port = remote.rsplit(":", 1)
        if not IPValidator.is_valid_ipv4(remote_ip):
            continue
        if remote_ip.startswith(("127.", "0.", "169.254.")):
            continue
        results.append((int(pid_s), remote_ip, remote_port))
    return results


def scan_running_apps(wifi_dev: str = "", lan_dev: str = "") -> list[ScannedApp]:
    """Scan active established IPv4 TCP connections on Windows using `netstat` + `tasklist`."""
    if os.name != "nt":
        return []
    _, task_out = _run(["tasklist", "/FO", "CSV", "/NH"], timeout=10)
    pid_names = parse_tasklist_csv(task_out)

    rc, net_out = _run(["netstat", "-ano", "-p", "TCP"], timeout=10)
    if rc != 0:
        return []

    grouped: dict[int, tuple[str, list[AppConnection], set[str]]] = {}
    route_cache: dict[str, tuple[str, bool]] = {}

    def _badge(ip: str) -> tuple[str, bool]:
        if ip in route_cache:
            return route_cache[ip]
        _, dev = inspect_route(ip)
        if dev and _is_vpn_adapter(dev, ""):
            res = (f"VPN ({dev})", True)
        elif wifi_dev and dev.lower() == wifi_dev.lower():
            res = (f"Wi-Fi ({dev})", False)
        elif lan_dev and dev.lower() == lan_dev.lower():
            res = (f"LAN ({dev})", False)
        else:
            res = (dev or "Unknown", False)
        route_cache[ip] = res
        return res

    for pid, remote_ip, remote_port in parse_netstat_tcp(net_out):
        if pid == 0:
            continue
        key = f"{remote_ip}:{remote_port}"
        name = pid_names.get(pid, f"PID {pid}")
        if pid not in grouped:
            grouped[pid] = (name, [], set())
        if key in grouped[pid][2]:
            continue
        grouped[pid][2].add(key)
        desc, on_vpn = _badge(remote_ip)
        grouped[pid][1].append(
            AppConnection(ip=remote_ip, port=remote_port, proto="TCP", route_desc=desc, is_on_vpn=on_vpn)
        )

    apps = [ScannedApp(pid=pid, name=val[0], connections=val[1]) for pid, val in grouped.items()]
    apps.sort(key=lambda a: (-a.unique_ip_count, a.name.lower()))
    return apps


def compare_versions(remote: str, local: str) -> bool:
    def _parts(v: str) -> list[int]:
        clean = v.strip().lstrip("vV")
        # Ignore pre-release suffixes for numeric comparison
        clean = clean.split("-", 1)[0]
        return [int(x) for x in clean.split(".") if x.isdigit()]

    r, l = _parts(remote), _parts(local)
    for i in range(max(len(r), len(l))):
        rv = r[i] if i < len(r) else 0
        lv = l[i] if i < len(l) else 0
        if rv != lv:
            return rv > lv
    return False


def check_latest_release() -> Optional[dict]:
    url = f"https://api.github.com/repos/{REPO_SLUG}/releases/latest"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"RabbitNetworkSplitter-Windows/{__version__}",
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    tag = str(data.get("tag_name", ""))
    if not tag:
        return None
    html_url = str(data.get("html_url", f"https://github.com/{REPO_SLUG}/releases"))
    notes = str(data.get("body", ""))
    is_newer = compare_versions(tag, __version__)
    return {"tag": tag, "url": html_url, "notes": notes, "is_newer": is_newer}
