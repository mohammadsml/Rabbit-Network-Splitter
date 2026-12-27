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
KILL_SWITCH_GROUP = "RabbitKillSwitch"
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


def get_adapter_meta_map() -> dict[str, dict]:
    """Return mapping of adapter name -> {ifIndex, desc, media, virtual}."""
    if os.name != "nt":
        return {}
    ps = (
        "Get-NetAdapter -ErrorAction SilentlyContinue | "
        "Select-Object Name,ifIndex,InterfaceDescription,PhysicalMediaType,Virtual | "
        "ConvertTo-Json -Compress"
    )
    rc, out = _run_ps(ps, timeout=10)
    if rc != 0 or not out:
        return {}
    try:
        data = json.loads(out)
        items = [data] if isinstance(data, dict) else (data if isinstance(data, list) else [])
        meta: dict[str, dict] = {}
        for i in items:
            if not isinstance(i, dict) or not i.get("Name"):
                continue
            meta[str(i["Name"])] = {
                "ifIndex": int(i.get("ifIndex", 0) or 0),
                "desc": str(i.get("InterfaceDescription") or ""),
                "media": str(i.get("PhysicalMediaType") or ""),
                "virtual": bool(i.get("Virtual", False)),
            }
        return meta
    except Exception:
        return {}


def is_vpn_interface(name: str, meta_map: Optional[dict[str, dict]] = None) -> bool:
    """Detect whether a Windows interface is a VPN adapter using both alias and description."""
    if not name:
        return False
    desc = ""
    if meta_map and name in meta_map:
        desc = str(meta_map[name].get("desc") or "")
        if _is_vpn_adapter(name, desc):
            return True
        if meta_map[name].get("virtual") and "bluetooth" not in f"{name} {desc}".lower() and "hyper-v" not in f"{name} {desc}".lower():
            return "vpn" in f"{name} {desc}".lower() or "tap" in f"{name} {desc}".lower() or "tun" in f"{name} {desc}".lower()
    return _is_vpn_adapter(name, desc)


def get_adapter_bytes_map() -> dict[str, tuple[int, int]]:
    """Return {adapter_name: (received_bytes, sent_bytes)} via Get-NetAdapterStatistics."""
    if os.name != "nt":
        return {}
    ps = (
        "Get-NetAdapterStatistics -ErrorAction SilentlyContinue | "
        "Select-Object Name,ReceivedBytes,SentBytes | ConvertTo-Json -Compress"
    )
    rc, out = _run_ps(ps, timeout=8)
    if rc != 0 or not out:
        return {}
    try:
        data = json.loads(out)
        items = [data] if isinstance(data, dict) else (data if isinstance(data, list) else [])
        res: dict[str, tuple[int, int]] = {}
        for i in items:
            if not isinstance(i, dict) or not i.get("Name"):
                continue
            rx = int(i.get("ReceivedBytes", 0) or 0)
            tx = int(i.get("SentBytes", 0) or 0)
            res[str(i["Name"])] = (rx, tx)
        return res
    except Exception:
        return {}


def list_static_routes() -> list[str]:
    """Return IPv4 static route CIDR prefixes added on Windows (excluding default/loopback/multicast)."""
    if os.name != "nt":
        return []
    ps = (
        "Get-NetRoute -AddressFamily IPv4 -Protocol NetMgmt -ErrorAction SilentlyContinue | "
        "Where-Object { $_.DestinationPrefix -ne '0.0.0.0/0' -and $_.DestinationPrefix -notmatch '^(127|224|239|255)\\.' } | "
        "Select-Object -ExpandProperty DestinationPrefix"
    )
    rc, out = _run_ps(ps, timeout=10)
    if rc != 0 or not out:
        return []
    prefixes: list[str] = []
    seen: set[str] = set()
    for line in out.splitlines():
        p = line.strip()
        if p and IPValidator.is_valid_target(p) and p not in seen:
            seen.add(p)
            prefixes.append(p)
    return prefixes


def _get_if_index_map() -> dict[str, int]:
    """Return mapping of adapter name -> Windows interface index."""
    meta = get_adapter_meta_map()
    return {name: info["ifIndex"] for name, info in meta.items() if info.get("ifIndex")}


def inspect_route(ip: str) -> tuple[str, str]:
    """Return (gateway, interface_alias) used by Windows for destination `ip`."""
    res = inspect_routes_batch([ip])
    return res.get(ip, ("", ""))


def inspect_routes_batch(ips: list[str]) -> dict[str, tuple[str, str]]:
    """Batch-query Windows routing table for multiple IPv4 destinations in a single PowerShell call."""
    if os.name != "nt":
        return {}
    valid_ips = sorted({ip.strip() for ip in ips if IPValidator.is_valid_ipv4(ip)})
    if not valid_ips:
        return {}
    ip_list_ps = ",".join(f"'{ip}'" for ip in valid_ips)
    ps = (
        f"$ips = @({ip_list_ps}); "
        "$out = foreach ($ip in $ips) { "
        "  $r = Find-NetRoute -RemoteIPAddress $ip -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix } | Select-Object -First 1; "
        "  if ($r) { [PSCustomObject]@{ IP = $ip; NextHop = [string]$r.NextHop; InterfaceAlias = [string]$r.InterfaceAlias } } "
        "}; "
        "$out | ConvertTo-Json -Compress"
    )
    rc, out = _run_ps(ps, timeout=20)
    if rc != 0 or not out:
        return {}
    try:
        data = json.loads(out)
        items = [data] if isinstance(data, dict) else (data if isinstance(data, list) else [])
        res: dict[str, tuple[str, str]] = {}
        for i in items:
            if isinstance(i, dict) and i.get("IP"):
                res[str(i["IP"])] = (str(i.get("NextHop") or ""), str(i.get("InterfaceAlias") or ""))
        return res
    except Exception:
        return {}


def count_static_routes() -> int:
    if os.name != "nt":
        return 0
    return len(list_static_routes())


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
        if mask != "255.255.255.255":
            return ["route", "DELETE", network, "MASK", mask]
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
        "$ErrorActionPreference = 'Stop'",
        f"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object {{ $_.Comment -eq '{NRPT_COMMENT}' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue",
    ]
    for domain, dns_ip in valid_res:
        ps_lines.append(
            f"Add-DnsClientNrptRule -Namespace '.{domain}' -NameServers @('{dns_ip}') -Comment '{NRPT_COMMENT}' | Out-Null"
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
    exe_path: str = ""

    @property
    def unique_ip_count(self) -> int:
        return len({c.ip for c in self.connections})


def get_process_exe_map() -> dict[int, str]:
    """Return {pid: full_exe_path} for running Windows processes in a single PowerShell call."""
    if os.name != "nt":
        return {}
    ps = (
        "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | "
        "Where-Object { $_.ExecutablePath } | "
        "Select-Object ProcessId,ExecutablePath | ConvertTo-Json -Compress"
    )
    rc, out = _run_ps(ps, timeout=10)
    if rc != 0 or not out:
        return {}
    try:
        data = json.loads(out)
        items = [data] if isinstance(data, dict) else (data if isinstance(data, list) else [])
        res: dict[int, str] = {}
        for i in items:
            if isinstance(i, dict) and i.get("ProcessId") and i.get("ExecutablePath"):
                res[int(i["ProcessId"])] = str(i["ExecutablePath"])
        return res
    except Exception:
        return {}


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


def resolve_app_ips(app_name: str) -> list[str]:
    """Return sorted unique active remote IPv4 addresses for all PIDs matching `app_name`."""
    if os.name != "nt" or not app_name.strip():
        return []
    target_l = app_name.strip().lower()
    _, task_out = _run(["tasklist", "/FO", "CSV", "/NH"], timeout=10)
    pid_names = parse_tasklist_csv(task_out)
    target_pids = {pid for pid, name in pid_names.items() if name.lower() == target_l}
    if not target_pids:
        return []
    rc, net_out = _run(["netstat", "-ano", "-p", "TCP"], timeout=10)
    if rc != 0:
        return []
    ips = sorted({ip for pid, ip, _ in parse_netstat_tcp(net_out) if pid in target_pids})
    return ips


def scan_running_apps(wifi_dev: str = "", lan_dev: str = "") -> list[ScannedApp]:
    """Scan active established IPv4 TCP connections on Windows using `netstat` + `tasklist`."""
    if os.name != "nt":
        return []
    _, task_out = _run(["tasklist", "/FO", "CSV", "/NH"], timeout=10)
    pid_names = parse_tasklist_csv(task_out)

    rc, net_out = _run(["netstat", "-ano", "-p", "TCP"], timeout=10)
    if rc != 0:
        return []

    parsed_conns = [(pid, ip, port) for pid, ip, port in parse_netstat_tcp(net_out) if pid != 0]
    unique_ips = sorted({ip for _, ip, _ in parsed_conns})
    meta_map = get_adapter_meta_map()
    exe_map = get_process_exe_map()
    route_map = inspect_routes_batch(unique_ips) if unique_ips else {}

    # Group by process name (case-insensitive) so multi-process apps like chrome.exe stay clean
    grouped: dict[str, tuple[int, str, str, list[AppConnection], set[str]]] = {}
    badge_cache: dict[str, tuple[str, bool]] = {}

    def _badge(ip: str) -> tuple[str, bool]:
        if ip in badge_cache:
            return badge_cache[ip]
        _, dev = route_map.get(ip, ("", ""))
        if dev and is_vpn_interface(dev, meta_map):
            res = (f"VPN ({dev})", True)
        elif wifi_dev and dev.lower() == wifi_dev.lower():
            res = ("Wi-Fi" if dev.lower() == "wi-fi" else f"Wi-Fi ({dev})", False)
        elif lan_dev and dev.lower() == lan_dev.lower():
            res = ("LAN" if dev.lower() in ("lan", "ethernet") else f"LAN ({dev})", False)
        else:
            res = (dev or "Unknown", False)
        badge_cache[ip] = res
        return res

    for pid, remote_ip, remote_port in parsed_conns:
        name = pid_names.get(pid, f"PID {pid}")
        gkey = name.lower()
        exe_path = exe_map.get(pid, "")
        if gkey not in grouped:
            grouped[gkey] = (pid, name, exe_path, [], set())
        elif not grouped[gkey][2] and exe_path:
            g_pid, g_name, _, g_conns, g_seen = grouped[gkey]
            grouped[gkey] = (g_pid, g_name, exe_path, g_conns, g_seen)

        conn_key = f"{remote_ip}:{remote_port}"
        if conn_key in grouped[gkey][4]:
            continue
        grouped[gkey][4].add(conn_key)
        desc, on_vpn = _badge(remote_ip)
        grouped[gkey][3].append(
            AppConnection(ip=remote_ip, port=remote_port, proto="TCP", route_desc=desc, is_on_vpn=on_vpn)
        )

    apps = [ScannedApp(pid=val[0], name=val[1], connections=val[3], exe_path=val[2]) for val in grouped.values()]
    apps.sort(key=lambda a: (-a.unique_ip_count, a.name.lower()))
    return apps


def is_kill_switch_active() -> bool:
    """Return True if any RabbitKillSwitch Windows Firewall rule is currently installed."""
    if os.name != "nt":
        return False
    ps = f"if (Get-NetFirewallRule -Group '{KILL_SWITCH_GROUP}' -ErrorAction SilentlyContinue) {{ 'ON' }} else {{ 'OFF' }}"
    rc, out = _run_ps(ps, timeout=8)
    return rc == 0 and out.strip().upper() == "ON"


def sync_per_rule_kill_switch(
    blocked_targets: list[str],
    wifi_dev: str = "",
    lan_dev: str = "",
) -> tuple[bool, str]:
    """Sync per-rule Kill Switch Windows Firewall rules blocking ONLY `blocked_targets` on Wi-Fi/LAN.

    Does NOT block general Internet or VPN tunnel traffic (OpenVPN/WireGuard stay untouched).
    """
    if os.name != "nt":
        return False, "Windows Firewall Kill Switch is only supported on Windows."
    if not is_admin():
        return False, "Administrator privileges required for per-rule Kill Switch."

    valid_targets: list[str] = []
    seen: set[str] = set()
    for t in blocked_targets:
        norm = IPValidator.normalize_target(t)
        if norm and norm not in seen:
            seen.add(norm)
            valid_targets.append(norm)

    ps_lines = [
        "$ErrorActionPreference = 'Stop'",
        f"Get-NetFirewallRule -Group '{KILL_SWITCH_GROUP}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
    ]
    if not valid_targets:
        rc, out = _run_ps("; ".join(ps_lines), timeout=15)
        if rc == 0:
            return True, "Per-rule Kill Switch cleared."
        return False, out or f"Failed to clear Kill Switch (code {rc})."

    devs: list[str] = []
    for d in (wifi_dev, lan_dev):
        clean = d.strip()
        if clean and clean not in devs:
            devs.append(clean)
    if not devs:
        return False, "No active Wi-Fi or LAN adapter detected for Kill Switch."

    # Chunk targets so PowerShell arguments stay clean and fast
    chunk_size = 150
    for d in devs:
        safe_d = d.replace("'", "''")
        for idx in range(0, len(valid_targets), chunk_size):
            chunk = valid_targets[idx : idx + chunk_size]
            addr_arr = ",".join(f"'{ip}'" for ip in chunk)
            part = (idx // chunk_size) + 1
            ps_lines.append(
                f"New-NetFirewallRule -Group '{KILL_SWITCH_GROUP}' "
                f"-DisplayName 'RabbitKillSwitch - {safe_d} (#{part})' "
                f"-Direction Outbound -Action Block -InterfaceAlias '{safe_d}' "
                f"-RemoteAddress @({addr_arr}) -Profile Any | Out-Null"
            )

    rc, out = _run_ps("; ".join(ps_lines), timeout=25)
    if rc == 0:
        return True, f"Per-rule Kill Switch active for {len(valid_targets)} target(s) on {', '.join(devs)}."
    return False, out or f"Failed to sync per-rule Kill Switch (code {rc})."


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
