"""Linux networking backend for Rabbit Network Splitter.

Supports:
- Wi-Fi / LAN interface, gateway, and DHCP DNS detection (`ip`, `nmcli`, `resolvectl`)
- Static route management (`ip route replace` / `ip route del` / `ip -batch`)
- Split-DNS & Wildcard DNS (`*.ir`, `*.example.com`) via `systemd-resolved` and managed `/etc/hosts`
- Running app active IPv4 connection scanning (`ss -tunpH`, fallback `lsof -i4 -n -P`)
- One-time passwordless setup (`/etc/sudoers.d/rabbit-network-splitter` + `/usr/local/bin/rabbit-dns-sync`)
- Serverless GitHub Releases update checker
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from . import REPO_SLUG, __version__
from .models import IPValidator, NetworkEndpoint

HOSTS_BEGIN = "# BEGIN WiFiBypass"
HOSTS_END = "# END WiFiBypass"
DNS_HELPER_PATH = "/usr/local/bin/rabbit-dns-sync"
SUDOERS_PATH = "/etc/sudoers.d/rabbit-network-splitter"


def _run(cmd: list[str], timeout: int = 10) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return -1, str(exc)


def ip_binary() -> str:
    return shutil.which("ip") or "/usr/sbin/ip"


def is_root() -> bool:
    return os.geteuid() == 0


def has_passwordless_mode() -> bool:
    if is_root():
        return True
    if not Path(DNS_HELPER_PATH).exists():
        return False
    ip_bin = ip_binary()
    rc1, _ = _run(["sudo", "-n", "-l", ip_bin])
    rc2, _ = _run(["sudo", "-n", "-l", DNS_HELPER_PATH])
    return rc1 == 0 and rc2 == 0


def detect_endpoints() -> tuple[Optional[NetworkEndpoint], Optional[NetworkEndpoint]]:
    """Detect active Wi-Fi and Ethernet interfaces, their gateways, and DHCP DNS."""
    ip_bin = ip_binary()
    rc, route_out = _run([ip_bin, "-4", "route", "show", "default"])
    gateways: dict[str, str] = {}
    if rc == 0:
        for line in route_out.splitlines():
            parts = line.split()
            if "via" in parts and "dev" in parts:
                try:
                    gw = parts[parts.index("via") + 1]
                    dev = parts[parts.index("dev") + 1]
                    if IPValidator.is_valid_ipv4(gw) and dev not in gateways:
                        gateways[dev] = gw
                except (ValueError, IndexError):
                    pass

    # Discover device types via /sys/class/net (works on every Linux distro, even without NetworkManager)
    wifi: Optional[NetworkEndpoint] = None
    lan_candidates: list[NetworkEndpoint] = []

    net_dir = Path("/sys/class/net")
    if net_dir.exists():
        for entry in sorted(net_dir.iterdir()):
            dev = entry.name
            if dev == "lo" or dev.startswith(("tun", "tap", "wg", "docker", "br-", "veth", "virbr")):
                continue
            is_wifi = (entry / "wireless").exists() or dev.startswith(("wl", "wlan"))
            is_lan = not is_wifi and (dev.startswith(("en", "eth")) or (entry / "device").exists())
            gw = gateways.get(dev, "")
            dns = detect_interface_dns(dev, fallback_gw=gw)
            if is_wifi and wifi is None:
                wifi = NetworkEndpoint(kind="wifi", service_name="Wi-Fi", device=dev, gateway=gw, dns_ip=dns)
            elif is_lan:
                lan_candidates.append(
                    NetworkEndpoint(kind="lan", service_name="LAN", device=dev, gateway=gw, dns_ip=dns)
                )

    lan = next((c for c in lan_candidates if c.is_active), lan_candidates[0] if lan_candidates else None)
    return wifi, lan


def detect_interface_dns(device: str, fallback_gw: str = "") -> str:
    if shutil.which("nmcli"):
        rc, out = _run(["nmcli", "-t", "-f", "IP4.DNS", "device", "show", device])
        if rc == 0:
            for line in out.splitlines():
                if ":" in line:
                    val = line.split(":", 1)[1].strip()
                    if IPValidator.is_valid_ipv4(val):
                        return val
    if shutil.which("resolvectl"):
        rc, out = _run(["resolvectl", "dns", device])
        if rc == 0:
            for token in out.split():
                if IPValidator.is_valid_ipv4(token):
                    return token
    return fallback_gw if IPValidator.is_valid_ipv4(fallback_gw) else ""


def inspect_route(ip: str) -> tuple[str, str]:
    """Return (gateway, interface) used by the Linux kernel for destination `ip`."""
    if not IPValidator.is_valid_ipv4(ip):
        return "", ""
    rc, out = _run([ip_binary(), "-4", "route", "get", ip])
    if rc != 0:
        return "", ""
    parts = out.split()
    gw = ""
    dev = ""
    if "via" in parts:
        try:
            gw = parts[parts.index("via") + 1]
        except (ValueError, IndexError):
            pass
    if "dev" in parts:
        try:
            dev = parts[parts.index("dev") + 1]
        except (ValueError, IndexError):
            pass
    return gw, dev


def count_static_routes() -> int:
    rc, out = _run([ip_binary(), "-4", "route", "show", "proto", "static"])
    if rc != 0:
        return 0
    return sum(1 for line in out.splitlines() if line.strip() and not line.startswith("default "))


def resolve_ipv4(domain: str, dns_ip: Optional[str] = None) -> list[str]:
    if dns_ip and IPValidator.is_valid_ipv4(dns_ip) and shutil.which("dig"):
        rc, out = _run(["dig", f"@{dns_ip}", "+short", "+time=2", "+tries=1", domain], timeout=5)
        if rc == 0:
            ips: list[str] = []
            for line in out.splitlines():
                t = line.strip()
                if IPValidator.is_valid_ipv4(t) and t not in ips:
                    ips.append(t)
            if ips:
                return ips
        return []

    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM)
        ips = []
        for info in infos:
            ip = info[4][0]
            if IPValidator.is_valid_ipv4(ip) and ip not in ips:
                ips.append(ip)
        return ips
    except OSError:
        return []


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def strip_managed_hosts_block(content: str) -> str:
    lines = content.splitlines()
    out: list[str] = []
    inside = False
    for line in lines:
        s = line.strip()
        if s == HOSTS_BEGIN:
            inside = True
            continue
        if s == HOSTS_END:
            inside = False
            continue
        if not inside:
            out.append(line)
    return "\n".join(out).rstrip() + "\n"


def build_hosts_content(original: str, entries: list[str]) -> str:
    base = strip_managed_hosts_block(original)
    if not entries:
        return base
    block = "\n".join([HOSTS_BEGIN] + entries + [HOSTS_END])
    return base.rstrip() + "\n\n" + block + "\n"


def execute_route_batch(lines: list[str]) -> tuple[bool, str]:
    """Execute `ip -batch` commands via root, passwordless sudo -n, or pkexec."""
    if not lines:
        return True, ""
    ip_bin = ip_binary()
    with tempfile.NamedTemporaryFile("w", prefix="rabbit-routes-", suffix=".batch", delete=False) as tf:
        tf.write("\n".join(lines) + "\n")
        batch_path = tf.name
    try:
        if is_root():
            rc, out = _run([ip_bin, "-batch", batch_path], timeout=30)
        elif has_passwordless_mode():
            rc, out = _run(["sudo", "-n", ip_bin, "-batch", batch_path], timeout=30)
        elif shutil.which("pkexec"):
            rc, out = _run(["pkexec", ip_bin, "-batch", batch_path], timeout=60)
        else:
            rc, out = _run(["sudo", ip_bin, "-batch", batch_path], timeout=60)
        return rc == 0, out
    finally:
        try:
            os.unlink(batch_path)
        except OSError:
            pass


def sync_hosts_and_dns(entries: list[str], resolvers: list[tuple[str, str]]) -> tuple[bool, str]:
    """Update managed `/etc/hosts` block and apply per-domain DNS via `resolvectl`."""
    hosts_path = Path("/etc/hosts")
    try:
        original = hosts_path.read_text(encoding="utf-8")
    except OSError as exc:
        return False, f"Could not read /etc/hosts: {exc}"

    desired_hosts = build_hosts_content(original, entries)
    hosts_changed = desired_hosts != original

    stage = Path(tempfile.mkdtemp(prefix="rabbit-dns-stage-"))
    try:
        if hosts_changed:
            (stage / "hosts").write_text(desired_hosts, encoding="utf-8")
        res_lines = [f"{domain} {dns_ip}" for domain, dns_ip in resolvers if IPValidator.is_valid_resolver_suffix(domain) and IPValidator.is_valid_ipv4(dns_ip)]
        (stage / "resolvers.txt").write_text("\n".join(res_lines) + ("\n" if res_lines else ""), encoding="utf-8")

        if is_root() and Path(DNS_HELPER_PATH).exists():
            rc, out = _run([DNS_HELPER_PATH, str(stage)], timeout=20)
        elif has_passwordless_mode():
            rc, out = _run(["sudo", "-n", DNS_HELPER_PATH, str(stage)], timeout=20)
        elif Path(DNS_HELPER_PATH).exists() and shutil.which("pkexec"):
            rc, out = _run(["pkexec", DNS_HELPER_PATH, str(stage)], timeout=60)
        else:
            # Inline fallback via pkexec or sudo when helper is not yet installed
            script = _build_dns_helper_script()
            tmp_script = stage / "sync.sh"
            tmp_script.write_text(script, encoding="utf-8")
            os.chmod(tmp_script, 0o755)
            runner = ["pkexec"] if shutil.which("pkexec") else ["sudo"]
            rc, out = _run(runner + ["/bin/sh", str(tmp_script), str(stage)], timeout=60)

        if rc == 0:
            return True, f"Updated /etc/hosts ({len(entries)}) & DNS rules ({len(res_lines)})."
        return False, out or f"DNS sync failed (exit {rc})"
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def _build_dns_helper_script() -> str:
    return """#!/bin/sh
set -e
STAGE="$1"
[ -d "$STAGE" ] || exit 1

if [ -f "$STAGE/hosts" ]; then
  cp "$STAGE/hosts" /etc/hosts
  chmod 644 /etc/hosts
fi

if command -v resolvectl >/dev/null 2>&1; then
  resolvectl flush-caches >/dev/null 2>&1 || true
fi

if [ -f "$STAGE/resolvers.txt" ] && [ -s "$STAGE/resolvers.txt" ]; then
  mkdir -p /etc/NetworkManager/dnsmasq.d 2>/dev/null || true
  if [ -d /etc/NetworkManager/dnsmasq.d ]; then
    OUT="/etc/NetworkManager/dnsmasq.d/99-rabbit-network-splitter.conf"
    echo "# Managed by Rabbit Network Splitter" > "$OUT"
    while read -r DOMAIN DNS_IP; do
      [ -n "$DOMAIN" ] && [ -n "$DNS_IP" ] && echo "server=/$DOMAIN/$DNS_IP" >> "$OUT"
    done < "$STAGE/resolvers.txt"
    chmod 644 "$OUT"
  fi
fi
"""


def install_passwordless_mode() -> tuple[bool, str]:
    """Install root-owned DNS helper and scoped sudoers file via pkexec."""
    user = os.environ.get("USER") or os.getlogin()
    if not re.match(r"^[a-zA-Z0-9._-]+$", user):
        return False, f"Unexpected username: {user}"

    ip_bin = ip_binary()
    with tempfile.NamedTemporaryFile("w", prefix="rabbit-setup-", suffix=".sh", delete=False) as tf:
        helper_body = _build_dns_helper_script()
        setup_script = f"""#!/bin/sh
set -e
mkdir -p /usr/local/bin
cat << 'HELPER_EOF' > {DNS_HELPER_PATH}
{helper_body}
HELPER_EOF
chown root:root {DNS_HELPER_PATH}
chmod 0755 {DNS_HELPER_PATH}

umask 0277
cat << 'SUDO_EOF' > {SUDOERS_PATH}.tmp
{user} ALL=(ALL) NOPASSWD: {ip_bin}, {DNS_HELPER_PATH}
SUDO_EOF
visudo -cf {SUDOERS_PATH}.tmp
mv {SUDOERS_PATH}.tmp {SUDOERS_PATH}
chmod 0440 {SUDOERS_PATH}
"""
        tf.write(setup_script)
        setup_path = tf.name

    try:
        os.chmod(setup_path, 0o755)
        runner = [] if is_root() else (["pkexec"] if shutil.which("pkexec") else ["sudo"])
        rc, out = _run(runner + ["/bin/sh", setup_path], timeout=60)
        return rc == 0, out or ("No-Password mode enabled!" if rc == 0 else "Setup cancelled or failed.")
    finally:
        try:
            os.unlink(setup_path)
        except OSError:
            pass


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


def scan_running_apps(wifi_dev: str = "", lan_dev: str = "") -> list[ScannedApp]:
    """Scan active established IPv4 TCP connections using `ss -tunpH` (fallback `lsof`)."""
    grouped: dict[int, tuple[str, list[AppConnection], set[str]]] = {}
    route_cache: dict[str, tuple[str, bool]] = {}

    def _badge(ip: str) -> tuple[str, bool]:
        if ip in route_cache:
            return route_cache[ip]
        _, dev = inspect_route(ip)
        if dev.startswith(("tun", "tap", "wg", "utun")):
            res = (f"VPN ({dev})", True)
        elif wifi_dev and dev == wifi_dev:
            res = (f"Wi-Fi ({dev})", False)
        elif lan_dev and dev == lan_dev:
            res = (f"LAN ({dev})", False)
        else:
            res = (dev or "Unknown", False)
        route_cache[ip] = res
        return res

    if shutil.which("ss"):
        rc, out = _run(["ss", "-t4", "-n", "-p", "-H", "state", "established"])
        if rc == 0:
            proc_re = re.compile(r'\("([^"]+)",pid=(\d+)')
            for line in out.splitlines():
                cols = line.split()
                if len(cols) < 4:
                    continue
                remote = cols[3]
                if ":" not in remote:
                    continue
                remote_ip, remote_port = remote.rsplit(":", 1)
                if not IPValidator.is_valid_ipv4(remote_ip) or remote_ip.startswith(("127.", "0.", "169.254.")):
                    continue
                m = proc_re.search(line)
                name = m.group(1) if m else "Unknown"
                pid = int(m.group(2)) if m else 0
                if pid == 0:
                    continue
                key = f"{remote_ip}:{remote_port}"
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
            "User-Agent": f"RabbitNetworkSplitter-Linux/{__version__}",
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
