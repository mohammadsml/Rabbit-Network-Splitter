# Rabbit Network Splitter — Windows Beta (PySide6 / Qt6)

Beta build of **Rabbit Network Splitter** for **Windows 10 / 11 (x64)** on the `windows` branch.

## Features
- **Split-Routing (`Wi-Fi` / `LAN` / `VPN`)** via `route.exe` (`ADD` / `CHANGE` / `DELETE`)
- **Split-DNS & Wildcard DNS (`*.ir`, etc.)** via managed `C:\Windows\System32\drivers\etc\hosts` and Windows **NRPT (Name Resolution Policy Table)** rules
- **Run as Administrator (UAC once on launch)**: the packaged `.exe` embeds `--uac-admin` so Windows prompts once at startup and never asks again while routing or updating DNS/hosts
- **GeoIP Country Bypass** (`ipdeny.com` IPv4 CIDR zones)
- **Leak Check & Lookup** (IPv4/IPv6, STUN UDP leak test, DNS leak test, WHOIS/PTR)
- **System Tray Popover** (live public IP + flag, speeds, interface status)
- **Scan Running Apps** (`netstat -ano -p TCP` + `tasklist`)
- **Profiles & JSON Backup** (compatible with macOS & Linux)

## Running the Beta Release
1. Download `Rabbit-Network-Splitter-Windows-v1.9.2-beta.zip` from the GitHub pre-release page.
2. Extract and run `Rabbit-Network-Splitter-Windows.exe`.
3. Approve the single Windows **Administrator (UAC)** prompt on launch.

## Running from Source
```powershell
cd windows
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\run.bat
```

## Running Unit Tests
```powershell
python -m unittest discover -s windows/tests -v
```
