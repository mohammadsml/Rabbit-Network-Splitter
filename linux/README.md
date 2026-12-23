# Rabbit Network Splitter — Linux Edition

> **Cross-platform PySide6 (Qt6) port** of [Rabbit Network Splitter](https://github.com/mohammadsml/Rabbit-Network-Splitter) matching the macOS UI, features, and JSON backup schema (`RabbitBackup`).

<p align="center">
  <b>English</b> • <a href="#راهنمای-فارسی">فارسی</a>
</p>

---

## Features

- **Per-target Split Routing**: Route specific IPv4 addresses, CIDRs, domains, and wildcard domains (`*.ir`, `*.example.com`) over **Wi-Fi**, **LAN**, or **VPN**.
- **Custom DNS & Wildcard Split-DNS**: Manage a custom DNS server list (auto-detects active Wi-Fi/LAN DHCP DNS), sync managed `/etc/hosts` entries, and write NetworkManager `dnsmasq` rules for wildcard domains (`server=/suffix/dns_ip`).
- **GeoIP Country Bypass**: Download and cache aggregated IPv4 country CIDR blocks (`ipdeny.com`) and bypass entire countries with one click (Iran, China, Russia, Turkey, UAE, Germany, UK, US, or any 2-letter ISO code).
- **Profiles & Cross-Platform Backup**: Create multiple profiles (e.g. Home / Office) and export/import JSON backups **100% compatible with the macOS app**.
- **Scan Running Apps**: Inspect active established IPv4 TCP connections (`ss -t4 -n -p -H state established`) and import selected IPs into your rules.
- **No-Password Mode (Optional)**: One-time setup via `pkexec` installs `/usr/local/bin/rabbit-dns-sync` and a scoped `/etc/sudoers.d/rabbit-network-splitter` rule so route updates run without repeated password prompts.
- **System Tray, Themes & Auto-Update Check**: Dark & Light themes with warm terracotta accent, minimize-to-tray on close, `--background` startup flag, and serverless GitHub Releases update checker.

## System Requirements

- Python `3.10+`
- `iproute2` (`ip` and `ss`)
- Optional (recommended): `network-manager` (`nmcli` + `dnsmasq`), `dnsutils` / `bind-utils` (`dig`), `systemd-resolved` (`resolvectl`), `policykit-1` / `polkit` (`pkexec`)

### Install system packages

**Ubuntu / Debian:**
```bash
sudo apt update
sudo apt install -y python3 python3-venv iproute2 dnsutils network-manager policykit-1 libegl1 libxcb-cursor0
```

**Fedora:**
```bash
sudo dnf install -y python3 iproute bind-utils NetworkManager polkit
```

**Arch Linux:**
```bash
sudo pacman -S --needed python iproute2 bind networkmanager polkit
```

## Quick Install & Run

```bash
git clone -b linux https://github.com/mohammadsml/Rabbit-Network-Splitter.git
cd Rabbit-Network-Splitter/linux
chmod +x install.sh run.sh
./install.sh
```

To also start minimized in the system tray on login:

```bash
./install.sh --autostart
```

Run directly:

```bash
./run.sh
```

## Config & Logs Location

Follows XDG Base Directory spec (`~/.config/rabbit-network-splitter/`):
- `profiles.json` — profiles, rules, DNS servers, GeoIP rules
- `settings.json` — theme, manual gateway, UI preferences
- `geoip/` — cached `ipdeny.com` country `.zone` files
- `app.log` — activity log

## Running Tests

```bash
python3 -m py_compile rabbit_linux/*.py tests/test_core.py
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

---

<div dir="rtl" align="right">

<h2 id="راهنمای-فارسی">راهنمای فارسی — نسخه لینوکس Rabbit Network Splitter</h2>

نسخه لینوکس **Rabbit Network Splitter** با **PySide6 (Qt6)** طراحی شده تا دقیقاً همان رابط کاربری (تم تیره و روشن)، امکانات و فرمت بکاپ JSON نسخه macOS را داشته باشد.

### امکانات کلیدی
- مسیریابی انتخابی برای **IPv4**، رنج‌های **CIDR**، دامنه‌ها و وایلدکاردها (مثل `*.ir` یا `*.example.com`) از روی **Wi-Fi**، **LAN** یا **VPN**.
- مدیریت لیست **DNS** سفارشی، تشخیص خودکار DNS وای‌فای/لن، همگام‌سازی بلاک اختصاصی `/etc/hosts` و ساخت فایل `dnsmasq` برای دامنه‌های وایلدکارد.
- بخش **GeoIP Country Bypass** برای دانلود و کش کردن رنج IPv4 کشورها از `ipdeny.com` و بایپس یک‌کلیکی کشورها (ایران، چین، روسیه، ترکیه و ...).
- **پروفایل‌ها و بکاپ مشترک با macOS**: خروجی/ورودی JSON کاملاً سازگار با نسخه مک است.
- **اسکن اپلیکیشن‌های در حال اجرا** (`ss`) برای دیدن IPهای فعال و اضافه کردن آن‌ها به لیست قوانین.
- حالت **No-Password** (اختیاری) با یک‌بار تایید `pkexec` برای اعمال سریع بدون درخواست مداوم رمز.
- آیکون **System Tray**، پشتیبانی از `--background` و بررسی آپدیت از GitHub Releases.

### نصب و اجرا (Ubuntu / Debian)
</div>

```bash
sudo apt update
sudo apt install -y python3 python3-venv iproute2 dnsutils network-manager policykit-1 libegl1 libxcb-cursor0

git clone -b linux https://github.com/mohammadsml/Rabbit-Network-Splitter.git
cd Rabbit-Network-Splitter/linux
chmod +x install.sh run.sh
./install.sh
```

<div dir="rtl" align="right">

برای اجرای خودکار در پس‌زمینه هنگام ورود به سیستم:
</div>

```bash
./install.sh --autostart
```

<div dir="rtl" align="right">

فایل‌های تنظیمات و لاگ در مسیر `~/.config/rabbit-network-splitter/` ذخیره می‌شوند.

</div>
