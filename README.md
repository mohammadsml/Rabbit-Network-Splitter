<p align="center">
  <img src="Resources/AppIcon.png" width="128" height="128" alt="Rabbit Network Splitter Icon" />
</p>

<h1 align="center">Rabbit Network Splitter</h1>

<p align="center">
  <strong>Cross-Platform Split-Routing, Split-DNS &amp; Leak Check Utility (macOS + Linux)</strong><br />
  Works with <strong>any VPN</strong> — ExpressVPN, OpenVPN, WireGuard, Cisco AnyConnect, FortiClient, and more.
</p>

<p align="center">
  <a href="https://github.com/mohammadsml/Rabbit-Network-Splitter/releases/latest">Download Latest Release (v1.9.2)</a> ·
  <a href="#english">English</a> ·
  <a href="#فارسی">فارسی</a> ·
  <a href="linux/README.md">Linux Guide</a>
</p>

<p align="center">
  <img src="screenshots/main-window-dark.png" width="880" alt="Rabbit Network Splitter Main Window" />
</p>

<p align="center">
  <img src="screenshots/cert-finder-dark.png" width="880" alt="Rabbit Network Splitter Certificate Finder" />
</p>

<p align="center">
  <img src="screenshots/scan-apps-dark.png" width="880" alt="Rabbit Network Splitter Scan Running Apps & Import IPs" />
</p>

---

<a id="english"></a>

## English

**Rabbit Network Splitter** is a lightweight, free split-routing and Split-DNS utility for **macOS** (native SwiftUI Universal binary: **Apple Silicon + Intel**, **macOS 13.0+**) and **Linux** (**PySide6 / Qt6**). It lets you route specific **IPs**, **CIDR subnets**, **domains**, **wildcard DNS suffixes** (`*.ir`, `*.example.com`), and **entire countries (GeoIP)** over **Wi-Fi**, **LAN**, or **VPN** — with built-in **Leak Check &amp; Lookup** and a **live Menu Bar / System Tray IP &amp; speed popover**.

> Tested and verified across **OpenVPN**, **ExpressVPN** (Lightway TCP/UDP &amp; other protocols), and standard `utun` / `tun` VPN connections. It is **not** tied to any single VPN provider.

### Key Features

- **Per-Rule Routing (`Wi-Fi` / `LAN` / `VPN`)**: Choose whether each IP, subnet, or domain bypasses your VPN via **Wi-Fi** or **LAN (Ethernet)**, or stays on **VPN**. Enabling the **VPN** switch disables custom DNS/bypass controls for that row and automatically cleans up old bypass entries.
- **Leak Check &amp; Lookup** *(New in v1.9.2)*:
  - **IPv4 &amp; IPv6 Identity**: Public IPv4, IPv6 reachability check, location, ASN/ISP, timezone, and Reverse DNS (PTR).
  - **WebRTC / STUN UDP Leak Test**: Native RFC 5389 STUN Binding Request over UDP (`stun.cloudflare.com:3478`) to verify UDP traffic doesn't leak outside your VPN.
  - **DNS Leak Test**: Resolves unique test hostnames via `bash.ws` to reveal which DNS resolvers actually handle your queries.
  - **IP / Domain Lookup &amp; WHOIS**: Inspect geolocation, ASN, PTR, concise WHOIS summary, and full raw WHOIS for any IP or domain.
- **Rich Menu Bar / System Tray Popover** *(New in v1.9.2)*: Click the rabbit icon in the top bar (or system tray on Linux) to view your **Public IPv4 + country flag** (with one-click copy), **Location**, **ASN/ISP**, **Timezone**, **IPv6 status**, live **Download / Upload** speeds with per-interface breakdown, **Internet via**, **Local IP**, **active Profile**, and **managed routes count**.
- **GeoIP Country Bypass (`Iran`, `China`, `Russia`, `Turkey`, `UAE`, `Germany`, `UK`, `US`, + custom ISO)**: Download and cache aggregated IPv4 CIDR zones (`ipdeny.com`) and route entire countries directly over **Wi-Fi** or **LAN** in one click.
- **Profiles &amp; Cross-Platform JSON Backup (`Export / Import`)**: Keep separate rule &amp; DNS sets for **Home**, **Office**, or **Travel**. Export all profiles to a single `.json` file and import them seamlessly between **macOS and Linux**.
- **Auto-Detected Network DNS + Custom DNS List**: Automatically reads active DHCP DNS servers for **Wi-Fi** and **LAN**, plus a reusable list of custom named DNS servers.
- **Split-DNS Override &amp; Wildcard DNS (`*.ir`, `*.example.com`)**: Manages `/etc/resolver/<suffix>` + `/etc/hosts` on macOS (and NetworkManager `dnsmasq` + `/etc/hosts` on Linux).
- **Scan Running Apps &amp; Import IPs**: Inspect active remote IPv4 connections of running apps (`lsof -i4` on macOS, `ss` on Linux) and import selected IPs in one click.
- **Full No-Password Mode (One-Time Setup)**: Installs a minimal root-owned helper (`/usr/local/bin/rabbit-dns-sync`) and a scoped `sudoers` rule (`visudo -cf`) strictly for route and DNS/hosts sync.
- **Auto-Apply &amp; Serverless GitHub Update Checker**: Optional debounced auto-apply + direct GitHub Releases update check.
- **Light / Dark / Auto Theme** &amp; **Persistent Activity Log**.

### Installation — macOS (Unsigned App)

1. Download **`Rabbit-Network-Splitter-v1.9.2-macOS.dmg`** (recommended) or `.zip` from the [Releases](https://github.com/mohammadsml/Rabbit-Network-Splitter/releases/latest) page.
2. Open the `.dmg` and drag **`Rabbit Network Splitter.app`** into **`/Applications`**.
3. Remove the quarantine attribute in Terminal once:

```bash
xattr -cr "/Applications/Rabbit Network Splitter.app"
```

4. Launch **Rabbit Network Splitter** from **Applications** or **Spotlight** (`Cmd + Space`).

> **Without Terminal:** Open the app once; if blocked, go to **System Settings → Privacy &amp; Security**, scroll down, and click **Open Anyway**.

### Installation — Linux (PySide6 / Qt6)

Download **`Rabbit-Network-Splitter-v1.9.2-Linux.tar.gz`** from [Releases](https://github.com/mohammadsml/Rabbit-Network-Splitter/releases/latest) (or clone the repo) and run:

```bash
# Ubuntu / Debian dependencies
sudo apt update
sudo apt install -y python3 python3-venv iproute2 dnsutils network-manager policykit-1 libegl1 libxcb-cursor0

tar -xzf Rabbit-Network-Splitter-v1.9.2-Linux.tar.gz
cd Rabbit-Network-Splitter-v1.9.2-Linux/linux
chmod +x install.sh run.sh
./install.sh
./run.sh
```

See [linux/README.md](linux/README.md) for Fedora/Arch packages, `--autostart`, and test instructions.

### Build macOS from Source

Requires macOS 13.0+ and Xcode Command Line Tools (`xcode-select --install`).

```bash
git clone https://github.com/mohammadsml/Rabbit-Network-Splitter.git
cd Rabbit-Network-Splitter
chmod +x build.sh
./build.sh
ditto "Rabbit Network Splitter.app" "/Applications/Rabbit Network Splitter.app"
open "/Applications/Rabbit Network Splitter.app"
```

---

<a id="فارسی"></a>

<div dir="rtl" align="right">

## فارسی

**Rabbit Network Splitter** یک ابزار رایگان و سبک برای **مسیریابی انتخابی (Split-Routing)**، **Split-DNS** و **بررسی نشت IP/DNS** روی **macOS** (باینری Universal برای **Apple Silicon و Intel**، نسخه **macOS 13.0+**) و **Linux** (**PySide6 / Qt6**) است که با **انواع VPNها** (OpenVPN، ExpressVPN، WireGuard و ...) کار می‌کند.

### امکانات کلیدی

- **انتخاب مسیر برای هر ردیف (`Wi-Fi` / `LAN` / `VPN`):** مشخص کنید هر آدرس از روی **Wi-Fi** یا **LAN** (بدون VPN) باز شود یا از **VPN**.
- **بررسی کامل نشت و استعلام (`Leak Check & Lookup`)** *(جدید در v1.9.2)*:
  - **هویت IPv4 و IPv6:** نمایش IP عمومی، موقعیت، ASN/ISP، تایم‌زون، PTR و بررسی دسترسی‌پذیری IPv6.
  - **تست نشت WebRTC / STUN UDP:** ارسال درخواست استاندارد RFC 5389 STUN روی UDP برای اطمینان از عدم نشت IP واقعی در ترافیک UDP.
  - **تست نشت DNS:** بررسی سرورهای DNS واقعی از طریق `bash.ws`.
  - **WHOIS و Lookup:** مشاهده اطلاعات جغرافیایی، ASN، PTR و خلاصه/متن کامل WHOIS برای هر IP یا دامنه.
- **پاپ‌آپ جدید منوبار / System Tray** *(جدید در v1.9.2)*: با کلیک روی آیکون خرگوش بالای صفحه، **IP عمومی همراه با پرچم و دکمه کپی**، **موقعیت**، **ASN/ISP**، **تایم‌زون**، **وضعیت IPv6**، **سرعت زنده دانلود/آپلود** به تفکیک هر اینترفیس، `Internet via`، `Local IP`، پروفایل فعال و تعداد routeها را ببینید.
- **بایپس کشوری GeoIP:** دانلود و کش رنج IPv4 کشورها (`Iran`, `China`, `Russia`, `Turkey`, `UAE`, `Germany`, `UK`, `US` و کد ISO دلخواه) از `ipdeny.com`.
- **پروفایل‌ها و بکاپ مشترک بین macOS و Linux:** خروجی و ورودی فایل `.json` بین دو سیستم‌عامل کاملاً سازگار است.
- **تشخیص خودکار DNS شبکه + Split-DNS و Wildcard DNS (`*.ir`)**
- **اسکن اپلیکیشن‌های در حال اجرا (`Scan Apps`)** و ایمپورت سریع IPهای فعال.
- **حالت `No-Password` واقعی (یک‌بار تایید)**، **Auto-Apply**، **تم روشن/تاریک** و **بررسی آپدیت بدون سرور**.

### نصب روی macOS (نسخه بدون Sign)

- فایل **`Rabbit-Network-Splitter-v1.9.2-macOS.dmg`** (پیشنهادی) یا `.zip` را از صفحه [Releases](https://github.com/mohammadsml/Rabbit-Network-Splitter/releases/latest) دانلود کنید.
- برنامه **`Rabbit Network Splitter.app`** را داخل پوشه **`Applications`** بکشید.
- یک‌بار در ترمینال دستور زیر را بزنید:

</div>

```bash
xattr -cr "/Applications/Rabbit Network Splitter.app"
```

<div dir="rtl" align="right">

### نصب روی Linux (PySide6 / Qt6)

فایل **`Rabbit-Network-Splitter-v1.9.2-Linux.tar.gz`** را از صفحه [Releases](https://github.com/mohammadsml/Rabbit-Network-Splitter/releases/latest) دانلود کرده و اجرا کنید:

</div>

```bash
sudo apt update
sudo apt install -y python3 python3-venv iproute2 dnsutils network-manager policykit-1 libegl1 libxcb-cursor0

tar -xzf Rabbit-Network-Splitter-v1.9.2-Linux.tar.gz
cd Rabbit-Network-Splitter-v1.9.2-Linux/linux
chmod +x install.sh run.sh
./install.sh
./run.sh
```

<div dir="rtl" align="right">

برای راهنمای کامل Fedora/Arch و اجرای خودکار (`--autostart`)، فایل [linux/README.md](linux/README.md) را ببینید.

</div>

---

## Author

Created by **[mohammadsml](https://github.com/mohammadsml)**  
Repository: [github.com/mohammadsml/Rabbit-Network-Splitter](https://github.com/mohammadsml/Rabbit-Network-Splitter)
