<p align="center">
  <img src="Resources/AppIcon.png" width="128" height="128" alt="Rabbit Network Splitter Icon" />
</p>

<h1 align="center">Rabbit Network Splitter</h1>

<p align="center">
  <strong>Universal macOS Split-Routing &amp; Split-DNS Utility</strong><br />
  Works with <strong>any VPN</strong> — ExpressVPN, OpenVPN, WireGuard, Cisco AnyConnect, FortiClient, and more.
</p>

<p align="center">
  <a href="https://github.com/mohammadsml/Rabbit-Network-Splitter/releases/latest">Download Latest Release</a> ·
  <a href="#english">English</a> ·
  <a href="#فارسی">فارسی</a>
</p>

<p align="center">
  <img src="screenshots/main-window-dark.png" width="880" alt="Rabbit Network Splitter Main Window" />
</p>

<p align="center">
  <img src="screenshots/geoip-bypass-dark.png" width="880" alt="Rabbit Network Splitter GeoIP Country Bypass" />
</p>

---

<a id="english"></a>

## English

**Rabbit Network Splitter** is a lightweight, native macOS SwiftUI app (Universal binary: **Apple Silicon + Intel**, **macOS 13.0+**) that lets you route specific **IPs**, **CIDR subnets**, **domains**, and **wildcard DNS suffixes** (`*.ir`, `*.example.com`) over **Wi-Fi**, **LAN**, or **VPN**, with zero background daemons or paid developer bloat.

> Tested and verified across **OpenVPN**, **ExpressVPN** (Lightway TCP/UDP &amp; other protocols), and standard macOS `utun` VPN connections. It is **not** tied to any single VPN provider.

### Key Features

- **Per-Rule Routing (`Wi-Fi` / `LAN` / `VPN`)**: Choose whether each IP, subnet, or domain bypasses your VPN via **Wi-Fi** or **LAN (Ethernet)**, or stays on **VPN**. Enabling the **VPN** switch disables custom DNS/bypass controls for that row and automatically cleans up old bypass entries.
- **Profiles &amp; JSON Backup (`Export / Import`)**: Keep separate rule &amp; DNS sets for **Home**, **Office**, or **Travel**. Export all profiles to a single `.json` file and import them seamlessly onto another Mac.
- **Auto-Detected Network DNS + Custom DNS List**: Automatically reads the active DHCP DNS server for **Wi-Fi** and **LAN** (`Wi-Fi DNS (auto)` / `LAN DNS (auto)`) using `ipconfig getpacket`, plus a reusable list of custom named DNS servers (defaults to `Google DNS 8.8.8.8` on fresh install).
- **Split-DNS Override (`/etc/resolver/` + `/etc/hosts`)**: Solves split-horizon DNS conflicts caused by full-tunnel VPNs. Assign any saved DNS per domain (or wildcard like `*.ir`) and let the app manage `/etc/resolver/<suffix>` and `/etc/hosts` cleanly with automatic `mDNSResponder` flushing.
- **GeoIP Country Bypass (`Iran`, `China`, `Russia`, `Turkey`, `UAE`, `Germany`, `UK`, `US`, + custom ISO)**: Download and cache aggregated IPv4 CIDR zones (`ipdeny.com`) and route entire countries directly over **Wi-Fi** or **LAN** in one click (saved per profile).
- **Wildcard DNS (`*.ir`, `*.example.com`)**: Route all DNS lookups matching a TLD or domain suffix through your selected DNS server via `/etc/resolver/<suffix>` with live `DNS Active` verification (pair with **GeoIP** to bypass the actual traffic too).
- **Scan Running Apps &amp; Import IPs**: Built-in two-column scanner powered by `lsof -i4` showing running macOS apps with their real icons, active remote IPv4 endpoints, reverse DNS hints, and live route badges (`VPN` vs `Wi-Fi / LAN`). Import selected IPs in one click.
- **Full No-Password Mode (One-Time Setup)**: Installs a minimal root-owned helper (`/usr/local/bin/rabbit-dns-sync`) and a scoped `/etc/sudoers.d/wifibypass` rule (validated with `visudo -cf`) strictly for `/sbin/route` and DNS/hosts sync — eliminating repeated macOS password prompts.
- **Auto-Apply**: Optional debounced auto-apply toggle that immediately updates routes, `/etc/hosts`, and `/etc/resolver/` whenever you toggle **VPN**, **Wi-Fi/LAN**, **DNS**, or switch profiles.
- **Menu Bar Mode &amp; Start at Login**: Closing the window hides the app to the rabbit icon in the macOS menu bar (removing it from the Dock). Enable **Start at Login (Background)** to launch quietly at startup.
- **Serverless GitHub Update Checker**: Checks GitHub Releases directly (silently on launch + highlighted blue **Check Update** link) with one-click `.dmg` download.
- **Light / Dark / Auto Theme**: Native macOS styling with warm rabbit terracotta accents and high-contrast dark mode.
- **Persistent Activity Log**: Saved to `~/Library/Application Support/WiFiBypass/app.log`.

### Installation (Unsigned macOS App)

Because the app is not notarized with a paid Apple Developer account, macOS Gatekeeper may warn on first launch.

#### Option 1: Download from Releases (`.dmg` or `.zip`)

1. Download **`Rabbit-Network-Splitter-v1.7.0-macOS.dmg`** (recommended) or `.zip` from the [Releases](https://github.com/mohammadsml/Rabbit-Network-Splitter/releases/latest) page.
2. Open the `.dmg` (or unzip the `.zip`) and drag **`Rabbit Network Splitter.app`** into **`/Applications`**.
3. Remove the quarantine attribute in Terminal once:

```bash
xattr -cr "/Applications/Rabbit Network Splitter.app"
```

4. Launch **Rabbit Network Splitter** from **Applications** or **Spotlight** (`Cmd + Space`).

> **Without Terminal:** Open the app once; if blocked, go to **System Settings → Privacy &amp; Security**, scroll down, and click **Open Anyway**.

#### Option 2: Build from Source

Requires macOS 13.0+ and Xcode Command Line Tools (`xcode-select --install`). Zero external dependencies.

```bash
git clone https://github.com/mohammadsml/Rabbit-Network-Splitter.git
cd Rabbit-Network-Splitter
chmod +x build.sh
./build.sh
ditto "Rabbit Network Splitter.app" "/Applications/Rabbit Network Splitter.app"
open "/Applications/Rabbit Network Splitter.app"
```

### Quick Tips

- Enable **No-Password** once in the top bar for instant, prompt-free **Auto-Apply** across routes, `/etc/hosts`, and `/etc/resolver/`.
- Some VPN clients include a **Local Network Access** option (enable it for `192.168.x.x` / `10.x.x.x`) and a **Kill Switch / Network Lock** (may block public bypass IPs).
- Browsers keep internal DNS caches and open TCP/QUIC sockets. After switching a rule, refresh or reopen the tab (in Chrome you can also clear cache at `chrome://net-internals/#dns`).

---

<a id="فارسی"></a>

<div dir="rtl" align="right">

## فارسی

**Rabbit Network Splitter** یک اپلیکیشن بومی، سبک و رایگان برای **macOS** است (باینری Universal برای **Apple Silicon و Intel**، حداقل نسخه **macOS 13.0**) که اجازه می‌دهد IPها، رنج‌های CIDR، دامنه‌ها و پسوندهای Wildcard (مثل `*.ir` و `*.example.com`) را به‌صورت جداگانه از روی **Wi-Fi**، **LAN** یا **VPN** عبور دهید.

> این برنامه با **انواع VPNها** از جمله **OpenVPN**، **ExpressVPN** (پروتکل‌های مختلف مثل Lightway) و سایر اتصال‌های استاندارد `utun` روی macOS تست شده و **محدود به یک VPN خاص نیست.**

### امکانات اصلی

- **انتخاب مسیر برای هر ردیف (`Wi-Fi` / `LAN` / `VPN`):** مشخص کنید هر آدرس از روی **Wi-Fi** یا **LAN** (بدون VPN) باز شود یا از خود **VPN**. با روشن کردن کلید **`VPN`** روی هر ردیف، انتخاب DNS و مسیر آن ردیف غیرفعال شده و روت‌های Bypass قبلی‌اش پاک می‌شوند.
- **پروفایل‌ها و پشتیبان‌گیری JSON (`Export / Import`):** برای **خانه (Home)**، **شرکت (Office)** یا **سفر** پروفایل‌های کاملاً مستقل بسازید و با یک کلیک از تمام تنظیمات خروجی `.json` گرفته و روی لپ‌تاپ یا مک دیگر Import کنید.
- **تشخیص خودکار DNS شبکه + لیست DNS سفارشی:** DNS واقعی DHCP کارت‌های **Wi-Fi** و **LAN** به‌صورت خودکار به‌عنوان `Wi-Fi DNS (auto)` و `LAN DNS (auto)` اضافه و بروزرسانی می‌شود (به‌علاوه لیست DNSهای دلخواه شما).
- **حل مشکل Split-DNS (`/etc/resolver/` + `/etc/hosts`):** برای دامنه‌های داخلی که پشت VPN به IP دیگری تبدیل می‌شوند، برنامه فایل `/etc/resolver/<domain>` و بلوک اختصاصی `/etc/hosts` را مدیریت کرده و کش `mDNSResponder` را Flush می‌کند.
- **بایپس کشوری GeoIP (`Iran`, `China`, `Russia`, `Turkey`, `UAE`, `Germany`, `UK`, `US` + کد ISO دلخواه):** دانلود و کش رنج‌های تجمیع‌شده IPv4 از `ipdeny.com` و روت کردن کل ترافیک یک کشور از روی **Wi-Fi** یا **LAN** تنها با یک کلیک (ذخیره‌شده داخل هر پروفایل).
- **پشتیبانی از Wildcard DNS (`*.ir`, `*.example.com`):** تمام درخواست‌های DNS مربوط به یک پسوند را از طریق `/etc/resolver/<suffix>` به DNS دلخواهتان می‌فرستد (برای عبور کامل ترافیک آن کشور از **GeoIP** استفاده کنید).
- **اسکن اپلیکیشن‌های باز (`Scan Apps`):** نمایش برنامه‌های در حال اجرا همراه با آیکون واقعی، IPهای فعال (`lsof -i4`)، Reverse DNS و وضعیت مسیر فعلی، با امکان **Import گروهی** در یک کلیک.
- **حالت `No-Password` واقعی (یک‌بار برای همیشه):** با یک‌بار تایید، یک Helper امن (`/usr/local/bin/rabbit-dns-sync`) و قانون محدود `/etc/sudoers.d/wifibypass` نصب می‌شود تا تغییر `route`، `/etc/hosts` و `/etc/resolver/` بدون پرسیدن مداوم رمز ادمین انجام شود.
- **اعمال خودکار (`Auto-Apply`):** هر وقت کلید **`VPN`**، **`Wi-Fi/LAN`**، **DNS** یا **پروفایل** را عوض کنید، برنامه خودش بلافاصله تغییرات را اعمال می‌کند.
- **حالت Menu Bar و اجرا در شروع سیستم (`Start at Login`):** با بستن پنجره، برنامه از **Dock** حذف شده و با آیکون خرگوش در نوار بالای macOS فعال می‌ماند.
- **بررسی آپدیت بدون سرور:** بررسی مستقیم آخرین نسخه از GitHub Releases (به‌صورت بی‌صدا هنگام اجرا + دکمه آبی **`Check Update`**) با دانلود مستقیم `.dmg`.
- **تم روشن / تاریک / خودکار (`Light / Dark / Auto`):** ظاهر تمیز macOS با رنگ‌بندی گرم هماهنگ با آیکون خرگوش.
- **لاگ دائمی:** ذخیره تمام عملیات در `~/Library/Application Support/WiFiBypass/app.log`.

### نصب نسخه بدون Sign روی macOS

چون این اپلیکیشن با اکانت پولی Apple Developer امضا (Notarize) نشده، ممکن است macOS در اولین اجرا هشدار دهد.

#### روش ۱: دانلود از Releases (`.dmg` یا `.zip`)

- آخرین نسخه **`Rabbit-Network-Splitter-v1.7.0-macOS.dmg`** (پیشنهادی) یا `.zip` را از صفحه [Releases](https://github.com/mohammadsml/Rabbit-Network-Splitter/releases/latest) دانلود کنید.
- فایل `.dmg` را باز کرده و **`Rabbit Network Splitter.app`** را داخل پوشه **`Applications`** بکشید.
- یک‌بار در ترمینال دستور زیر را بزنید تا محدودیت Gatekeeper برداشته شود:

```bash
xattr -cr "/Applications/Rabbit Network Splitter.app"
```

- حالا برنامه را از **Applications** یا **Spotlight** (`Cmd + Space`) اجرا کنید.

> **بدون ترمینال:** یک‌بار برنامه را باز کنید؛ اگر macOS مانع شد، به **System Settings ← Privacy & Security** بروید و روی **Open Anyway** کلیک کنید.

#### روش ۲: بیلد از سورس

نیاز به `macOS 13.0+` و `xcode-select --install` (بدون هیچ وابستگی خارجی):

```bash
git clone https://github.com/mohammadsml/Rabbit-Network-Splitter.git
cd Rabbit-Network-Splitter
chmod +x build.sh
./build.sh
ditto "Rabbit Network Splitter.app" "/Applications/Rabbit Network Splitter.app"
open "/Applications/Rabbit Network Splitter.app"
```

</div>

---

## Author

Created by **[mohammadsml](https://github.com/mohammadsml)**  
Repository: [github.com/mohammadsml/Rabbit-Network-Splitter](https://github.com/mohammadsml/Rabbit-Network-Splitter)
