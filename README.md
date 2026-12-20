<p align="center">
  <img src="Resources/AppIcon.png" width="128" height="128" alt="Rabbit Network Splitter Icon" />
</p>

<h1 align="center">Rabbit Network Splitter</h1>

<p align="center">
  A lightweight native macOS SwiftUI app for routing specific IPs, CIDR subnets, and domains over <strong>Wi-Fi</strong> or <strong>LAN</strong> while keeping all other traffic on your VPN (such as ExpressVPN).
</p>

---

## Features

- **Per-Rule Interface Selection**: Choose whether each IP, subnet, or domain routes via **Wi-Fi** or **LAN (Ethernet)**.
- **Domain + Split-DNS Support**: Add custom DNS servers (e.g. Wi-Fi DNS, corporate DNS) and assign which DNS resolves each domain.
- **ExpressVPN DNS Bypass (`/etc/resolver/` + `/etc/hosts`)**: Automatically writes managed `/etc/resolver/<domain>` files and a `# BEGIN WiFiBypass` block in `/etc/hosts`, flushing `mDNSResponder` so browsers resolve internal domains properly even when ExpressVPN's Packet Tunnel is connected.
- **Live Route Verification**: Uses `route -n get <ip>` to show the real active interface (`Wi-Fi (en1)`, `LAN (en0)`, or `VPN (utunX)`) for each rule.
- **Optional Passwordless Mode**: One-click setup creates a scoped `/etc/sudoers.d/wifibypass` rule (validated with `visudo -cf`) strictly for `/sbin/route`, so **Apply / Remove / Reset** run instantaneously without repeated password prompts.
- **Safe Static Route Reset**: Clear all user-added static routes without touching DHCP or ExpressVPN default routes.
- **Persistent Logging**: Activity logs are saved to `~/Library/Application Support/WiFiBypass/app.log`.

---

## Installation (Unsigned macOS App)

Because this app is not notarized with a paid Apple Developer certificate, macOS Gatekeeper may show a warning on first launch.

### Option 1: Download from Releases (`.dmg` or `.zip`)

1. Go to the [Releases](https://github.com/mohammadsml/Rabbit-Network-Splitter/releases) page and download either **`Rabbit-Network-Splitter-v1.1.0-macOS.dmg`** (recommended) or `.zip`.
2. Open the `.dmg` (or unzip the `.zip`) and drag **`Rabbit Network Splitter.app`** into the **`Applications`** folder.
3. Remove the macOS quarantine attribute using Terminal:

```bash
xattr -cr "/Applications/Rabbit Network Splitter.app"
```

4. Open the app normally from **Applications** or **Spotlight** (`Cmd + Space` → `Rabbit Network Splitter`).

> **Alternative (without Terminal):**
> Try opening the app once. If macOS blocks it, open **System Settings → Privacy & Security**, scroll down, and click **Open Anyway** next to *Rabbit Network Splitter*.

### Option 2: Build from Source

Requires macOS 13+ and Apple Command Line Tools (`xcode-select --install`). No external dependencies or Xcode project needed.

```bash
git clone https://github.com/mohammadsml/Rabbit-Network-Splitter.git
cd Rabbit-Network-Splitter
chmod +x build.sh
./build.sh
ditto "Rabbit Network Splitter.app" "/Applications/Rabbit Network Splitter.app"
open "/Applications/Rabbit Network Splitter.app"
```

---

## Usage

1. Launch **Rabbit Network Splitter** and verify your detected **Wi-Fi** and **LAN** gateways (or check **Manual GW** to override).
2. *(Optional)* Click **No-Password** in the top bar once to allow passwordless `/sbin/route` updates.
3. *(For split-horizon domains)* Click **DNS List**, add your local/corporate DNS server (e.g. `Tata DNS` / `192.168.156.1`), then select it on your domain row and keep **`hosts`** checked.
4. Pick **Wi-Fi** or **LAN** for each rule and click **Apply Routes**.
5. Use **Remove Rules** to undo the app's routes and clean its `/etc/hosts` & `/etc/resolver/` entries, or **Reset Routes** to remove all custom static routes from the routing table.

### Notes for ExpressVPN (Lightway TCP)

- Enable **Allow access to devices on the local network** in ExpressVPN settings.
- If you route **public** IPs outside the VPN and they fail to connect, disable **Network Lock** (kill switch) in ExpressVPN.
- Re-click **Apply Routes** after reconnecting ExpressVPN or switching Wi-Fi networks.

---

## Author

Created by **[mohammadsml](https://github.com/mohammadsml)**  
Repository: [github.com/mohammadsml/Rabbit-Network-Splitter](https://github.com/mohammadsml/Rabbit-Network-Splitter)
