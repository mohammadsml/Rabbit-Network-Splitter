#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VENV_DIR="${SCRIPT_DIR}/.venv"
ICON_SRC="${REPO_ROOT}/Resources/AppIcon.png"
ICON_DST="${HOME}/.local/share/icons/rabbit-network-splitter.png"
APP_DIR="${HOME}/.local/share/applications"
DESKTOP_FILE="${APP_DIR}/rabbit-network-splitter.desktop"
AUTOSTART_DIR="${HOME}/.config/autostart"
AUTOSTART_FILE="${AUTOSTART_DIR}/rabbit-network-splitter.desktop"

ENABLE_AUTOSTART=0
for arg in "$@"; do
  case "$arg" in
    --autostart) ENABLE_AUTOSTART=1 ;;
    -h|--help)
      echo "Usage: $0 [--autostart]"
      echo "  --autostart   Start Rabbit Network Splitter minimized to tray on login."
      exit 0
      ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required. Install it via your distro package manager." >&2
  exit 1
fi

echo "==> Setting up Python virtual environment in ${VENV_DIR}"
python3 -m venv "${VENV_DIR}"
"${VENV_DIR}/bin/pip" install --upgrade pip
"${VENV_DIR}/bin/pip" install -r "${SCRIPT_DIR}/requirements.txt"

chmod +x "${SCRIPT_DIR}/run.sh"

mkdir -p "$(dirname "${ICON_DST}")" "${APP_DIR}"
if [[ -f "${ICON_SRC}" ]]; then
  cp "${ICON_SRC}" "${ICON_DST}"
fi

cat > "${DESKTOP_FILE}" << EOF
[Desktop Entry]
Type=Application
Name=Rabbit Network Splitter
Comment=Route specific IPs, CIDRs, domains, wildcards, and countries over Wi-Fi/LAN or VPN
Exec=${SCRIPT_DIR}/run.sh
Icon=${ICON_DST}
Terminal=false
Categories=Network;System;Utility;
StartupNotify=false
EOF

chmod 644 "${DESKTOP_FILE}"
echo "==> Installed desktop entry: ${DESKTOP_FILE}"

if [[ "${ENABLE_AUTOSTART}" -eq 1 ]]; then
  mkdir -p "${AUTOSTART_DIR}"
  cat > "${AUTOSTART_FILE}" << EOF
[Desktop Entry]
Type=Application
Name=Rabbit Network Splitter
Comment=Start Rabbit Network Splitter in the system tray
Exec=${SCRIPT_DIR}/run.sh --background
Icon=${ICON_DST}
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
  chmod 644 "${AUTOSTART_FILE}"
  echo "==> Enabled autostart: ${AUTOSTART_FILE}"
fi

echo ""
echo "Done! Launch Rabbit Network Splitter from your application menu or run:"
echo "  ${SCRIPT_DIR}/run.sh"
