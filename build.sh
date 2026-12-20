#!/usr/bin/env bash
set -euo pipefail

APP_NAME="Rabbit Network Splitter"
EXEC_NAME="RabbitNetworkSplitter"
APP_BUNDLE="${APP_NAME}.app"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"

rm -rf "${APP_BUNDLE}" "WiFiBypass.app"
mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

cp Info.plist "${CONTENTS_DIR}/Info.plist"
cp Resources/AppIcon.icns "${RESOURCES_DIR}/AppIcon.icns"
cp Resources/AppIcon.png "${RESOURCES_DIR}/AppIcon.png"

swiftc \
    -parse-as-library \
    -O \
    -o "${MACOS_DIR}/${EXEC_NAME}" \
    Sources/Models.swift \
    Sources/AppScanner.swift \
    Sources/ScanAppsSheet.swift \
    Sources/NetworkManager.swift \
    Sources/ContentView.swift \
    Sources/WiFiBypassApp.swift \
    -framework SwiftUI \
    -framework AppKit

codesign --force --deep --sign - "${APP_BUNDLE}" >/dev/null 2>&1 || true

echo "Built ${APP_BUNDLE} successfully!"
