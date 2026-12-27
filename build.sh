#!/usr/bin/env bash
set -euo pipefail

APP_NAME="Rabbit Network Splitter"
EXEC_NAME="RabbitNetworkSplitter"
APP_BUNDLE="${APP_NAME}.app"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"
MIN_MACOS="13.0"

SOURCES=(
    Sources/Models.swift
    Sources/GeoIPManager.swift
    Sources/GeoIPSheet.swift
    Sources/AppScanner.swift
    Sources/ScanAppsSheet.swift
    Sources/ProfilesSheet.swift
    Sources/LeakCheckManager.swift
    Sources/LeakCheckSheet.swift
    Sources/CertFinderManager.swift
    Sources/CertFinderSheet.swift
    Sources/TrafficLogManager.swift
    Sources/LogsWindowView.swift
    Sources/KillSwitchManager.swift
    Sources/MenuBarPopoverView.swift
    Sources/NetworkManager.swift
    Sources/ContentView.swift
    Sources/WiFiBypassApp.swift
)

rm -rf "${APP_BUNDLE}" "WiFiBypass.app"
mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

cp Info.plist "${CONTENTS_DIR}/Info.plist"
cp Resources/AppIcon.icns "${RESOURCES_DIR}/AppIcon.icns"
cp Resources/AppIcon.png "${RESOURCES_DIR}/AppIcon.png"

TMP_BIN_DIR=$(mktemp -d /tmp/rabbit-build.XXXXXX)
trap 'rm -rf "${TMP_BIN_DIR}"' EXIT

echo "Compiling arm64 (macOS ${MIN_MACOS}+)..."
swiftc \
    -parse-as-library \
    -O \
    -target "arm64-apple-macosx${MIN_MACOS}" \
    -o "${TMP_BIN_DIR}/${EXEC_NAME}-arm64" \
    "${SOURCES[@]}" \
    -framework SwiftUI \
    -framework AppKit

echo "Compiling x86_64 (macOS ${MIN_MACOS}+)..."
swiftc \
    -parse-as-library \
    -O \
    -target "x86_64-apple-macosx${MIN_MACOS}" \
    -o "${TMP_BIN_DIR}/${EXEC_NAME}-x86_64" \
    "${SOURCES[@]}" \
    -framework SwiftUI \
    -framework AppKit

lipo -create \
    "${TMP_BIN_DIR}/${EXEC_NAME}-arm64" \
    "${TMP_BIN_DIR}/${EXEC_NAME}-x86_64" \
    -output "${MACOS_DIR}/${EXEC_NAME}"

codesign --force --deep --sign - "${APP_BUNDLE}" >/dev/null 2>&1 || true

echo "Built Universal ${APP_BUNDLE} (macOS ${MIN_MACOS}+, arm64 + x86_64) successfully!"
