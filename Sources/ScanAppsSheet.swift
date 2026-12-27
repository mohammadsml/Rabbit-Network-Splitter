import SwiftUI

enum RabbitTheme {
    static let accent = Color(red: 0.60, green: 0.30, blue: 0.16)       // Warm rabbit terracotta
    static let accentSoft = Color(red: 0.60, green: 0.30, blue: 0.16).opacity(0.14)

    static func textAccent(for scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(white: 0.88) : accent
    }
}

enum AppThemeMode: String, CaseIterable, Identifiable {
    case light = "light"
    case dark = "dark"
    case system = "system"

    var id: String { rawValue }

    var label: String {
        switch self {
        case .light: return "Light"
        case .dark: return "Dark"
        case .system: return "Auto"
        }
    }

    var iconName: String {
        switch self {
        case .light: return "sun.max.fill"
        case .dark: return "moon.fill"
        case .system: return "circle.lefthalf.filled"
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .light: return .light
        case .dark: return .dark
        case .system: return nil
        }
    }
}

struct ScanAppsSheet: View {
    @Environment(\.colorScheme) private var colorScheme
    @ObservedObject var manager: NetworkManager
    @ObservedObject var scanner: AppScanner

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            contentSplit
            Divider()
            footer
        }
        .frame(width: 780, height: 510)
        .background(Color(NSColor.windowBackgroundColor))
        .onAppear {
            scanner.importVia = manager.newRouteVia
            scanner.scan(wifiDevice: manager.wifiEndpoint?.device, lanDevice: manager.lanEndpoint?.device)
        }
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Scan Running Apps & Import IPs")
                    .font(.headline.weight(.semibold))
                Text("Inspect active IPv4 connections via lsof and import them into your bypass list.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button {
                scanner.scan(wifiDevice: manager.wifiEndpoint?.device, lanDevice: manager.lanEndpoint?.device)
            } label: {
                HStack(spacing: 6) {
                    if scanner.isScanning {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "arrow.clockwise")
                            .font(.caption)
                    }
                    Text("Rescan")
                        .font(.callout.weight(.medium))
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
            }
            .buttonStyle(.bordered)
            .disabled(scanner.isScanning)

            Button {
                manager.showScanAppsSheet = false
            } label: {
                Image(systemName: "xmark")
                    .font(.callout.weight(.medium))
                    .foregroundStyle(.secondary)
                    .frame(width: 26, height: 26)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
    }

    private var contentSplit: some View {
        HStack(spacing: 0) {
            sidebar
                .frame(width: 235)
            Divider()
            connectionsPanel
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            HStack {
                Text("RUNNING APPS (\(scanner.filteredApps.count))")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("lsof -i4")
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 14)
            .padding(.top, 12)
            .padding(.bottom, 8)

            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TextField("Filter apps...", text: $scanner.searchText)
                    .textFieldStyle(.plain)
                    .font(.callout)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .background(Color.secondary.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 7))
            .padding(.horizontal, 12)
            .padding(.bottom, 8)

            if scanner.isScanning && scanner.apps.isEmpty {
                VStack(spacing: 8) {
                    ProgressView()
                    Text("Scanning active connections...")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if scanner.filteredApps.isEmpty {
                VStack(spacing: 6) {
                    Image(systemName: "app.dashed")
                        .font(.title2)
                        .foregroundStyle(.tertiary)
                    Text("No active apps found")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 3) {
                        ForEach(scanner.filteredApps) { app in
                            let isSelected = (scanner.selectedPID == app.pid)
                            Button {
                                scanner.selectApp(pid: app.pid)
                            } label: {
                                HStack(spacing: 9) {
                                    if let img = scanner.icon(for: app) {
                                        Image(nsImage: img)
                                            .resizable()
                                            .interpolation(.high)
                                            .aspectRatio(contentMode: .fit)
                                            .frame(width: 24, height: 24)
                                    }
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(app.name)
                                            .font(.callout.weight(isSelected ? .semibold : .regular))
                                            .foregroundStyle(.primary)
                                            .lineLimit(1)
                                        Text("PID \(app.pid)")
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Text("\(app.uniqueIPCount)")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(isSelected ? RabbitTheme.textAccent(for: colorScheme) : .secondary)
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(isSelected ? (colorScheme == .dark ? Color.white.opacity(0.16) : Color(NSColor.controlBackgroundColor)) : Color.secondary.opacity(0.12))
                                        .clipShape(Capsule())
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 7)
                                .background(isSelected ? RabbitTheme.accentSoft : Color.clear)
                                .clipShape(RoundedRectangle(cornerRadius: 8))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.bottom, 10)
                }
            }
        }
        .background(Color.secondary.opacity(0.04))
    }

    private var connectionsPanel: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let app = scanner.selectedApp {
                HStack(alignment: .center) {
                    Text("\(app.name) — Active IPv4 Connections")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Toggle("Hide local", isOn: $scanner.hideLocalPrivate)
                        .toggleStyle(.checkbox)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Text("TCP ESTABLISHED")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.tertiary)
                }

                let rows = scanner.visibleConnections
                let allSelected = !rows.isEmpty && rows.allSatisfy(\.isSelected)

                VStack(spacing: 0) {
                    // Table header
                    HStack(spacing: 10) {
                        Toggle("", isOn: Binding(
                            get: { allSelected },
                            set: { _ in scanner.toggleSelectAll() }
                        ))
                        .labelsHidden()
                        .toggleStyle(.checkbox)

                        Text("Remote IPv4 : Port")
                            .frame(width: 175, alignment: .leading)
                        Text("Host / Reverse DNS")
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Text("Current Route")
                            .frame(width: 112, alignment: .leading)
                    }
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(Color.secondary.opacity(0.05))

                    Divider()

                    if rows.isEmpty {
                        Text("No matching connections (try unchecking Hide local).")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .padding(24)
                    } else {
                        ScrollView {
                            LazyVStack(spacing: 0) {
                                ForEach(rows) { conn in
                                    HStack(spacing: 10) {
                                        Toggle("", isOn: Binding(
                                            get: { conn.isSelected },
                                            set: { _ in scanner.toggleConnection(id: conn.id) }
                                        ))
                                        .labelsHidden()
                                        .toggleStyle(.checkbox)

                                        Text("\(conn.ip):\(conn.port)")
                                            .font(.system(.caption, design: .monospaced).weight(.medium))
                                            .frame(width: 175, alignment: .leading)

                                        Text(conn.host.isEmpty ? "Resolving..." : conn.host)
                                            .font(.caption)
                                            .foregroundStyle(conn.host == "—" ? .tertiary : .secondary)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                            .frame(maxWidth: .infinity, alignment: .leading)

                                        routeBadge(desc: conn.routeDesc, isOnVPN: conn.isOnVPN)
                                            .frame(width: 112, alignment: .leading)
                                    }
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 8)
                                    .contentShape(Rectangle())
                                    .onTapGesture {
                                        scanner.toggleConnection(id: conn.id)
                                    }
                                    Divider()
                                        .padding(.leading, 12)
                                }
                            }
                        }
                    }
                }
                .background(Color(NSColor.controlBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 10))
                .overlay(
                    RoundedRectangle(cornerRadius: 10)
                        .stroke(Color.secondary.opacity(0.18), lineWidth: 1)
                )
            } else {
                VStack(spacing: 8) {
                    Image(systemName: "network")
                        .font(.largeTitle)
                        .foregroundStyle(.tertiary)
                    Text("Select a running app on the left to inspect its connections")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .padding(16)
    }

    private func routeBadge(desc: String, isOnVPN: Bool) -> some View {
        let color: Color = isOnVPN ? .orange : (desc == "Unknown" ? .gray : .green)
        return HStack(spacing: 4) {
            Circle()
                .fill(color)
                .frame(width: 6, height: 6)
            Text(desc)
                .font(.caption2.weight(.medium))
                .foregroundStyle(color)
                .lineLimit(1)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(color.opacity(0.13))
        .clipShape(Capsule())
    }

    private var footer: some View {
        let count = scanner.selectedIPs.count
        return HStack(spacing: 12) {
            Text("\(count) IP\(count == 1 ? "" : "s") selected for bypass list")
                .font(.caption)
                .foregroundStyle(.secondary)

            Spacer()

            HStack(spacing: 6) {
                Text("Via:")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Picker("", selection: $scanner.importVia) {
                    ForEach(RouteInterfaceOption.allCases) { option in
                        Text(option.label).tag(option)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 104)
            }

            Button("Cancel") {
                manager.showScanAppsSheet = false
            }
            .keyboardShortcut(.cancelAction)

            Button {
                guard let app = scanner.selectedApp else { return }
                let allIPs = Array(Set(app.connections.map(\.ip))).sorted()
                manager.addOrUpdateAppRule(appName: app.name, initialIPs: allIPs, routeVia: scanner.importVia)
                manager.showScanAppsSheet = false
            } label: {
                Label("Add App Rule", systemImage: "app.badge.checkmark")
                    .font(.callout.weight(.semibold))
            }
            .buttonStyle(.borderedProminent)
            .tint(.indigo)
            .disabled(scanner.selectedApp == nil)
            .help("Add ONE single rule for this entire application (tracks all current & future IPs)")

            Button {
                let appName = scanner.selectedApp?.name ?? "Scanned App"
                manager.importScannedIPs(scanner.selectedIPs, appName: appName, routeVia: scanner.importVia)
                manager.showScanAppsSheet = false
            } label: {
                Text("Import IPs (\(count))")
                    .font(.callout.weight(.medium))
                    .padding(.horizontal, 4)
            }
            .buttonStyle(.bordered)
            .disabled(count == 0)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
    }
}
