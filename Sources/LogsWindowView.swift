import SwiftUI
import AppKit

struct LogsWindowView: View {
    @ObservedObject var manager: NetworkManager
    @ObservedObject var vm: TrafficLogViewModel

    var body: some View {
        VStack(spacing: 0) {
            topToolbar
            Divider()

            if vm.selectedTab == .liveTraffic {
                liveTrafficContent
            } else {
                appLogContent
            }

            Divider()
            footerStatus
        }
        .frame(minWidth: 780, idealWidth: 1020, maxWidth: .infinity, minHeight: 500, idealHeight: 680, maxHeight: .infinity)
        .onAppear {
            vm.start(
                wifiDevice: manager.wifiEndpoint?.device ?? "",
                lanDevice: manager.lanEndpoint?.device ?? ""
            )
        }
        .onDisappear {
            vm.stop()
        }
    }

    // MARK: - Top Toolbar

    private var topToolbar: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Picker("", selection: $vm.selectedTab) {
                    ForEach(TrafficLogTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 260)

                Spacer()

                if vm.selectedTab == .liveTraffic {
                    HStack(spacing: 6) {
                        statPill("Total", vm.totalCount, color: .secondary, filter: .all)
                        statPill("VPN", vm.vpnCount, color: .green, filter: .vpn)
                        statPill("Wi-Fi", vm.wifiCount, color: .orange, filter: .wifi)
                        statPill("LAN", vm.lanCount, color: .blue, filter: .lan)
                    }
                }

                Toggle("Auto (3s)", isOn: Binding(
                    get: { vm.autoRefresh },
                    set: { vm.setAutoRefresh($0) }
                ))
                .toggleStyle(.checkbox)
                .controlSize(.small)

                Button {
                    vm.updateDevices(
                        wifiDevice: manager.wifiEndpoint?.device ?? "",
                        lanDevice: manager.lanEndpoint?.device ?? ""
                    )
                    vm.scanNow()
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .controlSize(.small)
                .frame(width: 78)
            }

            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(.secondary)
                    TextField(
                        vm.selectedTab == .liveTraffic
                            ? "Search app, domain, IP, port, interface, or gateway…"
                            : "Filter app activity log…",
                        text: $vm.searchText
                    )
                    .textFieldStyle(.plain)
                    if !vm.searchText.isEmpty {
                        Button {
                            vm.searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.borderless)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Color.primary.opacity(0.06))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.primary.opacity(0.14), lineWidth: 1))
                .cornerRadius(8)

                if vm.selectedTab == .liveTraffic {
                    HStack(spacing: 4) {
                        ForEach([TrafficRouteCategory.all, .vpn, .wifi, .lan, .other]) { cat in
                            Button {
                                vm.routeFilter = cat
                            } label: {
                                Text(cat.rawValue)
                                    .font(.caption.weight(.semibold))
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(vm.routeFilter == cat ? routeColor(cat) : Color.primary.opacity(0.08))
                                    .foregroundStyle(vm.routeFilter == cat ? Color.white : Color.primary)
                                    .cornerRadius(7)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .contentShape(Rectangle())
                        }
                    }
                }
            }
        }
        .padding(14)
    }

    // MARK: - Live OS Traffic Flow View

    private var liveTrafficContent: some View {
        let items = vm.filteredConnections
        return Group {
            if items.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "arrow.triangle.branch")
                        .font(.system(size: 36))
                        .foregroundStyle(.secondary)
                    Text(vm.isScanning ? "Scanning active OS connections…" : "No matching active connections")
                        .font(.headline)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
            } else {
                ScrollView {
                    LazyVStack(spacing: 6) {
                        ForEach(items) { conn in
                            connectionFlowRow(conn)
                        }
                    }
                    .padding(14)
                }
            }
        }
    }

    private func connectionFlowRow(_ conn: LiveConnectionEntry) -> some View {
        let tint = routeColor(conn.category)
        return HStack(spacing: 10) {
            // App / Process badge
            VStack(alignment: .leading, spacing: 1) {
                Text(conn.processName)
                    .font(.caption.weight(.bold))
                    .lineLimit(1)
                Text("PID \(conn.pid) • \(conn.proto)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            .frame(width: 145, alignment: .leading)

            // Source Domain / IP:Port
            VStack(alignment: .leading, spacing: 1) {
                Text(conn.domainHint.isEmpty ? "\(conn.remoteIP):\(conn.remotePort)" : conn.domainHint)
                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                if !conn.domainHint.isEmpty {
                    Text("\(conn.remoteIP):\(conn.remotePort)")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            .frame(minWidth: 210, maxWidth: .infinity, alignment: .leading)

            // Visual Arrow indicating route flow
            HStack(spacing: 0) {
                Rectangle()
                    .fill(tint.opacity(0.65))
                    .frame(height: 2)
                Image(systemName: "arrowtriangle.right.fill")
                    .font(.system(size: 9))
                    .foregroundStyle(tint)
            }
            .frame(width: 72)

            // Destination Route / Interface Pill
            HStack(spacing: 5) {
                Circle()
                    .fill(tint)
                    .frame(width: 7, height: 7)
                Text(conn.routeBadgeText)
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundStyle(tint)
                    .lineLimit(1)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(tint.opacity(0.14))
            .overlay(RoundedRectangle(cornerRadius: 7).stroke(tint.opacity(0.30), lineWidth: 1))
            .cornerRadius(7)
            .frame(minWidth: 170, alignment: .leading)

            // Quick Actions
            HStack(spacing: 4) {
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(conn.remoteIP, forType: .string)
                } label: {
                    Image(systemName: "doc.on.doc")
                        .font(.caption2)
                }
                .buttonStyle(.borderless)
                .help("Copy IP (\(conn.remoteIP))")

                Menu {
                    Button("Bypass via Wi-Fi") {
                        _ = manager.addRule(target: conn.remoteIP, note: conn.processName, routeVia: .wifi, dnsServerID: nil)
                    }
                    Button("Bypass via LAN") {
                        _ = manager.addRule(target: conn.remoteIP, note: conn.processName, routeVia: .lan, dnsServerID: nil)
                    }
                } label: {
                    Image(systemName: "plus.circle")
                        .font(.caption2)
                }
                .menuStyle(.borderlessButton)
                .frame(width: 20)
                .help("Add bypass rule for \(conn.remoteIP)")
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color.primary.opacity(0.045))
        .overlay(RoundedRectangle(cornerRadius: 9).stroke(Color.primary.opacity(0.09), lineWidth: 1))
        .cornerRadius(9)
    }

    // MARK: - App Activity Log View

    private var appLogContent: some View {
        let q = vm.searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let lines = q.isEmpty ? manager.logMessages : manager.logMessages.filter { $0.lowercased().contains(q) }
        return VStack(spacing: 8) {
            HStack {
                Text("\(lines.count) log line(s)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Copy All") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
                }
                .controlSize(.small)
                Button("Open Log File") {
                    let url = FileManager.default.homeDirectoryForCurrentUser
                        .appendingPathComponent("Library/Application Support/WiFiBypass/app.log")
                    NSWorkspace.shared.activateFileViewerSelecting([url])
                }
                .controlSize(.small)
                Button("Clear") {
                    manager.logMessages.removeAll()
                }
                .controlSize(.small)
            }
            .padding(.horizontal, 14)
            .padding(.top, 10)

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 3) {
                    ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(logLineColor(line))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding(12)
            }
            .background(Color.black.opacity(0.22))
            .cornerRadius(8)
            .padding(.horizontal, 14)
            .padding(.bottom, 10)
        }
    }

    // MARK: - Footer

    private var footerStatus: some View {
        HStack {
            if let dt = vm.lastUpdated {
                Text("Last updated: \(dt, style: .time) • Showing \(vm.filteredConnections.count) of \(vm.totalCount) connections")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text("Ready")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Close") {
                NSApp.keyWindow?.close()
            }
            .controlSize(.small)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }

    // MARK: - Helpers

    private func statPill(_ label: String, _ count: Int, color: Color, filter: TrafficRouteCategory) -> some View {
        Button {
            vm.routeFilter = filter
        } label: {
            HStack(spacing: 4) {
                Text(label).foregroundStyle(.secondary)
                Text("\(count)").fontWeight(.bold).foregroundStyle(color)
            }
            .font(.caption2)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(color.opacity(vm.routeFilter == filter ? 0.28 : 0.12))
            .overlay(Capsule().stroke(vm.routeFilter == filter ? color : Color.clear, lineWidth: 1))
            .clipShape(Capsule())
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
    }

    private func routeColor(_ cat: TrafficRouteCategory) -> Color {
        switch cat {
        case .all: return .accentColor
        case .vpn: return .green
        case .wifi: return .orange
        case .lan: return .blue
        case .other: return .gray
        }
    }

    private func logLineColor(_ line: String) -> Color {
        let low = line.lowercased()
        if low.contains("error") || low.contains("failed") { return .red }
        if low.contains("warning") || low.contains("warn") { return .orange }
        if low.contains("success") || low.contains("applied") { return .green }
        return .primary
    }
}
