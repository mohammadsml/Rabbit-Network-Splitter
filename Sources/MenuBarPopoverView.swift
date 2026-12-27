import SwiftUI
import AppKit

struct MenuBarPopoverView: View {
    @ObservedObject var manager: NetworkManager
    @ObservedObject var telemetry: MenuBarTelemetry
    let onOpenMain: () -> Void
    let onOpenLeakCheck: () -> Void
    let onQuit: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Header
            HStack {
                Text("Rabbit Network Splitter")
                    .font(.system(size: 14, weight: .bold))
                Spacer()
                Text(telemetry.traffic.isVPN ? "VPN Active" : "Direct")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(telemetry.traffic.isVPN ? .green : .secondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background((telemetry.traffic.isVPN ? Color.green : Color.gray).opacity(0.18))
                    .clipShape(Capsule())
            }

            // Public IP card
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .top, spacing: 10) {
                    Text(telemetry.identity?.flag ?? "🌐")
                        .font(.system(size: 26))
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Public IPv4")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text(telemetry.identity?.ip ?? (telemetry.isLoadingIP ? "Loading…" : "Unavailable"))
                            .font(.system(size: 18, weight: .bold, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    Spacer()
                    Button {
                        if let ip = telemetry.identity?.ip {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(ip, forType: .string)
                            telemetry.copiedIP = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { telemetry.copiedIP = false }
                        }
                    } label: {
                        Image(systemName: telemetry.copiedIP ? "checkmark" : "doc.on.doc")
                    }
                    .buttonStyle(.borderless)
                    .help("Copy public IPv4")
                }

                VStack(alignment: .leading, spacing: 3) {
                    metaLine(icon: "mappin.and.ellipse", text: telemetry.identity?.locationText ?? "—")
                    metaLine(icon: "building.2", text: telemetry.identity?.asnOrgText ?? "—")
                    metaLine(icon: "clock", text: telemetry.identity?.timezone.isEmpty == false ? telemetry.identity!.timezone : "—")
                    metaLine(icon: "6.circle", text: telemetry.identity?.ipv6.isEmpty == false ? telemetry.identity!.ipv6 : "IPv6 not available")
                }
                .padding(.top, 2)
            }
            .padding(12)
            .background(Color.primary.opacity(0.06))
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.primary.opacity(0.10), lineWidth: 1))
            .cornerRadius(12)

            // Download / Upload speed cards
            HStack(spacing: 8) {
                speedCard(
                    title: "Download",
                    value: formatTrafficRate(telemetry.traffic.totalDownBps),
                    icon: "arrow.down.circle.fill",
                    tint: .blue
                )
                speedCard(
                    title: "Upload",
                    value: formatTrafficRate(telemetry.traffic.totalUpBps),
                    icon: "arrow.up.circle.fill",
                    tint: .green
                )
            }

            // Per-interface live rates
            if !telemetry.traffic.interfaces.isEmpty {
                VStack(spacing: 3) {
                    ForEach(telemetry.traffic.interfaces) { iface in
                        HStack {
                            Text(iface.displayName)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text("↓ \(formatTrafficRate(iface.downBps))  ↑ \(formatTrafficRate(iface.upBps))")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            Divider()

            // Status summary rows
            VStack(spacing: 5) {
                detailRow(icon: "arrow.up.right", label: "Internet via", value: telemetry.traffic.internetVia)
                detailRow(
                    icon: "laptopcomputer",
                    label: "Local IP",
                    value: telemetry.traffic.localIP.isEmpty
                        ? (telemetry.traffic.internetDev.isEmpty ? "—" : telemetry.traffic.internetDev)
                        : "\(telemetry.traffic.localIP) · \(telemetry.traffic.internetDev)"
                )
                detailRow(icon: "square.3.layers.3d", label: "Profile", value: manager.activeProfileName)
                detailRow(icon: "point.topleft.down.curvedto.point.bottomright.up", label: "Managed routes", value: "\(manager.rules.filter(\.isEnabled).count)")
            }

            Divider()

            // Wi-Fi / LAN / VPN Local & Public IPs
            VStack(alignment: .leading, spacing: 5) {
                ifaceIPRow(
                    icon: "wifi",
                    title: "Wi-Fi (\(manager.wifiEndpoint?.device ?? "—"))",
                    localIP: manager.wifiEndpoint?.gateway ?? "",
                    publicIP: manager.wifiPublicIP
                )
                ifaceIPRow(
                    icon: "cable.connector",
                    title: "LAN (\(manager.lanEndpoint?.device ?? "—"))",
                    localIP: manager.lanEndpoint?.gateway ?? "",
                    publicIP: manager.lanPublicIP
                )
                if !manager.headerVPNInterface.isEmpty {
                    ifaceIPRow(
                        icon: "lock.fill",
                        title: "VPN (\(manager.headerVPNInterface))",
                        localIP: "",
                        publicIP: manager.headerPublicIP,
                        tint: .green
                    )
                }
            }

            Divider()

            // Footer actions
            HStack(spacing: 6) {
                Button("Open Rabbit…") { onOpenMain() }
                    .controlSize(.small)
                Button("Leak Check") { onOpenLeakCheck() }
                    .controlSize(.small)
                Spacer()
                Button {
                    telemetry.refreshAll()
                    manager.refreshNetworkAndStatus()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .controlSize(.small)
                .help("Refresh")

                Menu {
                    Button("Apply Routes") { manager.applyRoutes() }
                    Button("Remove Rules") { manager.removeRuleRoutes() }
                    Divider()
                    Button("Check for Updates…") {
                        onOpenMain()
                        manager.checkForUpdates(silent: false)
                    }
                    Divider()
                    Button("Quit Rabbit Network Splitter") { onQuit() }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .menuStyle(.borderlessButton)
                .frame(width: 24)
            }
        }
        .padding(14)
        .frame(width: 340)
        .onAppear {
            telemetry.start()
            manager.refreshHeaderPublicIP()
        }
        .onDisappear {
            telemetry.stop()
        }
    }

    private func ifaceIPRow(icon: String, title: String, localIP: String, publicIP: IPIdentityInfo?, tint: Color = .secondary) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.caption2)
                    .foregroundStyle(localIP.isEmpty && publicIP == nil ? .secondary : (tint == .secondary ? .green : tint))
                    .frame(width: 14)
                Text(title)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                if !localIP.isEmpty {
                    Text(localIP)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.primary)
                }
            }
            if let pub = publicIP {
                HStack(spacing: 4) {
                    Text("↳ \(pub.flag) \(pub.ip)")
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    if !pub.countryCode.isEmpty {
                        Text(pub.countryCode.uppercased())
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(tint == .secondary ? .secondary : tint)
                            .padding(.horizontal, 4)
                            .padding(.vertical, 0.5)
                            .background((tint == .secondary ? Color.secondary : tint).opacity(0.14))
                            .clipShape(Capsule())
                    }
                    Spacer()
                }
                .padding(.leading, 20)
            }
        }
    }

    private func metaLine(icon: String, text: String) -> some View {
        HStack(spacing: 6) {
            Image(systemName: icon)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .frame(width: 14)
            Text(text)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
    }

    private func speedCard(title: String, value: String, icon: String, tint: Color) -> some View {
        HStack(spacing: 8) {
            Image(systemName: icon)
                .font(.system(size: 18))
                .foregroundStyle(tint)
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.system(size: 12, weight: .bold, design: .monospaced))
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(tint.opacity(0.14))
        .cornerRadius(10)
    }

    private func detailRow(icon: String, label: String, value: String) -> some View {
        HStack(spacing: 6) {
            Image(systemName: icon)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .frame(width: 14)
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.caption.weight(.semibold).monospaced())
                .lineLimit(1)
        }
    }
}
