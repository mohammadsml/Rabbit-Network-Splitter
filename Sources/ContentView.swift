import SwiftUI

struct ContentView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.openWindow) private var openWindow
    @ObservedObject var manager: NetworkManager

    private var isDark: Bool {
        switch manager.themeMode {
        case .dark: return true
        case .light: return false
        case .system: return colorScheme == .dark
        }
    }

    var body: some View {
        VStack(spacing: 12) {
            headerCard
            if manager.showDNSManager {
                dnsManagerCard
            }
            addRuleCard
            if let error = manager.lastError {
                errorBanner(error)
            }
            rulesListCard
            actionBar
            if manager.showLogs {
                logCard
            }
            footerBar
        }
        .padding(16)
        .frame(minWidth: 720, minHeight: 610)
        .preferredColorScheme(manager.themeMode.colorScheme)
        .sheet(isPresented: $manager.showScanAppsSheet) {
            ScanAppsSheet(manager: manager, scanner: manager.appScanner)
                .preferredColorScheme(manager.themeMode.colorScheme)
        }
        .sheet(isPresented: $manager.showProfilesSheet) {
            ProfilesSheet(manager: manager)
                .preferredColorScheme(manager.themeMode.colorScheme)
        }
        .sheet(isPresented: $manager.showGeoIPSheet) {
            GeoIPSheet(manager: manager)
                .preferredColorScheme(manager.themeMode.colorScheme)
        }
        .sheet(isPresented: $manager.showLeakCheckSheet) {
            LeakCheckSheet(vm: manager.leakCheckVM)
                .preferredColorScheme(manager.themeMode.colorScheme)
        }
        .sheet(isPresented: $manager.showCertFinderSheet) {
            CertFinderSheet(vm: manager.certFinderVM)
                .preferredColorScheme(manager.themeMode.colorScheme)
        }
        .alert("Reset All Static Routes?", isPresented: $manager.showResetConfirm) {
            Button("Cancel", role: .cancel) {}
            Button("Reset \(manager.staticRouteCount) Route(s)", role: .destructive) {
                manager.resetAllStaticRoutes()
            }
        } message: {
            Text("This removes all custom static routes (like 192.168.x.x or 10.x.x.x entries) from the macOS routing table. ExpressVPN and default Wi-Fi/LAN DHCP routes are preserved.")
        }
        .alert(manager.updateAlertTitle, isPresented: $manager.showUpdateAlert) {
            if manager.updateAvailableVersion != nil {
                Button("Download Update") {
                    manager.openUpdateDownload()
                }
                if let page = manager.updateReleaseURL, let url = URL(string: page) {
                    Button("Release Page") {
                        NSWorkspace.shared.open(url)
                    }
                }
                Button("Later", role: .cancel) {}
            } else {
                Button("OK", role: .cancel) {}
            }
        } message: {
            Text(manager.updateAlertMessage)
        }
    }

    private var headerCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                // Row 1: Identity + right-aligned system controls
                HStack(spacing: 10) {
                    appIconView
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Rabbit Network Splitter")
                            .font(.title3.weight(.semibold))
                        Text("Route selected IPs & domains over Wi-Fi or LAN, with custom per-domain DNS & /etc/hosts Split-DNS.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    Spacer(minLength: 8)

                    HStack(spacing: 6) {
                        if manager.hasPasswordlessRoute {
                            HStack(spacing: 4) {
                                Image(systemName: "lock.open.fill")
                                    .font(.caption2)
                                Text("No-Password")
                                    .font(.caption.weight(.medium))
                            }
                            .foregroundStyle(.green)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(Color.green.opacity(0.12))
                            .clipShape(Capsule())
                        } else {
                            Button {
                                manager.enablePasswordlessMode()
                            } label: {
                                Label("No-Password", systemImage: "lock.open")
                            }
                            .controlSize(.small)
                            .disabled(manager.isBusy)
                        }

                        Button {
                            manager.cycleThemeMode()
                        } label: {
                            Image(systemName: manager.themeMode.iconName)
                        }
                        .controlSize(.small)
                        .help("Theme: \(manager.themeMode.label) (click to switch Light / Dark / Auto)")

                        Button {
                            manager.refreshNetworkAndStatus()
                        } label: {
                            Label("Refresh", systemImage: "arrow.clockwise")
                        }
                        .controlSize(.small)
                        .disabled(manager.isBusy)
                    }
                }

                // Row 2: Feature buttons that wrap cleanly onto new lines when window narrows
                WrapLayout(spacing: 6, lineSpacing: 6) {
                    Menu {
                        ForEach(manager.profiles) { profile in
                            Button {
                                manager.switchProfile(to: profile.id)
                            } label: {
                                if profile.id == manager.activeProfileID {
                                    Label(profile.name, systemImage: "checkmark")
                                } else {
                                    Text(profile.name)
                                }
                            }
                        }
                        Divider()
                        Button {
                            manager.showProfilesSheet = true
                        } label: {
                            Label("Manage Profiles…", systemImage: "person.2.crop.square.stack")
                        }
                        Button {
                            manager.exportBackup()
                        } label: {
                            Label("Export Settings (.json)…", systemImage: "square.and.arrow.up")
                        }
                        Button {
                            manager.importBackup()
                        } label: {
                            Label("Import Settings (.json)…", systemImage: "square.and.arrow.down")
                        }
                    } label: {
                        Label(manager.activeProfileName, systemImage: "person.crop.rectangle.stack")
                    }
                    .controlSize(.small)
                    .help("Switch profile, manage profiles, or export/import settings")

                    Button {
                        manager.showGeoIPSheet = true
                    } label: {
                        Label(manager.geoRules.isEmpty ? "GeoIP" : "GeoIP (\(manager.geoRules.count))", systemImage: "globe")
                    }
                    .controlSize(.small)
                    .help("Bypass all IP ranges of selected countries (Iran, China, Russia, etc.)")

                    Button {
                        manager.showLeakCheckSheet = true
                    } label: {
                        Label("Leak Check", systemImage: "shield.lefthalf.filled")
                    }
                    .controlSize(.small)
                    .help("Test IPv4/IPv6, STUN (WebRTC UDP), DNS leaks, and WHOIS lookup")

                    Button {
                        openWindow(id: "cert-finder")
                    } label: {
                        Label("Cert Finder", systemImage: "lock.shield")
                    }
                    .controlSize(.small)
                    .help("Inspect TLS certificate chains, trust/OCSP status, SANs, hashes, and SSL pinning")

                    Button {
                        manager.showScanAppsSheet = true
                    } label: {
                        Label("Scan Apps", systemImage: "app.connected.to.app.below.fill")
                    }
                    .controlSize(.small)
                    .help("Scan running macOS apps and import their active IPv4 connections")

                    Toggle("DNS List (\(manager.dnsServers.count))", isOn: $manager.showDNSManager)
                        .toggleStyle(.button)
                        .controlSize(.small)
                }

                Divider()

                HStack(spacing: 20) {
                    endpointView(
                        option: .wifi,
                        endpoint: manager.wifiEndpoint,
                        manualGW: $manager.manualWiFiGateway
                    )

                    Divider()
                        .frame(height: 22)

                    endpointView(
                        option: .lan,
                        endpoint: manager.lanEndpoint,
                        manualGW: $manager.manualLANGateway
                    )

                    Spacer()

                    Toggle("Manual GW", isOn: $manager.useManualGateways)
                        .toggleStyle(.checkbox)
                        .font(.caption)
                }
                .font(.callout)
            }
            .padding(6)
        }
    }

    private var appIconView: some View {
        Group {
            if let url = Bundle.main.url(forResource: "AppIcon", withExtension: "png"),
               let nsImage = NSImage(contentsOf: url) {
                Image(nsImage: nsImage)
                    .resizable()
                    .interpolation(.high)
                    .aspectRatio(contentMode: .fit)
                    .frame(width: 40, height: 40)
            } else {
                Image(systemName: "network")
                    .font(.title2)
                    .frame(width: 40, height: 40)
            }
        }
    }

    private func endpointView(option: RouteInterfaceOption, endpoint: NetworkEndpoint?, manualGW: Binding<String>) -> some View {
        let detected = endpoint?.gateway ?? ""
        let dev = endpoint?.device ?? "—"
        return HStack(spacing: 6) {
            Image(systemName: option.iconName)
                .foregroundStyle(detected.isEmpty ? .orange : .green)
            Text("\(option.label) (\(dev)):")
                .foregroundStyle(.secondary)
            if manager.useManualGateways {
                TextField("Gateway IP", text: manualGW)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.caption, design: .monospaced))
                    .frame(width: 118)
            } else {
                Text(detected.isEmpty ? "Not detected" : detected)
                    .font(.system(.callout, design: .monospaced))
                    .foregroundStyle(detected.isEmpty ? .red : .primary)
            }
        }
    }

    private var dnsManagerCard: some View {
        GroupBox("Custom DNS Servers") {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    TextField("Name (e.g. Google DNS)", text: $manager.newDNSName)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 180)
                        .onSubmit(submitNewDNS)

                    TextField("DNS IP (e.g. 8.8.8.8)", text: $manager.newDNSIP)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.body, design: .monospaced))
                        .frame(width: 200)
                        .onSubmit(submitNewDNS)

                    Button {
                        submitNewDNS()
                    } label: {
                        Label("Add DNS", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(RabbitTheme.accent)
                    .controlSize(.small)
                    .disabled(manager.newDNSName.trimmingCharacters(in: .whitespaces).isEmpty || manager.newDNSIP.trimmingCharacters(in: .whitespaces).isEmpty)

                    Spacer()
                }

                if manager.dnsServers.isEmpty {
                    Text("No custom DNS servers added yet. Add one above to select it per domain.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    HStack(spacing: 8) {
                        ForEach(manager.dnsServers) { server in
                            HStack(spacing: 6) {
                                Image(systemName: "server.rack")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                Text(server.name)
                                    .font(.caption.weight(.medium))
                                Text(server.ip)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                if !server.isAuto {
                                    Button {
                                        manager.deleteDNS(server)
                                    } label: {
                                        Image(systemName: "xmark.circle.fill")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(Color.secondary.opacity(0.12))
                            .clipShape(Capsule())
                        }
                        Spacer()
                    }
                }
            }
            .padding(6)
        }
    }

    private var addRuleCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    TextField("IP, CIDR, domain, or wildcard (e.g. 192.168.10.0/24, app.example.com, *.ir)", text: $manager.newTarget)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.body, design: .monospaced))
                        .onSubmit(submitNewRule)

                    Picker("", selection: $manager.newRouteVia) {
                        ForEach(RouteInterfaceOption.allCases) { option in
                            Text(option.label).tag(option)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 108)

                    Picker("DNS", selection: $manager.newDNSServerID) {
                        Text("System DNS").tag(UUID?.none)
                        ForEach(manager.dnsServers) { server in
                            Text(server.name).tag(UUID?.some(server.id))
                        }
                    }
                    .labelsHidden()
                    .frame(width: 120)
                    .help("DNS server used when adding a domain")

                    TextField("Note", text: $manager.newNote)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 95)
                        .onSubmit(submitNewRule)

                    Button {
                        submitNewRule()
                    } label: {
                        Label("Add", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(RabbitTheme.accent)
                    .disabled(manager.newTarget.trimmingCharacters(in: .whitespaces).isEmpty)
                }

                HStack(spacing: 8) {
                    Text("Quick add:")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    presetButton("192.168.0.0/16", note: "Office / LAN")
                    presetButton("10.0.0.0/8", note: "Private 10.x")
                    presetButton("172.16.0.0/12", note: "Private 172.x")

                    Spacer()
                }
            }
            .padding(6)
        }
    }

    private func presetButton(_ cidr: String, note: String) -> some View {
        Button(cidr) {
            _ = manager.addRule(target: cidr, note: note, routeVia: manager.newRouteVia, dnsServerID: nil)
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .font(.system(.caption, design: .monospaced))
    }

    private func errorBanner(_ message: String) -> some View {
        HStack {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.red)
            Text(message)
                .font(.caption)
            Spacer()
            Button {
                manager.lastError = nil
            } label: {
                Image(systemName: "xmark")
                    .font(.caption2)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(Color.red.opacity(0.1))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private var rulesListCard: some View {
        GroupBox {
            if manager.rules.isEmpty {
                VStack(spacing: 6) {
                    Image(systemName: "network")
                        .font(.largeTitle)
                        .foregroundStyle(.tertiary)
                    Text("No bypass rules added yet")
                        .font(.headline)
                        .foregroundStyle(.secondary)
                    Text("Add an IP, subnet, or domain above, pick Wi-Fi or LAN (and DNS for domains), then click Apply Routes.")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(24)
            } else {
                List {
                    ForEach(manager.rules) { rule in
                        HStack(spacing: 10) {
                            Toggle("", isOn: Binding(
                                get: { rule.isEnabled },
                                set: { _ in manager.toggleRule(rule) }
                            ))
                            .labelsHidden()
                            .toggleStyle(.checkbox)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(rule.target)
                                        .font(.system(.body, design: .monospaced))
                                        .foregroundStyle(rule.isEnabled ? .primary : .secondary)
                                    if rule.isWildcardDomain {
                                        Text("Wildcard DNS")
                                            .font(.caption2.weight(.medium))
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(isDark ? Color.blue.opacity(0.22) : Color.blue.opacity(0.14))
                                            .foregroundStyle(isDark ? Color(red: 0.55, green: 0.80, blue: 1.0) : Color.blue)
                                            .clipShape(Capsule())
                                    } else if rule.isDomain {
                                        Text("Domain")
                                            .font(.caption2.weight(.medium))
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(isDark ? Color.white.opacity(0.14) : Color.accentColor.opacity(0.14))
                                            .foregroundStyle(isDark ? Color(white: 0.88) : RabbitTheme.accent)
                                            .clipShape(Capsule())
                                    }
                                }
                                if rule.isWildcardDomain {
                                    let suffix = rule.wildcardSuffix ?? ""
                                    if let dns = manager.dnsServer(for: rule.dnsServerID) {
                                        Text("→ /etc/resolver/\(suffix) (\(dns.ip)) • DNS only (use GeoIP to bypass traffic)")
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                    } else {
                                        Text("Select a DNS server for /etc/resolver/\(suffix)")
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(.orange)
                                    }
                                } else if rule.isDomain {
                                    Text(rule.resolvedIPs.isEmpty ? "DNS not resolved yet" : "→ \(rule.resolvedIPs.joined(separator: ", "))")
                                        .font(.system(.caption2, design: .monospaced))
                                        .foregroundStyle(rule.resolvedIPs.isEmpty ? .orange : .secondary)
                                }
                                if !rule.note.isEmpty {
                                    Text(rule.note)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }

                            Spacer()

                            HStack(spacing: 4) {
                                Text("VPN")
                                    .font(.caption2.weight(.medium))
                                    .foregroundStyle(rule.useVPN ? .blue : .secondary)
                                Toggle("", isOn: Binding(
                                    get: { rule.useVPN },
                                    set: { manager.setRuleUseVPN(ruleID: rule.id, enabled: $0) }
                                ))
                                .labelsHidden()
                                .toggleStyle(.switch)
                                .controlSize(.mini)
                            }
                            .fixedSize()
                            .help("ON: route through VPN (disables custom DNS & bypass). OFF: bypass VPN via Wi-Fi/LAN.")

                            if rule.isWildcardDomain {
                                Picker("", selection: Binding(
                                    get: { rule.dnsServerID },
                                    set: { manager.setRuleDNS(ruleID: rule.id, dnsID: $0) }
                                )) {
                                    Text("Select DNS").tag(UUID?.none)
                                    ForEach(manager.dnsServers) { server in
                                        Text(server.name).tag(UUID?.some(server.id))
                                    }
                                }
                                .labelsHidden()
                                .frame(width: 126)
                                .disabled(rule.useVPN)
                                .opacity(rule.useVPN ? 0.45 : 1.0)
                                .help("DNS server written to /etc/resolver/\(rule.wildcardSuffix ?? "")")
                            } else if rule.isDomain {
                                Picker("", selection: Binding(
                                    get: { rule.dnsServerID },
                                    set: { manager.setRuleDNS(ruleID: rule.id, dnsID: $0) }
                                )) {
                                    Text("System").tag(UUID?.none)
                                    ForEach(manager.dnsServers) { server in
                                        Text(server.name).tag(UUID?.some(server.id))
                                    }
                                }
                                .labelsHidden()
                                .frame(width: 122)
                                .disabled(rule.useVPN)
                                .opacity(rule.useVPN ? 0.45 : 1.0)
                                .help("Select which DNS resolves this domain")

                                Toggle("hosts", isOn: Binding(
                                    get: { rule.syncHosts },
                                    set: { manager.setRuleSyncHosts(ruleID: rule.id, enabled: $0) }
                                ))
                                .toggleStyle(.checkbox)
                                .font(.caption2)
                                .disabled(rule.useVPN)
                                .opacity(rule.useVPN ? 0.45 : 1.0)
                                .help("Write resolved IP into /etc/hosts so browsers bypass ExpressVPN DNS")

                                Button {
                                    manager.resolveDomainRule(id: rule.id)
                                } label: {
                                    Image(systemName: "arrow.triangle.2.circlepath")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .disabled(rule.useVPN)
                                .opacity(rule.useVPN ? 0.35 : 1.0)
                                .help("Re-resolve domain DNS now")
                            }

                            if !rule.isWildcardDomain {
                                Picker("", selection: Binding(
                                    get: { rule.routeVia },
                                    set: { manager.setRouteVia(ruleID: rule.id, option: $0) }
                                )) {
                                    ForEach(RouteInterfaceOption.allCases) { option in
                                        Text(option.label).tag(option)
                                    }
                                }
                                .pickerStyle(.segmented)
                                .frame(width: 98)
                                .disabled(rule.useVPN)
                                .opacity(rule.useVPN ? 0.45 : 1.0)
                            }

                            statusBadge(isActive: rule.isActive, desc: rule.actualRouteDesc, useVPN: rule.useVPN)

                            Button(role: .destructive) {
                                manager.deleteRule(rule)
                            } label: {
                                Image(systemName: "trash")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                            .help("Remove from list")
                        }
                        .padding(.vertical, 3)
                    }
                }
                .listStyle(.inset)
            }
        } label: {
            HStack {
                Text("Bypass Rules (\(manager.rules.filter(\.isEnabled).count) enabled)")
                Spacer()
                Text("Matched: \(manager.rules.filter(\.isActive).count)  •  Static routes on Mac: \(manager.staticRouteCount)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .frame(maxHeight: .infinity)
    }

    private func statusBadge(isActive: Bool, desc: String, useVPN: Bool = false) -> some View {
        let color: Color = useVPN ? .blue : (isActive ? .green : (desc.isEmpty ? .gray : .orange))
        let text = desc.isEmpty ? "Not checked" : desc
        return HStack(spacing: 4) {
            Circle()
                .fill(color)
                .frame(width: 7, height: 7)
            Text(text)
                .font(.caption2.weight(.medium))
                .foregroundStyle(color)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(color.opacity(0.12))
        .clipShape(Capsule())
        .frame(minWidth: 92)
    }

    private var actionBar: some View {
        HStack(spacing: 8) {
            Button {
                manager.applyRoutes()
            } label: {
                if manager.isBusy {
                    ProgressView()
                        .controlSize(.small)
                } else {
                    Label("Apply Routes", systemImage: "checkmark.shield.fill")
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(RabbitTheme.accent)
            .disabled(manager.isBusy)

            Toggle("Auto-Apply", isOn: Binding(
                get: { manager.autoApply },
                set: { manager.setAutoApply($0) }
            ))
            .toggleStyle(.checkbox)
            .font(.caption)
            .help("Automatically apply routes & DNS whenever you toggle VPN, Wi-Fi/LAN, DNS, or switch profiles (requires No-Password mode)")

            Button {
                manager.removeRuleRoutes()
            } label: {
                Label("Remove Rules", systemImage: "minus.circle")
            }
            .disabled(manager.isBusy || manager.rules.isEmpty)

            Button(role: .destructive) {
                manager.showResetConfirm = true
            } label: {
                Label("Reset Routes (\(manager.staticRouteCount))", systemImage: "arrow.counterclockwise")
            }
            .disabled(manager.isBusy || manager.staticRouteCount == 0)

            Button {
                manager.copySudoCommand()
            } label: {
                Label("Copy sudo", systemImage: "doc.on.doc")
            }
            .disabled(manager.rules.filter(\.isEnabled).isEmpty)

            Spacer()

            Toggle("Logs", isOn: $manager.showLogs)
                .toggleStyle(.button)
                .controlSize(.small)
        }
    }

    private var logCard: some View {
        GroupBox {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 3) {
                    ForEach(manager.logMessages.indices, id: \.self) { i in
                        Text(manager.logMessages[i])
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding(4)
            }
            .frame(height: 105)
        } label: {
            HStack {
                Text("Activity Log")
                Spacer()
                Button("Open app.log") {
                    manager.openLogFile()
                }
                .buttonStyle(.link)
                .foregroundStyle(isDark ? Color(white: 0.85) : RabbitTheme.accent)
                .font(.caption)
            }
        }
    }

    private var footerBar: some View {
        HStack(spacing: 6) {
            Text("v\(manager.currentVersion)")
                .font(.caption2)
                .foregroundStyle(.tertiary)
            Text("•")
                .font(.caption2)
                .foregroundStyle(.tertiary)
            Button {
                if manager.updateAvailableVersion != nil {
                    manager.openUpdateDownload()
                } else {
                    manager.checkForUpdates(silent: false)
                }
            } label: {
                if manager.isCheckingUpdate {
                    HStack(spacing: 4) {
                        ProgressView()
                            .controlSize(.mini)
                        Text("Checking...")
                    }
                } else if let latest = manager.updateAvailableVersion {
                    HStack(spacing: 3) {
                        Circle()
                            .fill(Color.green)
                            .frame(width: 6, height: 6)
                        Text("Update \(latest)")
                    }
                } else {
                    Text("Check Update")
                }
            }
            .buttonStyle(.link)
            .font(.caption2.weight(.medium))
            .foregroundStyle(manager.updateAvailableVersion != nil ? Color.green : Color.blue)
            .disabled(manager.isCheckingUpdate)

            Text("•")
                .font(.caption2)
                .foregroundStyle(.tertiary)
            Text("Made by mohammadsml")
                .font(.caption2)
                .foregroundStyle(.secondary)
            Spacer()
            if let repoURL = URL(string: "https://github.com/mohammadsml/Rabbit-Network-Splitter") {
                Link("github.com/mohammadsml/Rabbit-Network-Splitter", destination: repoURL)
                    .font(.caption2)
                    .foregroundStyle(isDark ? Color(white: 0.85) : RabbitTheme.accent)
                    .tint(isDark ? Color(white: 0.85) : RabbitTheme.accent)
            }
        }
        .padding(.horizontal, 4)
        .padding(.top, 2)
    }

    private func submitNewRule() {
        if manager.addRule(
            target: manager.newTarget,
            note: manager.newNote,
            routeVia: manager.newRouteVia,
            dnsServerID: manager.newDNSServerID
        ) {
            manager.newTarget = ""
            manager.newNote = ""
        }
    }

    private func submitNewDNS() {
        if manager.addDNS(name: manager.newDNSName, ip: manager.newDNSIP) {
            manager.newDNSName = ""
            manager.newDNSIP = ""
        }
    }
}

/// Responsive wrapping flow layout (macOS 13.0+) so header buttons wrap onto new lines cleanly.
struct WrapLayout: Layout {
    var spacing: CGFloat = 6
    var lineSpacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > 0 && x + size.width > maxWidth {
                x = 0
                y += rowHeight + lineSpacing
                rowHeight = 0
            }
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
        }
        return CGSize(width: maxWidth.isFinite ? maxWidth : x, height: y + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX
        var y = bounds.minY
        var rowHeight: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > bounds.minX && x + size.width > bounds.maxX {
                x = bounds.minX
                y += rowHeight + lineSpacing
                rowHeight = 0
            }
            subview.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
        }
    }
}
