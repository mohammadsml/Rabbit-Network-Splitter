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
        .frame(minWidth: 980, minHeight: 610)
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
        .alert(manager.renamingFolderOldName == nil ? "New Folder" : "Rename Folder", isPresented: $manager.showFolderAlert) {
            TextField("Folder name (e.g. Bank, Work, Office)", text: $manager.folderNameInput)
            Button("Cancel", role: .cancel) {}
            Button(manager.renamingFolderOldName == nil ? "Move Here" : "Rename") {
                manager.commitFolderAlert()
            }
        } message: {
            Text(manager.renamingFolderOldName == nil
                ? "Enter a folder name to group this rule inside a collapsible section."
                : "Enter a new name for this folder.")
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

                // Row 2: Larger, crisp feature buttons with comfortable spacing
                WrapLayout(spacing: 8, lineSpacing: 8) {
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
                        HStack(spacing: 6) {
                            Image(systemName: "person.crop.rectangle.stack")
                                .font(.system(size: 13, weight: .semibold))
                            Text(manager.activeProfileName)
                                .font(.system(size: 12.5, weight: .medium))
                        }
                        .padding(.horizontal, 4)
                        .padding(.vertical, 2)
                    }
                    .controlSize(.regular)
                    .help("Switch profile, manage profiles, or export/import settings")

                    Button {
                        manager.showGeoIPSheet = true
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "globe")
                                .font(.system(size: 13, weight: .semibold))
                            Text(manager.geoRules.isEmpty ? "GeoIP" : "GeoIP (\(manager.geoRules.count))")
                                .font(.system(size: 12.5, weight: .medium))
                        }
                        .padding(.horizontal, 4)
                        .padding(.vertical, 2)
                    }
                    .controlSize(.regular)
                    .help("Bypass all IP ranges of selected countries (Iran, China, Russia, etc.)")

                    Button {
                        manager.showLeakCheckSheet = true
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "shield.lefthalf.filled")
                                .font(.system(size: 13, weight: .semibold))
                            Text("Leak Check")
                                .font(.system(size: 12.5, weight: .medium))
                        }
                        .padding(.horizontal, 4)
                        .padding(.vertical, 2)
                    }
                    .controlSize(.regular)
                    .help("Test IPv4/IPv6, STUN (WebRTC UDP), DNS leaks, and WHOIS lookup")

                    Button {
                        openWindow(id: "cert-finder")
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "lock.shield")
                                .font(.system(size: 13, weight: .semibold))
                            Text("Cert Finder")
                                .font(.system(size: 12.5, weight: .medium))
                        }
                        .padding(.horizontal, 4)
                        .padding(.vertical, 2)
                    }
                    .controlSize(.regular)
                    .help("Inspect TLS certificate chains, trust/OCSP status, SANs, hashes, and SSL pinning")

                    Button {
                        manager.showScanAppsSheet = true
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "app.connected.to.app.below.fill")
                                .font(.system(size: 13, weight: .semibold))
                            Text("Scan Apps")
                                .font(.system(size: 12.5, weight: .medium))
                        }
                        .padding(.horizontal, 4)
                        .padding(.vertical, 2)
                    }
                    .controlSize(.regular)
                    .help("Scan running macOS apps and import their active IPv4 connections")

                    Toggle(isOn: $manager.showDNSManager) {
                        HStack(spacing: 6) {
                            Image(systemName: "server.rack")
                                .font(.system(size: 13, weight: .semibold))
                            Text("DNS List (\(manager.dnsServers.count))")
                                .font(.system(size: 12.5, weight: .medium))
                        }
                        .padding(.horizontal, 4)
                        .padding(.vertical, 2)
                    }
                    .toggleStyle(.button)
                    .controlSize(.regular)
                }
                .padding(.top, 4)

                Divider()

                HStack(spacing: 16) {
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

                    Divider()
                        .frame(height: 22)

                    // Public / VPN Exit IP with Country Flag
                    if let pub = manager.headerPublicIP {
                        let isVPN = !manager.headerVPNInterface.isEmpty
                        HStack(spacing: 6) {
                            Image(systemName: isVPN ? "lock.fill" : "network")
                                .font(.caption)
                                .foregroundStyle(isVPN ? .green : .orange)
                            Text(isVPN ? "VPN (\(manager.headerVPNInterface)):" : "Public IP:")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.secondary)
                            Text("\(pub.flag) \(pub.ip)")
                                .font(.system(.caption, design: .monospaced).weight(.semibold))
                                .textSelection(.enabled)
                            if !pub.countryCode.isEmpty {
                                Text(pub.countryCode.uppercased())
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(isVPN ? .green : .secondary)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1)
                                    .background((isVPN ? Color.green : Color.secondary).opacity(0.14))
                                    .clipShape(Capsule())
                            }
                        }
                        .help(pub.locationText + (pub.asnOrgText.isEmpty ? "" : " • \(pub.asnOrgText)"))
                    } else if manager.headerLoadingIP {
                        HStack(spacing: 5) {
                            ProgressView().controlSize(.mini)
                            Text("Checking IP…")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    Spacer()

                    Toggle("Manual GW", isOn: $manager.useManualGateways)
                        .toggleStyle(.checkbox)
                        .font(.caption)
                }
                .font(.callout)
            }
            .padding(8)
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
        let pub = option == .wifi ? manager.wifiPublicIP : manager.lanPublicIP
        return VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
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
            if let pub {
                HStack(spacing: 4) {
                    Text("↳ \(pub.flag) \(pub.ip)")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    if !pub.countryCode.isEmpty {
                        Text(pub.countryCode.uppercased())
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 4)
                            .padding(.vertical, 0.5)
                            .background(Color.secondary.opacity(0.14))
                            .clipShape(Capsule())
                    }
                }
                .padding(.leading, 22)
                .help("\(option.label) Public IP • \(pub.locationText)")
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
                let groupNames = manager.existingGroupNames
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                    // Named collapsible folders (accordion)
                    ForEach(groupNames, id: \.self) { groupName in
                        let groupRules = manager.rules.filter { ($0.groupName ?? "") == groupName }
                        let isCollapsed = manager.collapsedGroups.contains(groupName)
                        let enabledCount = groupRules.filter(\.isEnabled).count
                        let matchedCount = groupRules.filter(\.isActive).count
                        let allEnabled = !groupRules.isEmpty && enabledCount == groupRules.count

                        // Folder Header
                        HStack(spacing: 8) {
                            Button {
                                withAnimation(.easeInOut(duration: 0.16)) {
                                    manager.toggleGroupCollapsed(groupName)
                                }
                            } label: {
                                HStack(spacing: 6) {
                                    Image(systemName: isCollapsed ? "chevron.right" : "chevron.down")
                                        .font(.caption2.weight(.bold))
                                        .foregroundStyle(.secondary)
                                        .frame(width: 12)
                                    Image(systemName: isCollapsed ? "folder.fill" : "folder.fill.badge.gearshape")
                                        .font(.caption)
                                        .foregroundStyle(RabbitTheme.accent)
                                    Text(groupName)
                                        .font(.callout.weight(.semibold))
                                        .foregroundStyle(.primary)
                                    Text("(\(enabledCount)/\(groupRules.count) on • \(matchedCount) matched)")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            Spacer()

                            Toggle("", isOn: Binding(
                                get: { allEnabled },
                                set: { manager.setGroupEnabled(groupName: groupName, enabled: $0) }
                            ))
                            .labelsHidden()
                            .toggleStyle(.checkbox)
                            .help("Enable or disable all rules in this folder")

                            Menu {
                                Button {
                                    manager.promptRenameFolder(groupName)
                                } label: {
                                    Label("Rename Folder…", systemImage: "pencil")
                                }
                                Button {
                                    manager.setGroupEnabled(groupName: groupName, enabled: true)
                                } label: {
                                    Label("Enable All", systemImage: "checkmark.circle")
                                }
                                Button {
                                    manager.setGroupEnabled(groupName: groupName, enabled: false)
                                } label: {
                                    Label("Disable All", systemImage: "circle")
                                }
                                Divider()
                                Button(role: .destructive) {
                                    manager.deleteGroup(groupName: groupName)
                                } label: {
                                    Label("Ungroup (Keep Rules)", systemImage: "folder.badge.minus")
                                }
                            } label: {
                                Image(systemName: "ellipsis.circle")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .menuStyle(.borderlessButton)
                            .frame(width: 20)
                        }
                        .padding(.vertical, 6)
                        .padding(.horizontal, 10)
                        .background(manager.dropTargetGroup == groupName ? RabbitTheme.accent.opacity(0.22) : Color.primary.opacity(0.055))
                        .overlay(
                            RoundedRectangle(cornerRadius: 6)
                                .stroke(manager.dropTargetGroup == groupName ? RabbitTheme.accent : Color.clear, lineWidth: 2)
                        )
                        .cornerRadius(6)
                        .padding(.horizontal, 6)
                        .padding(.top, 6)
                        .padding(.bottom, 2)
                        .onDrop(
                            of: ["public.text"],
                            isTargeted: Binding(
                                get: { manager.dropTargetGroup == groupName },
                                set: { targeted in
                                    if targeted {
                                        manager.dropTargetGroup = groupName
                                        manager.dropTargetRuleID = nil
                                    } else if manager.dropTargetGroup == groupName {
                                        manager.dropTargetGroup = nil
                                    }
                                }
                            )
                        ) { providers in
                            let fastID = manager.draggingRuleID?.uuidString
                            manager.draggingRuleID = nil
                            manager.dropTargetGroup = nil
                            manager.dropTargetRuleID = nil
                            if let idStr = fastID {
                                DispatchQueue.main.async {
                                    manager.moveRule(idString: idStr, toGroup: groupName)
                                }
                                return true
                            }
                            return Self.handleRuleDrop(providers: providers) { idStr in
                                DispatchQueue.main.async {
                                    manager.moveRule(idString: idStr, toGroup: groupName)
                                }
                            }
                        }

                        if !isCollapsed {
                            ForEach(groupRules) { rule in
                                ruleRow(rule, groupNames: groupNames)
                            }
                        }
                    }

                    // Ungrouped rules
                    let ungrouped = manager.rules.filter { ($0.groupName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "").isEmpty }
                    if !ungrouped.isEmpty {
                        if !groupNames.isEmpty {
                            Text("Ungrouped (\(ungrouped.count))")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.vertical, 5)
                                .padding(.horizontal, 10)
                                .background(manager.dropTargetGroup == "__ungrouped__" ? RabbitTheme.accent.opacity(0.20) : Color.clear)
                                .overlay(
                                    RoundedRectangle(cornerRadius: 6)
                                        .stroke(manager.dropTargetGroup == "__ungrouped__" ? RabbitTheme.accent : Color.clear, lineWidth: 2)
                                )
                                .cornerRadius(6)
                                .padding(.horizontal, 6)
                                .padding(.top, 8)
                                .contentShape(Rectangle())
                                .onDrop(
                                    of: ["public.text"],
                                    isTargeted: Binding(
                                        get: { manager.dropTargetGroup == "__ungrouped__" },
                                        set: { targeted in
                                            if targeted {
                                                manager.dropTargetGroup = "__ungrouped__"
                                                manager.dropTargetRuleID = nil
                                            } else if manager.dropTargetGroup == "__ungrouped__" {
                                                manager.dropTargetGroup = nil
                                            }
                                        }
                                    )
                                ) { providers in
                                    let fastID = manager.draggingRuleID?.uuidString
                                    manager.draggingRuleID = nil
                                    manager.dropTargetGroup = nil
                                    manager.dropTargetRuleID = nil
                                    if let idStr = fastID {
                                        DispatchQueue.main.async {
                                            manager.moveRule(idString: idStr, toGroup: nil)
                                        }
                                        return true
                                    }
                                    return Self.handleRuleDrop(providers: providers) { idStr in
                                        DispatchQueue.main.async {
                                            manager.moveRule(idString: idStr, toGroup: nil)
                                        }
                                    }
                                }
                        }
                        ForEach(ungrouped) { rule in
                            ruleRow(rule, groupNames: groupNames)
                        }
                    }
                    }
                    .padding(.vertical, 4)
                    .frame(maxWidth: .infinity, minHeight: 260, alignment: .topLeading)
                }
                .contextMenu {
                    Button {
                        manager.applyRoutes()
                    } label: {
                        Label("Apply Routes", systemImage: "checkmark.shield.fill")
                    }
                    Button {
                        manager.refreshNetworkAndStatus()
                    } label: {
                        Label("Refresh Status & IPs", systemImage: "arrow.clockwise")
                    }
                    Divider()
                    Button {
                        manager.showScanAppsSheet = true
                    } label: {
                        Label("Scan Apps…", systemImage: "app.connected.to.app.below.fill")
                    }
                    Button {
                        manager.showGeoIPSheet = true
                    } label: {
                        Label("GeoIP Bypass…", systemImage: "globe")
                    }
                    Button {
                        openWindow(id: "traffic-logs")
                    } label: {
                        Label("Traffic & Logs…", systemImage: "arrow.triangle.branch")
                    }
                    Button {
                        manager.showLeakCheckSheet = true
                    } label: {
                        Label("Leak Check…", systemImage: "shield.lefthalf.filled")
                    }
                    Button {
                        openWindow(id: "cert-finder")
                    } label: {
                        Label("Cert Finder…", systemImage: "lock.shield")
                    }
                    Divider()
                    Button {
                        manager.promptNewFolder(for: nil)
                    } label: {
                        Label("New Folder…", systemImage: "folder.badge.plus")
                    }
                    Button {
                        manager.showProfilesSheet = true
                    } label: {
                        Label("Manage Profiles…", systemImage: "person.2.crop.square.stack")
                    }
                    if !manager.rules.isEmpty {
                        Divider()
                        Button(role: .destructive) {
                            manager.removeRuleRoutes()
                        } label: {
                            Label("Remove Applied Rules", systemImage: "minus.circle")
                        }
                    }
                }
            }
        } label: {
            HStack(spacing: 10) {
                Text("Bypass Rules (\(manager.rules.filter(\.isEnabled).count) enabled)")
                Button {
                    manager.promptNewFolder(for: nil)
                } label: {
                    Label("New Folder", systemImage: "folder.badge.plus")
                        .font(.caption)
                }
                .buttonStyle(.borderless)
                .help("Create a new collapsible folder for organizing rules")
                Spacer()
                Text("Matched: \(manager.rules.filter(\.isActive).count)  •  Static routes on Mac: \(manager.staticRouteCount)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .frame(maxHeight: .infinity)
    }

    @ViewBuilder
    private func ruleRow(_ rule: RouteRule, groupNames: [String]) -> some View {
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
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                        .foregroundStyle(rule.isEnabled ? .primary : .secondary)
                                    if rule.isAppRule {
                                        Text("App")
                                            .font(.caption2.weight(.medium))
                                            .lineLimit(1)
                                            .fixedSize(horizontal: true, vertical: false)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Color.indigo.opacity(0.22))
                                            .foregroundStyle(isDark ? Color(red: 0.68, green: 0.72, blue: 1.0) : Color.indigo)
                                            .clipShape(Capsule())
                                    } else if rule.isWildcardDomain {
                                        Text("Wildcard DNS")
                                            .font(.caption2.weight(.medium))
                                            .lineLimit(1)
                                            .fixedSize(horizontal: true, vertical: false)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(isDark ? Color.blue.opacity(0.22) : Color.blue.opacity(0.14))
                                            .foregroundStyle(isDark ? Color(red: 0.55, green: 0.80, blue: 1.0) : Color.blue)
                                            .clipShape(Capsule())
                                    } else if rule.isDomain {
                                        Text("Domain")
                                            .font(.caption2.weight(.medium))
                                            .lineLimit(1)
                                            .fixedSize(horizontal: true, vertical: false)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(isDark ? Color.white.opacity(0.14) : Color.accentColor.opacity(0.14))
                                            .foregroundStyle(isDark ? Color(white: 0.88) : RabbitTheme.accent)
                                            .clipShape(Capsule())
                                    }
                                }
                                if rule.isAppRule {
                                    Text("→ \(rule.resolvedIPs.count) IP(s) tracked (old + live)")
                                        .font(.system(.caption2, design: .monospaced))
                                        .lineLimit(1)
                                        .truncationMode(.tail)
                                        .foregroundStyle(.secondary)
                                } else if rule.isWildcardDomain {
                                    let suffix = rule.wildcardSuffix ?? ""
                                    if let dns = manager.dnsServer(for: rule.dnsServerID) {
                                        Text("→ /etc/resolver/\(suffix) (\(dns.ip)) • DNS only (use GeoIP to bypass traffic)")
                                            .font(.system(.caption2, design: .monospaced))
                                            .lineLimit(1)
                                            .truncationMode(.tail)
                                            .foregroundStyle(.secondary)
                                    } else {
                                        Text("Select a DNS server for /etc/resolver/\(suffix)")
                                            .font(.system(.caption2, design: .monospaced))
                                            .lineLimit(1)
                                            .truncationMode(.tail)
                                            .foregroundStyle(.orange)
                                    }
                                } else if rule.isDomain {
                                    Text(rule.resolvedIPs.isEmpty ? "DNS not resolved yet" : "→ \(rule.resolvedIPs.joined(separator: ", "))")
                                        .font(.system(.caption2, design: .monospaced))
                                        .lineLimit(1)
                                        .truncationMode(.tail)
                                        .foregroundStyle(rule.resolvedIPs.isEmpty ? .orange : .secondary)
                                }
                                if !rule.note.isEmpty {
                                    Text(rule.note)
                                        .font(.caption)
                                        .lineLimit(1)
                                        .truncationMode(.tail)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .frame(minWidth: 220, alignment: .leading)

                            Spacer(minLength: 8)

                            // Fixed column: VPN Toggle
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
                            .frame(width: 62, alignment: .trailing)
                            .help("ON: route through VPN (disables custom DNS & bypass). OFF: bypass VPN via Wi-Fi/LAN.")

                            // Fixed column: Kill Switch Toggle (matches VPN switch)
                            HStack(spacing: 4) {
                                Text("KS")
                                    .font(.caption2.weight(.medium))
                                    .foregroundStyle(rule.killSwitch ? (manager.killSwitchEnabled ? .red : .orange) : .secondary)
                                Toggle("", isOn: Binding(
                                    get: { rule.killSwitch },
                                    set: { manager.setRuleKillSwitch(ruleID: rule.id, enabled: $0) }
                                ))
                                .labelsHidden()
                                .toggleStyle(.switch)
                                .controlSize(.mini)
                                .tint(manager.killSwitchEnabled ? .red : .orange)
                            }
                            .frame(width: 56, alignment: .trailing)
                            .disabled(rule.isWildcardDomain)
                            .opacity(rule.isWildcardDomain ? 0.35 : 1.0)
                            .help("Kill Switch: block this target if its assigned route drops so it won't leak onto another interface.")

                            // Fixed column: DNS / hosts / re-resolve (always occupies exact same width)
                            HStack(spacing: 6) {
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
                                    .frame(width: 122)
                                    .disabled(rule.useVPN)
                                    .opacity(rule.useVPN ? 0.45 : 1.0)
                                    .help("DNS server written to /etc/resolver/\(rule.wildcardSuffix ?? "")")
                                    Spacer(minLength: 0)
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
                                    .help("Write resolved IP into /etc/hosts so browsers bypass VPN DNS")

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
                                } else if rule.isAppRule {
                                    Button {
                                        manager.refreshAppRule(id: rule.id)
                                    } label: {
                                        Label("Sync IPs", systemImage: "arrow.triangle.2.circlepath")
                                            .font(.caption2)
                                    }
                                    .controlSize(.mini)
                                    .disabled(rule.useVPN)
                                    .help("Scan live traffic of this app and merge newly discovered IPs")
                                    Spacer(minLength: 0)
                                } else {
                                    Text("—")
                                        .font(.caption)
                                        .foregroundStyle(.tertiary)
                                        .frame(maxWidth: .infinity, alignment: .center)
                                }
                            }
                            .frame(width: 210, alignment: .leading)

                            // Fixed column: Route (Wi-Fi / LAN)
                            Group {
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
                                } else {
                                    Text("DNS only")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .frame(width: 98, alignment: .center)

                            // Fixed column: Status badge
                            statusBadge(isActive: rule.isActive, desc: rule.actualRouteDesc, useVPN: rule.useVPN)
                                .frame(width: 112, alignment: .trailing)

                            // Fixed column: Folder / Group menu
                            Menu {
                                ForEach(groupNames, id: \.self) { gName in
                                    Button {
                                        manager.setRuleGroup(ruleID: rule.id, groupName: gName)
                                    } label: {
                                        if rule.groupName == gName {
                                            Label(gName, systemImage: "checkmark")
                                        } else {
                                            Label(gName, systemImage: "folder")
                                        }
                                    }
                                }
                                if !groupNames.isEmpty {
                                    Divider()
                                }
                                Button {
                                    manager.promptNewFolder(for: rule.id)
                                } label: {
                                    Label("New Folder…", systemImage: "folder.badge.plus")
                                }
                                if rule.groupName != nil {
                                    Button {
                                        manager.setRuleGroup(ruleID: rule.id, groupName: nil)
                                    } label: {
                                        Label("Remove from Folder", systemImage: "folder.badge.minus")
                                    }
                                }
                            } label: {
                                Image(systemName: rule.groupName != nil ? "folder.fill" : "folder")
                                    .foregroundStyle(rule.groupName != nil ? RabbitTheme.accent : .secondary)
                            }
                            .menuStyle(.borderlessButton)
                            .frame(width: 24, alignment: .center)
                            .help("Move rule into a folder")

                            // Fixed column: Delete
                            Button(role: .destructive) {
                                manager.deleteRule(rule)
                            } label: {
                                Image(systemName: "trash")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                            .frame(width: 22, alignment: .center)
                            .help("Remove from list")
                        }
                        .padding(.vertical, 5)
                        .padding(.horizontal, 4)
                        .background(manager.dropTargetRuleID == rule.id ? RabbitTheme.accent.opacity(0.10) : Color.clear)
                        .overlay(alignment: .top) {
                            if manager.dropTargetRuleID == rule.id {
                                HStack(spacing: 0) {
                                    Circle()
                                        .fill(RabbitTheme.accent)
                                        .frame(width: 7, height: 7)
                                    Rectangle()
                                        .fill(RabbitTheme.accent)
                                        .frame(height: 2.5)
                                }
                                .offset(y: -1)
                            }
                        }
                        .overlay(alignment: .bottom) {
                            Rectangle()
                                .fill(Color.primary.opacity(isDark ? 0.12 : 0.09))
                                .frame(height: 1)
                        }
                        .padding(.horizontal, 8)
                        .contentShape(Rectangle())
                        .onDrag {
                            manager.draggingRuleID = rule.id
                            return NSItemProvider(object: rule.id.uuidString as NSString)
                        }
                        .onDrop(
                            of: ["public.text"],
                            isTargeted: Binding(
                                get: { manager.dropTargetRuleID == rule.id },
                                set: { targeted in
                                    if targeted {
                                        manager.dropTargetRuleID = rule.id
                                        manager.dropTargetGroup = nil
                                    } else if manager.dropTargetRuleID == rule.id {
                                        manager.dropTargetRuleID = nil
                                    }
                                }
                            )
                        ) { providers in
                            let fastID = manager.draggingRuleID?.uuidString
                            manager.draggingRuleID = nil
                            manager.dropTargetRuleID = nil
                            manager.dropTargetGroup = nil
                            if let idStr = fastID {
                                DispatchQueue.main.async {
                                    manager.moveRule(idString: idStr, beforeRuleID: rule.id)
                                }
                                return true
                            }
                            return Self.handleRuleDrop(providers: providers) { idStr in
                                DispatchQueue.main.async {
                                    manager.moveRule(idString: idStr, beforeRuleID: rule.id)
                                }
                            }
                        }
                        .contextMenu {
                            Button {
                                manager.toggleRule(rule)
                            } label: {
                                Label(rule.isEnabled ? "Disable Rule" : "Enable Rule", systemImage: rule.isEnabled ? "circle" : "checkmark.circle")
                            }
                            Button {
                                manager.setRuleUseVPN(ruleID: rule.id, enabled: !rule.useVPN)
                            } label: {
                                Label(rule.useVPN ? "Switch to Bypass (Wi-Fi/LAN)" : "Route via VPN", systemImage: rule.useVPN ? "network" : "lock.fill")
                            }
                            if !rule.isWildcardDomain {
                                Button {
                                    manager.setRuleKillSwitch(ruleID: rule.id, enabled: !rule.killSwitch)
                                } label: {
                                    Label(rule.killSwitch ? "Disable Kill Switch" : "Enable Kill Switch", systemImage: rule.killSwitch ? "lock.open" : "lock.shield")
                                }
                            }
                            if !rule.isWildcardDomain && !rule.useVPN {
                                Divider()
                                Button {
                                    manager.setRouteVia(ruleID: rule.id, option: .wifi)
                                } label: {
                                    Label("Route via Wi-Fi", systemImage: "wifi")
                                }
                                Button {
                                    manager.setRouteVia(ruleID: rule.id, option: .lan)
                                } label: {
                                    Label("Route via LAN", systemImage: "cable.connector")
                                }
                            }
                            if rule.isDomain && !rule.useVPN {
                                Divider()
                                Button {
                                    manager.resolveDomainRule(id: rule.id)
                                } label: {
                                    Label("Re-resolve DNS", systemImage: "arrow.triangle.2.circlepath")
                                }
                            } else if rule.isAppRule && !rule.useVPN {
                                Divider()
                                Button {
                                    manager.refreshAppRule(id: rule.id)
                                } label: {
                                    Label("Sync App IPs", systemImage: "arrow.triangle.2.circlepath")
                                }
                            }
                            Divider()
                            Button {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(rule.target, forType: .string)
                            } label: {
                                Label("Copy \"\(rule.target)\"", systemImage: "doc.on.doc")
                            }
                            Menu {
                                ForEach(groupNames, id: \.self) { gName in
                                    Button {
                                        manager.setRuleGroup(ruleID: rule.id, groupName: gName)
                                    } label: {
                                        if rule.groupName == gName {
                                            Label(gName, systemImage: "checkmark")
                                        } else {
                                            Label(gName, systemImage: "folder")
                                        }
                                    }
                                }
                                if !groupNames.isEmpty {
                                    Divider()
                                }
                                Button {
                                    manager.promptNewFolder(for: rule.id)
                                } label: {
                                    Label("New Folder…", systemImage: "folder.badge.plus")
                                }
                                if rule.groupName != nil {
                                    Button {
                                        manager.setRuleGroup(ruleID: rule.id, groupName: nil)
                                    } label: {
                                        Label("Remove from Folder", systemImage: "folder.badge.minus")
                                    }
                                }
                            } label: {
                                Label("Move to Folder", systemImage: "folder")
                            }
                            Divider()
                            Button(role: .destructive) {
                                manager.deleteRule(rule)
                            } label: {
                                Label("Delete Rule", systemImage: "trash")
                            }
                        }
    }

    private static func handleRuleDrop(providers: [NSItemProvider], completion: @escaping (String) -> Void) -> Bool {
        guard let provider = providers.first(where: { $0.canLoadObject(ofClass: NSString.self) }) else {
            return false
        }
        provider.loadObject(ofClass: NSString.self) { object, _ in
            if let str = object as? String {
                completion(str)
            }
        }
        return true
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
                manager.setMasterKillSwitch(!manager.killSwitchEnabled)
            } label: {
                Label(
                    manager.killSwitchRuleCount > 0 ? "Kill Switch (\(manager.killSwitchRuleCount))" : "Kill Switch",
                    systemImage: manager.killSwitchEnabled ? "lock.shield.fill" : "lock.shield"
                )
            }
            .tint(manager.killSwitchEnabled ? .red : .secondary)
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(manager.isBusy)
            .help("Master toggle: enforce macOS pf firewall Kill Switch on all locked rules")

            Button {
                manager.removeRuleRoutes()
            } label: {
                Label("Remove", systemImage: "minus.circle")
            }
            .disabled(manager.isBusy || manager.rules.isEmpty)

            Button(role: .destructive) {
                manager.showResetConfirm = true
            } label: {
                Label("Reset (\(manager.staticRouteCount))", systemImage: "arrow.counterclockwise")
            }
            .disabled(manager.isBusy || manager.staticRouteCount == 0)

            Button {
                manager.copySudoCommand()
            } label: {
                Label("Copy sudo", systemImage: "doc.on.doc")
            }
            .disabled(manager.rules.filter(\.isEnabled).isEmpty)

            Spacer()

            Button {
                openWindow(id: "traffic-logs")
            } label: {
                Label("Logs", systemImage: "arrow.triangle.branch")
            }
            .controlSize(.small)
            .help("Open live OS traffic flow & app activity logs window")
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
