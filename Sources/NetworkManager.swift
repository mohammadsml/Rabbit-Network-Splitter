import Foundation
import AppKit
import Darwin

struct RouteEntry {
    let destination: String
    let gateway: String
    let flags: String
    let netif: String
}

@MainActor
final class NetworkManager: ObservableObject {
    @Published var wifiEndpoint: NetworkEndpoint? = nil
    @Published var lanEndpoint: NetworkEndpoint? = nil
    @Published var manualWiFiGateway: String = ""
    @Published var manualLANGateway: String = ""
    @Published var useManualGateways: Bool = false

    @Published var dnsServers: [DNSServer] = []
    @Published var newDNSName: String = ""
    @Published var newDNSIP: String = ""
    @Published var showDNSManager: Bool = false

    @Published var profiles: [BypassProfile] = []
    @Published var activeProfileID: UUID? = nil
    @Published var showProfilesSheet: Bool = false
    @Published var newProfileName: String = ""

    @Published var geoRules: [GeoBypassRule] = []
    @Published var showGeoIPSheet: Bool = false
    @Published var geoBusyCode: String? = nil
    @Published var customCountryCode: String = ""
    @Published var geoDefaultVia: RouteInterfaceOption = .wifi

    @Published var rules: [RouteRule] = []
    @Published var staticRouteCount: Int = 0
    @Published var isBusy: Bool = false
    @Published var logMessages: [String] = []
    @Published var lastError: String? = nil

    @Published var newTarget: String = ""
    @Published var newNote: String = ""
    @Published var newRouteVia: RouteInterfaceOption = .wifi
    @Published var newDNSServerID: UUID? = nil
    @Published var showLogs: Bool = false
    @Published var showResetConfirm: Bool = false
    @Published var showScanAppsSheet: Bool = false
    @Published var showLeakCheckSheet: Bool = false
    @Published var showCertFinderSheet: Bool = false
    @Published var hasPasswordlessRoute: Bool = false
    @Published var autoApply: Bool = false
    @Published var killSwitchEnabled: Bool = UserDefaults.standard.bool(forKey: "killSwitchEnabled")
    @Published var headerPublicIP: IPIdentityInfo? = nil
    @Published var wifiPublicIP: IPIdentityInfo? = nil
    @Published var lanPublicIP: IPIdentityInfo? = nil
    @Published var headerVPNInterface: String = ""
    @Published var headerLoadingIP: Bool = false
    @Published var themeMode: AppThemeMode = .light

    var killSwitchRuleCount: Int {
        rules.filter { $0.isEnabled && $0.killSwitch && !$0.isWildcardDomain }.count
    }

    private var lastAppliedPFLines: [String] = []
    private var autoApplyTask: Task<Void, Never>? = nil

    // Collapsible route folders
    @Published var collapsedGroups: Set<String> = Set(UserDefaults.standard.stringArray(forKey: "collapsedGroups") ?? [])
    @Published var showFolderAlert: Bool = false
    @Published var folderNameInput: String = ""
    @Published var pendingFolderRuleID: UUID? = nil
    @Published var renamingFolderOldName: String? = nil
    @Published var dropTargetRuleID: UUID? = nil
    @Published var dropTargetGroup: String? = nil
    var draggingRuleID: UUID? = nil
    @Published var customGroupNames: [String] = UserDefaults.standard.stringArray(forKey: "customGroupNames") ?? []

    var existingGroupNames: [String] {
        var seen = Set<String>()
        var result: [String] = []
        for g in customGroupNames {
            let trimmed = g.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty && !seen.contains(trimmed) {
                seen.insert(trimmed)
                result.append(trimmed)
            }
        }
        for r in rules {
            guard let g = r.groupName?.trimmingCharacters(in: .whitespacesAndNewlines), !g.isEmpty else { continue }
            if !seen.contains(g) {
                seen.insert(g)
                result.append(g)
            }
        }
        return result.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    // Serverless GitHub update checker
    @Published var isCheckingUpdate: Bool = false
    @Published var updateAvailableVersion: String? = nil
    @Published var updateReleaseURL: String? = nil
    @Published var updateDownloadURL: String? = nil
    @Published var updateNotes: String = ""
    @Published var showUpdateAlert: Bool = false
    @Published var updateAlertTitle: String = ""
    @Published var updateAlertMessage: String = ""

    let appScanner = AppScanner()
    let leakCheckVM = LeakCheckViewModel()
    let certFinderVM = CertFinderViewModel()
    let trafficLogVM = TrafficLogViewModel()
    let store = RuleStore()
    nonisolated static let hostsBeginMarker = "# BEGIN WiFiBypass"
    nonisolated static let hostsEndMarker = "# END WiFiBypass"

    init() {
        if let saved = store.loadProfiles(), !saved.profiles.isEmpty {
            profiles = saved.profiles
            let selected = saved.profiles.first(where: { $0.id == saved.activeProfileID }) ?? saved.profiles[0]
            activeProfileID = selected.id
            rules = selected.rules
            dnsServers = selected.dnsServers
            geoRules = selected.geoRules
        } else {
            // Migrate existing rules.json + dns.json into a Default profile
            let legacyRules = store.load()
            let legacyDNS = store.loadDNS()
            let defaultProfile = BypassProfile(name: "Default", rules: legacyRules, dnsServers: legacyDNS, geoRules: [])
            profiles = [defaultProfile]
            activeProfileID = defaultProfile.id
            rules = legacyRules
            dnsServers = legacyDNS
            geoRules = []
            syncActiveProfileToStore()
        }
        if let savedTheme = UserDefaults.standard.string(forKey: "themeMode"),
           let mode = AppThemeMode(rawValue: savedTheme) {
            themeMode = mode
        }
        hasPasswordlessRoute = Self.checkPasswordlessRoute()
        if UserDefaults.standard.object(forKey: "autoApply") != nil {
            autoApply = UserDefaults.standard.bool(forKey: "autoApply")
        } else {
            autoApply = hasPasswordlessRoute
        }
        refreshNetworkAndStatus()
        seedDefaultDNSIfNeeded()
    }

    func setAutoApply(_ enabled: Bool) {
        autoApply = enabled
        UserDefaults.standard.set(enabled, forKey: "autoApply")
        if enabled && !hasPasswordlessRoute {
            lastError = "Tip: enable No-Password mode in the top bar so Auto-Apply runs silently without prompts."
        }
        log("Auto-Apply turned \(enabled ? "ON" : "OFF")")
    }

    func scheduleAutoApply() {
        guard autoApply else { return }
        guard hasPasswordlessRoute else {
            log("Auto-Apply skipped (enable No-Password mode to apply automatically).")
            return
        }
        autoApplyTask?.cancel()
        autoApplyTask = Task {
            try? await Task.sleep(nanoseconds: 350_000_000)
            if Task.isCancelled { return }
            if !isBusy && !rules.isEmpty {
                applyRoutes()
            }
        }
    }

    func cycleThemeMode() {
        let all = AppThemeMode.allCases
        guard let idx = all.firstIndex(of: themeMode) else { return }
        let next = all[(idx + 1) % all.count]
        themeMode = next
        UserDefaults.standard.set(next.rawValue, forKey: "themeMode")
        log("Theme switched to \(next.label)")
    }

    var currentVersion: String {
        (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "1.3"
    }

    func checkForUpdates(silent: Bool = false) {
        guard !isCheckingUpdate else { return }
        guard let url = URL(string: "https://api.github.com/repos/mohammadsml/Rabbit-Network-Splitter/releases/latest") else { return }
        isCheckingUpdate = true
        if !silent {
            log("Checking GitHub for updates (current: v\(currentVersion))...")
        }

        var request = URLRequest(url: url, timeoutInterval: 10)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("RabbitNetworkSplitter/\(currentVersion)", forHTTPHeaderField: "User-Agent")

        let current = currentVersion
        Task {
            do {
                let (data, response) = try await URLSession.shared.data(for: request)
                isCheckingUpdate = false
                guard let http = response as? HTTPURLResponse, http.statusCode == 200,
                      let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let tagName = json["tag_name"] as? String else {
                    if !silent {
                        updateAlertTitle = "Update Check Failed"
                        updateAlertMessage = "Could not reach GitHub Releases. Please check your internet connection."
                        showUpdateAlert = true
                    }
                    return
                }

                let remoteClean = tagName.trimmingCharacters(in: CharacterSet(charactersIn: "vV "))
                let htmlURL = (json["html_url"] as? String) ?? "https://github.com/mohammadsml/Rabbit-Network-Splitter/releases"
                let notes = (json["body"] as? String) ?? ""
                var dmgURL: String? = nil
                if let assets = json["assets"] as? [[String: Any]] {
                    for asset in assets {
                        if let name = asset["name"] as? String, name.hasSuffix(".dmg"),
                           let dl = asset["browser_download_url"] as? String {
                            dmgURL = dl
                            break
                        }
                    }
                }

                if Self.compareVersions(remoteClean, isNewerThan: current) {
                    updateAvailableVersion = tagName
                    updateReleaseURL = htmlURL
                    updateDownloadURL = dmgURL
                    updateNotes = notes
                    log("Update available: \(tagName) (current: v\(current))")
                    updateAlertTitle = "Update Available: \(tagName)"
                    let preview = notes.trimmingCharacters(in: .whitespacesAndNewlines)
                    let shortNotes = preview.isEmpty ? "" : "\n\n" + String(preview.prefix(260))
                    updateAlertMessage = "You are using v\(current). A new version (\(tagName)) is available on GitHub.\(shortNotes)"
                    showUpdateAlert = true
                } else {
                    updateAvailableVersion = nil
                    log("App is up to date (v\(current), latest: \(tagName))")
                    if !silent {
                        updateAlertTitle = "You're Up to Date"
                        updateAlertMessage = "Rabbit Network Splitter v\(current) is the latest version."
                        showUpdateAlert = true
                    }
                }
            } catch {
                isCheckingUpdate = false
                log("Update check error: \(error.localizedDescription)")
                if !silent {
                    updateAlertTitle = "Update Check Failed"
                    updateAlertMessage = error.localizedDescription
                    showUpdateAlert = true
                }
            }
        }
    }

    func openUpdateDownload() {
        let target = updateDownloadURL ?? updateReleaseURL ?? "https://github.com/mohammadsml/Rabbit-Network-Splitter/releases"
        if let url = URL(string: target) {
            NSWorkspace.shared.open(url)
        }
    }

    nonisolated private static func compareVersions(_ remote: String, isNewerThan local: String) -> Bool {
        let rParts = remote.split(separator: ".").compactMap { Int($0) }
        let lParts = local.split(separator: ".").compactMap { Int($0) }
        let count = max(rParts.count, lParts.count)
        for i in 0..<count {
            let r = i < rParts.count ? rParts[i] : 0
            let l = i < lParts.count ? lParts[i] : 0
            if r != l { return r > l }
        }
        return false
    }

    func importScannedIPs(_ ips: [String], appName: String, routeVia: RouteInterfaceOption) {
        var added = 0
        for raw in ips {
            let ip = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard IPValidator.isValidIPv4(ip) else { continue }
            if rules.contains(where: { $0.target == ip }) { continue }
            rules.append(RouteRule(
                target: ip,
                note: appName,
                isEnabled: true,
                routeVia: routeVia,
                dnsServerID: nil,
                syncHosts: false
            ))
            added += 1
        }
        if added > 0 {
            saveRules()
            refreshRouteStatuses()
            log("Imported \(added) IP(s) from \(appName) via \(routeVia.label)")
        } else {
            log("No new IPs imported from \(appName) (already in list).")
        }
    }

    private func seedDefaultDNSIfNeeded() {
        guard dnsServers.isEmpty else { return }
        dnsServers.append(DNSServer(name: "Google DNS", ip: "8.8.8.8"))
        store.saveDNS(dnsServers)
        log("Seeded default DNS list with Google DNS (8.8.8.8)")
    }

    func activeGateway(for option: RouteInterfaceOption) -> String {
        if useManualGateways {
            let val = option == .wifi ? manualWiFiGateway : manualLANGateway
            return val.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        switch option {
        case .wifi: return wifiEndpoint?.gateway ?? ""
        case .lan: return lanEndpoint?.gateway ?? ""
        }
    }

    func dnsServer(for id: UUID?) -> DNSServer? {
        guard let id = id else { return nil }
        return dnsServers.first(where: { $0.id == id })
    }

    func log(_ message: String) {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        let line = "[\(formatter.string(from: Date()))] \(message)"
        logMessages.insert(line, at: 0)
        if logMessages.count > 150 {
            logMessages.removeLast(logMessages.count - 150)
        }
        store.appendLog(line)
    }

    var activeProfileName: String {
        profiles.first(where: { $0.id == activeProfileID })?.name ?? "Default"
    }

    func syncActiveProfileToStore() {
        if let idx = profiles.firstIndex(where: { $0.id == activeProfileID }) {
            profiles[idx].rules = rules
            profiles[idx].dnsServers = dnsServers
            profiles[idx].geoRules = geoRules
        }
        store.saveProfiles(RabbitBackup(version: 1, exportedAt: Date(), activeProfileID: activeProfileID, profiles: profiles))
    }

    func saveRules() {
        store.save(rules)
        syncActiveProfileToStore()
    }

    func saveDNS() {
        store.saveDNS(dnsServers)
        syncActiveProfileToStore()
    }

    // MARK: - GeoIP Country Bypass

    func addGeoCountry(code rawCode: String, routeVia: RouteInterfaceOption) {
        let code = rawCode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard GeoIPManager.isValidCountryCode(code) else {
            lastError = "Enter a valid 2-letter ISO country code (e.g. ir, cn, ru, tr)."
            return
        }
        if geoRules.contains(where: { $0.countryCode == code }) {
            lastError = "Country \(code.uppercased()) is already in your GeoIP list."
            return
        }
        lastError = nil
        let name = GeoIPManager.countryName(for: code)
        let rule = GeoBypassRule(countryCode: code, name: name, isEnabled: true, routeVia: routeVia)
        geoRules.append(rule)
        syncActiveProfileToStore()
        log("Added GeoIP country: \(rule.flag) \(name) (\(code.uppercased())) via \(routeVia.label)")
        refreshGeoZone(id: rule.id)
    }

    func toggleGeoRule(id: UUID) {
        guard let idx = geoRules.firstIndex(where: { $0.id == id }) else { return }
        geoRules[idx].isEnabled.toggle()
        syncActiveProfileToStore()
    }

    func setGeoRuleRouteVia(id: UUID, option: RouteInterfaceOption) {
        guard let idx = geoRules.firstIndex(where: { $0.id == id }) else { return }
        geoRules[idx].routeVia = option
        syncActiveProfileToStore()
        log("Updated GeoIP \(geoRules[idx].countryCode.uppercased()) target to \(option.label)")
    }

    func deleteGeoRule(id: UUID) {
        guard let rule = geoRules.first(where: { $0.id == id }) else { return }
        geoRules.removeAll { $0.id == id }
        syncActiveProfileToStore()
        log("Removed GeoIP country: \(rule.name) (\(rule.countryCode.uppercased()))")
    }

    func refreshGeoZone(id: UUID) {
        guard let idx = geoRules.firstIndex(where: { $0.id == id }) else { return }
        let code = geoRules[idx].countryCode
        geoBusyCode = code
        lastError = nil
        log("Downloading GeoIP CIDR zone for \(code.uppercased())...")

        Task {
            do {
                let cidrs = try await GeoIPManager.downloadZone(for: code)
                if let currentIdx = geoRules.firstIndex(where: { $0.id == id }) {
                    geoRules[currentIdx].cidrCount = cidrs.count
                    geoRules[currentIdx].lastUpdated = Date()
                    syncActiveProfileToStore()
                }
                log("Downloaded \(cidrs.count) CIDR ranges for \(code.uppercased()).")
            } catch {
                lastError = error.localizedDescription
                log("GeoIP download failed for \(code.uppercased()): \(error.localizedDescription)")
            }
            geoBusyCode = nil
        }
    }

    func applyGeoRules() {
        lastError = nil
        let enabled = geoRules.filter { $0.isEnabled }
        guard !enabled.isEmpty else {
            lastError = "Enable at least one country in GeoIP Bypass first."
            return
        }

        isBusy = true
        log("Preparing GeoIP routes for \(enabled.map { $0.countryCode.uppercased() }.joined(separator: ", "))...")

        Task {
            var pairs: [(cidr: String, gw: String)] = []
            var seen = Set<String>()
            var missingGW: [String] = []

            for i in geoRules.indices where geoRules[i].isEnabled {
                let code = geoRules[i].countryCode
                let gw = activeGateway(for: geoRules[i].routeVia)
                guard IPValidator.isValidIPv4(gw) else {
                    missingGW.append("\(code.uppercased()) (\(geoRules[i].routeVia.label))")
                    continue
                }
                var cidrs = GeoIPManager.loadCachedCIDRs(for: code)
                if cidrs.isEmpty {
                    do {
                        cidrs = try await GeoIPManager.downloadZone(for: code)
                        geoRules[i].cidrCount = cidrs.count
                        geoRules[i].lastUpdated = Date()
                    } catch {
                        lastError = error.localizedDescription
                        log("GeoIP download failed for \(code.uppercased()): \(error.localizedDescription)")
                        continue
                    }
                }
                geoRules[i].cidrCount = cidrs.count
                for cidr in cidrs where !seen.contains(cidr) {
                    seen.insert(cidr)
                    pairs.append((cidr: cidr, gw: gw))
                }
            }
            syncActiveProfileToStore()

            guard !pairs.isEmpty else {
                isBusy = false
                if !missingGW.isEmpty {
                    lastError = "Missing valid gateway for: \(missingGW.joined(separator: ", "))"
                }
                return
            }

            let count = pairs.count
            log("Applying \(count) GeoIP CIDR routes (this may take a few seconds)...")

            let result = await Task.detached(priority: .userInitiated) {
                Self.executeBulkRouteScript(pairs: pairs, deleteOnly: false)
            }.value

            isBusy = false
            switch result {
            case .success:
                for i in geoRules.indices where geoRules[i].isEnabled {
                    let gw = activeGateway(for: geoRules[i].routeVia)
                    if IPValidator.isValidIPv4(gw) {
                        geoRules[i].isActive = true
                    }
                }
                log("Applied \(count) GeoIP CIDR routes successfully.")
                refreshRouteStatuses()
            case .failure(let err):
                lastError = err.localizedDescription
                log("GeoIP apply error: \(err.localizedDescription)")
            }
        }
    }

    func removeAllGeoRoutes() {
        lastError = nil
        var pairs: [(cidr: String, gw: String)] = []
        var seen = Set<String>()
        for rule in geoRules {
            for cidr in GeoIPManager.loadCachedCIDRs(for: rule.countryCode) where !seen.contains(cidr) {
                seen.insert(cidr)
                pairs.append((cidr: cidr, gw: ""))
            }
        }
        guard !pairs.isEmpty else {
            lastError = "No cached GeoIP routes to remove."
            return
        }

        isBusy = true
        log("Removing \(pairs.count) GeoIP CIDR routes...")

        Task {
            let result = await Task.detached(priority: .userInitiated) {
                Self.executeBulkRouteScript(pairs: pairs, deleteOnly: true)
            }.value

            isBusy = false
            switch result {
            case .success:
                for i in geoRules.indices {
                    geoRules[i].isActive = false
                }
                log("Removed \(pairs.count) GeoIP CIDR routes.")
                refreshRouteStatuses()
            case .failure(let err):
                lastError = err.localizedDescription
                log("GeoIP remove error: \(err.localizedDescription)")
            }
        }
    }

    // MARK: - Profiles & Export/Import

    func switchProfile(to id: UUID) {
        guard id != activeProfileID,
              let target = profiles.first(where: { $0.id == id }) else { return }
        syncActiveProfileToStore()
        activeProfileID = target.id
        rules = target.rules
        dnsServers = target.dnsServers
        geoRules = target.geoRules
        newDNSServerID = dnsServers.first?.id
        let detected = Self.detectEndpoints()
        wifiEndpoint = detected.wifi
        lanEndpoint = detected.lan
        syncAutoInterfaceDNS()
        store.save(rules)
        store.saveDNS(dnsServers)
        store.saveProfiles(RabbitBackup(version: 1, exportedAt: Date(), activeProfileID: activeProfileID, profiles: profiles))
        refreshRouteStatuses()
        log("Switched profile to \"\(target.name)\" (\(rules.count) rule(s), \(dnsServers.count) DNS, \(geoRules.count) GeoIP)")
        scheduleAutoApply()
    }

    func createProfile(name: String, copyCurrent: Bool) -> Bool {
        let clean = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else {
            lastError = "Enter a profile name (e.g. Home or Office)."
            return false
        }
        if profiles.contains(where: { $0.name.caseInsensitiveCompare(clean) == .orderedSame }) {
            lastError = "Profile \"\(clean)\" already exists."
            return false
        }
        lastError = nil
        syncActiveProfileToStore()
        let newProfile = BypassProfile(
            name: clean,
            rules: copyCurrent ? rules : [],
            dnsServers: copyCurrent ? dnsServers : dnsServers
        )
        profiles.append(newProfile)
        activeProfileID = newProfile.id
        rules = newProfile.rules
        dnsServers = newProfile.dnsServers
        newDNSServerID = dnsServers.first?.id
        store.save(rules)
        store.saveDNS(dnsServers)
        syncActiveProfileToStore()
        refreshRouteStatuses()
        log("Created profile \"\(clean)\"\(copyCurrent ? " (copied current rules)" : "")")
        return true
    }

    func duplicateProfile(id: UUID) {
        guard let source = profiles.first(where: { $0.id == id }) else { return }
        var candidate = "\(source.name) Copy"
        var n = 2
        while profiles.contains(where: { $0.name.caseInsensitiveCompare(candidate) == .orderedSame }) {
            candidate = "\(source.name) Copy \(n)"
            n += 1
        }
        let dup = BypassProfile(name: candidate, rules: source.rules, dnsServers: source.dnsServers, geoRules: source.geoRules)
        profiles.append(dup)
        syncActiveProfileToStore()
        log("Duplicated profile \"\(source.name)\" -> \"\(candidate)\"")
    }

    func renameProfile(id: UUID, to newName: String) {
        let clean = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty,
              let idx = profiles.firstIndex(where: { $0.id == id }) else { return }
        profiles[idx].name = clean
        syncActiveProfileToStore()
        log("Renamed profile to \"\(clean)\"")
    }

    func deleteProfile(id: UUID) {
        guard profiles.count > 1 else {
            lastError = "At least one profile must remain."
            return
        }
        guard let removed = profiles.first(where: { $0.id == id }) else { return }
        profiles.removeAll { $0.id == id }
        if activeProfileID == id, let fallback = profiles.first {
            activeProfileID = fallback.id
            rules = fallback.rules
            dnsServers = fallback.dnsServers
            newDNSServerID = dnsServers.first?.id
            store.save(rules)
            store.saveDNS(dnsServers)
        }
        syncActiveProfileToStore()
        refreshRouteStatuses()
        log("Deleted profile \"\(removed.name)\"")
    }

    func exportBackup() {
        syncActiveProfileToStore()
        let backup = RabbitBackup(
            version: 1,
            exportedAt: Date(),
            activeProfileID: activeProfileID,
            profiles: profiles
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(backup) else {
            lastError = "Failed to encode backup JSON."
            return
        }

        let panel = NSSavePanel()
        panel.title = "Export Rabbit Network Splitter Settings"
        panel.nameFieldStringValue = "rabbit-network-splitter-backup.json"
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try data.write(to: url, options: .atomic)
                lastError = nil
                log("Exported \(profiles.count) profile(s) to \(url.lastPathComponent)")
            } catch {
                lastError = "Export failed: \(error.localizedDescription)"
            }
        }
    }

    func importBackup() {
        let panel = NSOpenPanel()
        panel.title = "Import Rabbit Network Splitter Settings"
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            let data = try Data(contentsOf: url)
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            let backup = try decoder.decode(RabbitBackup.self, from: data)
            guard !backup.profiles.isEmpty else {
                lastError = "Backup file contains no profiles."
                return
            }

            syncActiveProfileToStore()
            var importedCount = 0
            var switchedID: UUID? = nil

            for incoming in backup.profiles {
                if let existingIdx = profiles.firstIndex(where: { $0.id == incoming.id }) {
                    profiles[existingIdx] = incoming
                } else {
                    var copy = incoming
                    if profiles.contains(where: { $0.name.caseInsensitiveCompare(copy.name) == .orderedSame }) {
                        copy.name = "\(copy.name) (Imported)"
                    }
                    profiles.append(copy)
                    if backup.activeProfileID == incoming.id {
                        switchedID = copy.id
                    }
                }
                if backup.activeProfileID == incoming.id && switchedID == nil {
                    switchedID = incoming.id
                }
                importedCount += 1
            }

            if let targetID = switchedID ?? profiles.first?.id,
               let target = profiles.first(where: { $0.id == targetID }) {
                activeProfileID = target.id
                rules = target.rules
                dnsServers = target.dnsServers
                newDNSServerID = dnsServers.first?.id
                store.save(rules)
                store.saveDNS(dnsServers)
            }

            syncActiveProfileToStore()
            refreshRouteStatuses()
            lastError = nil
            log("Imported \(importedCount) profile(s) from \(url.lastPathComponent)")
        } catch {
            lastError = "Import failed: \(error.localizedDescription)"
        }
    }

    // MARK: - DNS CRUD

    func addDNS(name: String, ip: String) -> Bool {
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanIP = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty else {
            lastError = "Enter a name for the DNS server (e.g. Office DNS)."
            return false
        }
        guard IPValidator.isValidIPv4(cleanIP) else {
            lastError = "Enter a valid IPv4 address for the DNS server."
            return false
        }
        if dnsServers.contains(where: { $0.ip == cleanIP }) {
            lastError = "DNS \(cleanIP) is already in the list."
            return false
        }
        lastError = nil
        let server = DNSServer(name: cleanName, ip: cleanIP)
        dnsServers.append(server)
        saveDNS()
        log("Added DNS server: \(server.displayLabel)")
        return true
    }

    func deleteDNS(_ server: DNSServer) {
        dnsServers.removeAll { $0.id == server.id }
        for i in rules.indices where rules[i].dnsServerID == server.id {
            rules[i].dnsServerID = nil
        }
        if newDNSServerID == server.id {
            newDNSServerID = nil
        }
        saveDNS()
        saveRules()
        log("Removed DNS server: \(server.displayLabel)")
    }

    // MARK: - Rule CRUD

    func addRule(target: String, note: String, routeVia: RouteInterfaceOption, dnsServerID: UUID?) -> Bool {
        let trimmedTarget = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let kind = IPValidator.classify(trimmedTarget) else {
            lastError = "Invalid IP, CIDR, domain, or wildcard. Examples: 192.168.1.50, 192.168.10.0/24, app.example.com, *.ir"
            return false
        }

        let cleanTarget: String
        let isDomainRule: Bool
        let isWildcardRule: Bool
        switch kind {
        case .ipOrCIDR(let normalized):
            cleanTarget = normalized
            isDomainRule = false
            isWildcardRule = false
        case .domain(let host):
            cleanTarget = host
            isDomainRule = true
            isWildcardRule = false
        case .wildcardDomain(let wildcard):
            cleanTarget = wildcard
            isDomainRule = false
            isWildcardRule = true
        }

        if rules.contains(where: { $0.target == cleanTarget }) {
            lastError = "\(cleanTarget) is already in the list."
            return false
        }

        lastError = nil
        let effectiveDNSID: UUID? = (isDomainRule || isWildcardRule) ? (dnsServerID ?? (isWildcardRule ? dnsServers.first?.id : nil)) : nil
        let newRule = RouteRule(
            target: cleanTarget,
            note: note.trimmingCharacters(in: .whitespacesAndNewlines),
            routeVia: routeVia,
            dnsServerID: effectiveDNSID,
            syncHosts: isDomainRule || isWildcardRule
        )
        rules.append(newRule)
        saveRules()
        if isWildcardRule {
            let dnsLabel = dnsServer(for: effectiveDNSID)?.displayLabel ?? "Select a DNS"
            log("Added wildcard DNS rule: \(cleanTarget) (DNS: \(dnsLabel))")
            refreshRouteStatuses()
        } else if isDomainRule {
            let dnsLabel = dnsServer(for: effectiveDNSID)?.displayLabel ?? "System DNS"
            log("Added domain: \(cleanTarget) via \(routeVia.label) (DNS: \(dnsLabel))")
            resolveDomainRule(id: newRule.id)
        } else {
            log("Added rule: \(cleanTarget) via \(routeVia.label)")
            refreshRouteStatuses()
        }
        return true
    }

    func setRouteVia(ruleID: UUID, option: RouteInterfaceOption) {
        guard let idx = rules.firstIndex(where: { $0.id == ruleID }) else { return }
        rules[idx].routeVia = option
        saveRules()
        log("Updated \(rules[idx].target) target to \(option.label)")
        refreshRouteStatuses()
        scheduleAutoApply()
    }

    func setRuleUseVPN(ruleID: UUID, enabled: Bool) {
        guard let idx = rules.firstIndex(where: { $0.id == ruleID }) else { return }
        rules[idx].useVPN = enabled
        saveRules()
        log("Updated \(rules[idx].target) mode to \(enabled ? "Use VPN" : "Bypass VPN")")
        refreshRouteStatuses()
        scheduleAutoApply()
    }

    func setRuleDNS(ruleID: UUID, dnsID: UUID?) {
        guard let idx = rules.firstIndex(where: { $0.id == ruleID }) else { return }
        rules[idx].dnsServerID = dnsID
        saveRules()
        let dnsLabel = dnsServer(for: dnsID)?.displayLabel ?? "System DNS"
        log("Updated \(rules[idx].target) DNS to \(dnsLabel)")
        if rules[idx].isWildcardDomain {
            refreshRouteStatuses()
            scheduleAutoApply()
        } else {
            resolveDomainRule(id: ruleID)
            scheduleAutoApply()
        }
    }

    func setRuleSyncHosts(ruleID: UUID, enabled: Bool) {
        guard let idx = rules.firstIndex(where: { $0.id == ruleID }) else { return }
        rules[idx].syncHosts = enabled
        saveRules()
        log("Updated \(rules[idx].target) /etc/hosts sync to \(enabled ? "ON" : "OFF")")
        scheduleAutoApply()
    }

    func resolveDomainRule(id: UUID) {
        guard let idx = rules.firstIndex(where: { $0.id == id }) else { return }
        let domain = rules[idx].target
        let dnsIP = dnsServer(for: rules[idx].dnsServerID)?.ip
        let dnsLabel = dnsServer(for: rules[idx].dnsServerID)?.displayLabel ?? "System DNS"

        Task {
            let ips = await Task.detached(priority: .userInitiated) {
                Self.resolveIPv4(domain: domain, dnsIP: dnsIP)
            }.value

            if let currentIdx = rules.firstIndex(where: { $0.id == id }) {
                rules[currentIdx].resolvedIPs = ips
                saveRules()
                refreshRouteStatuses()
                if ips.isEmpty {
                    log("DNS resolve failed for \(domain) using \(dnsLabel)")
                } else {
                    log("Resolved \(domain) via \(dnsLabel) -> \(ips.joined(separator: ", "))")
                }
            }
        }
    }

    func deleteRule(_ rule: RouteRule) {
        rules.removeAll { $0.id == rule.id }
        saveRules()
        log("Removed rule from list: \(rule.target)")
    }

    func toggleRule(_ rule: RouteRule) {
        guard let idx = rules.firstIndex(where: { $0.id == rule.id }) else { return }
        rules[idx].isEnabled.toggle()
        saveRules()
        scheduleAutoApply()
    }

    // MARK: - Network & Route Inspection

    private static let autoWiFiDNSID = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    private static let autoLANDNSID = UUID(uuidString: "00000000-0000-0000-0000-000000000002")!

    private func syncAutoInterfaceDNS() {
        var changed = false
        let pairs: [(UUID, String, String)] = [
            (Self.autoWiFiDNSID, "Wi-Fi DNS (auto)", wifiEndpoint?.dnsIP ?? ""),
            (Self.autoLANDNSID, "LAN DNS (auto)", lanEndpoint?.dnsIP ?? "")
        ]
        for (id, name, ip) in pairs {
            guard IPValidator.isValidIPv4(ip) else { continue }
            if let idx = dnsServers.firstIndex(where: { $0.id == id }) {
                if dnsServers[idx].ip != ip || dnsServers[idx].name != name || !dnsServers[idx].isAuto {
                    dnsServers[idx].ip = ip
                    dnsServers[idx].name = name
                    dnsServers[idx].isAuto = true
                    changed = true
                }
            } else {
                dnsServers.insert(DNSServer(id: id, name: name, ip: ip, isAuto: true), at: 0)
                changed = true
            }
        }
        if changed {
            saveDNS()
            log("Synced auto DNS: Wi-Fi=\(wifiEndpoint?.dnsIP ?? "none"), LAN=\(lanEndpoint?.dnsIP ?? "none")")
        }
    }

    func refreshNetworkAndStatus() {
        hasPasswordlessRoute = Self.checkPasswordlessRoute()
        let detected = Self.detectEndpoints()
        wifiEndpoint = detected.wifi
        lanEndpoint = detected.lan

        if let w = wifiEndpoint {
            log("Wi-Fi: \(w.device) -> GW \(w.gateway.isEmpty ? "none" : w.gateway), DNS \(w.dnsIP.isEmpty ? "none" : w.dnsIP)")
        }
        if let l = lanEndpoint {
            log("LAN: \(l.device) -> GW \(l.gateway.isEmpty ? "none" : l.gateway), DNS \(l.dnsIP.isEmpty ? "none" : l.dnsIP)")
        }

        syncAutoInterfaceDNS()
        refreshRouteStatuses()
        refreshHeaderPublicIP()
    }

    func refreshHeaderPublicIP() {
        guard !headerLoadingIP else { return }
        headerLoadingIP = true
        let wifiDev = wifiEndpoint?.device ?? ""
        let lanDev = lanEndpoint?.device ?? ""
        Task {
            let exitInfo = await Task.detached(priority: .utility) {
                LeakCheckProbes.detectInternetExit()
            }.value
            self.headerVPNInterface = exitInfo.isVPN ? exitInfo.dev : ""

            async let defaultIPTask = LeakCheckProbes.fetchPublicIPv4()
            async let wifiIPTask = Self.fetchDirectPublicIP(interface: wifiDev)
            async let lanIPTask = Self.fetchDirectPublicIP(interface: lanDev)

            if let ip = await defaultIPTask {
                self.headerPublicIP = await LeakCheckProbes.geolocateIP(ip) ?? IPIdentityInfo(ip: ip)
            }
            if let wip = await wifiIPTask {
                self.wifiPublicIP = await LeakCheckProbes.geolocateIP(wip) ?? IPIdentityInfo(ip: wip)
            } else {
                self.wifiPublicIP = nil
            }
            if let lip = await lanIPTask {
                self.lanPublicIP = await LeakCheckProbes.geolocateIP(lip) ?? IPIdentityInfo(ip: lip)
            } else {
                self.lanPublicIP = nil
            }
            self.headerLoadingIP = false
        }
    }

    nonisolated private static func fetchDirectPublicIP(interface: String) async -> String? {
        guard !interface.isEmpty else { return nil }
        return await Task.detached(priority: .utility) {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
            proc.arguments = ["--interface", interface, "-4", "-s", "--max-time", "4", "https://api.ipify.org"]
            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = Pipe()
            do {
                try proc.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                proc.waitUntilExit()
                guard proc.terminationStatus == 0 else { return nil }
                let ip = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                return IPValidator.isValidIPv4(ip) ? ip : nil
            } catch {
                return nil
            }
        }.value
    }

    func refreshRouteStatuses() {
        let entries = Self.readRoutingTable()
        staticRouteCount = Self.filterUserStaticRoutes(entries).count

        let wifiGW = activeGateway(for: .wifi)
        let lanGW = activeGateway(for: .lan)
        let wifiDev = wifiEndpoint?.device
        let lanDev = lanEndpoint?.device

        for i in rules.indices {
            let rule = rules[i]
            if rule.useVPN {
                if let probe = rule.probeIPs.first {
                    let actual = Self.inspectRoute(for: probe)
                    let iface = actual.interface ?? ""
                    if iface.hasPrefix("utun") {
                        rules[i].isActive = true
                        rules[i].actualRouteDesc = "VPN (\(iface))"
                    } else {
                        rules[i].isActive = false
                        rules[i].actualRouteDesc = "Via VPN"
                    }
                } else {
                    rules[i].isActive = true
                    rules[i].actualRouteDesc = "Via VPN"
                }
                continue
            }
            if rule.isWildcardDomain {
                guard let suffix = rule.wildcardSuffix,
                      let dnsIP = dnsServer(for: rule.dnsServerID)?.ip,
                      IPValidator.isValidIPv4(dnsIP) else {
                    rules[i].isActive = false
                    rules[i].actualRouteDesc = "Select DNS"
                    continue
                }
                let resolverPath = "/etc/resolver/\(suffix)"
                if let content = try? String(contentsOfFile: resolverPath, encoding: .utf8),
                   content.contains("nameserver \(dnsIP)") {
                    rules[i].isActive = true
                    rules[i].actualRouteDesc = "DNS Active"
                } else {
                    rules[i].isActive = false
                    rules[i].actualRouteDesc = "Not applied"
                }
                continue
            }

            let expectedGW = rule.routeVia == .wifi ? wifiGW : lanGW
            let expectedDev = rule.routeVia == .wifi ? wifiDev : lanDev

            guard let probe = rule.probeIPs.first else {
                rules[i].isActive = false
                rules[i].actualRouteDesc = rule.isDomain ? "No DNS" : "Invalid"
                continue
            }

            let actual = Self.inspectRoute(for: probe)
            let iface = actual.interface ?? ""
            let gw = actual.gateway ?? ""

            if let expectedDev = expectedDev, iface == expectedDev,
               !expectedGW.isEmpty && (gw == expectedGW || rule.target.contains("/")) {
                rules[i].isActive = true
                rules[i].actualRouteDesc = "\(rule.routeVia.label) (\(iface))"
            } else if !expectedGW.isEmpty && gw == expectedGW && !iface.hasPrefix("utun") {
                rules[i].isActive = true
                rules[i].actualRouteDesc = "\(rule.routeVia.label) (\(iface))"
            } else if iface.hasPrefix("utun") {
                rules[i].isActive = false
                rules[i].actualRouteDesc = "VPN (\(iface))"
            } else if let wifiDev = wifiDev, iface == wifiDev {
                rules[i].isActive = false
                rules[i].actualRouteDesc = "Wi-Fi (\(iface))"
            } else if let lanDev = lanDev, iface == lanDev {
                rules[i].isActive = false
                rules[i].actualRouteDesc = "LAN (\(iface))"
            } else if !iface.isEmpty {
                rules[i].isActive = false
                rules[i].actualRouteDesc = iface
            } else {
                rules[i].isActive = false
                rules[i].actualRouteDesc = "Unknown"
            }
        }
    }

    // MARK: - Command Building & Execution

    func buildApplyRouteCommands(rules snapshot: [RouteRule]) -> (commands: [[String]], errors: [String]) {
        var commands: [[String]] = []
        var errors: [String] = []
        var seenArgs = Set<String>()

        let wifiGW = activeGateway(for: .wifi)
        let lanGW = activeGateway(for: .lan)

        for rule in snapshot where rule.isEnabled && !rule.isWildcardDomain {
            if rule.useVPN {
                for arg in rule.routeArgs {
                    if seenArgs.contains(arg) { continue }
                    seenArgs.insert(arg)
                    let parts = arg.split(separator: " ").map(String.init)
                    guard parts.count == 2 else { continue }
                    commands.append(["-n", "delete", parts[0], parts[1]])
                }
                continue
            }
            let gw = rule.routeVia == .wifi ? wifiGW : lanGW
            guard IPValidator.isValidIPv4(gw) else {
                errors.append("\(rule.target): missing valid \(rule.routeVia.label) gateway IP.")
                continue
            }
            for arg in rule.routeArgs {
                if seenArgs.contains(arg) { continue }
                seenArgs.insert(arg)
                let parts = arg.split(separator: " ").map(String.init)
                guard parts.count == 2 else { continue }
                commands.append(["-n", "delete", parts[0], parts[1]])
                commands.append(["-n", "add", parts[0], parts[1], gw])
            }
        }
        return (commands, errors)
    }

    func buildApplyShellCommand(rules snapshot: [RouteRule]) -> (command: String?, errors: [String]) {
        let built = buildApplyRouteCommands(rules: snapshot)
        guard !built.commands.isEmpty else { return (nil, built.errors) }
        let lines = built.commands.map { args -> String in
            let cmd = "/sbin/route " + args.joined(separator: " ")
            return args.contains("delete") ? "\(cmd) >/dev/null 2>&1 || true" : cmd
        }
        return (lines.joined(separator: "; "), built.errors)
    }

    func buildRemoveRuleRouteCommands() -> [[String]] {
        var seenArgs = Set<String>()
        var commands: [[String]] = []
        for rule in rules {
            for arg in rule.routeArgs {
                if seenArgs.contains(arg) { continue }
                seenArgs.insert(arg)
                let parts = arg.split(separator: " ").map(String.init)
                guard parts.count == 2 else { continue }
                commands.append(["-n", "delete", parts[0], parts[1]])
            }
        }
        return commands
    }

    func buildDesiredHostsEntries(rules snapshot: [RouteRule]) -> [String] {
        var entries: [String] = []
        for rule in snapshot where rule.isEnabled && !rule.useVPN && rule.isDomain && rule.syncHosts {
            guard let ip = rule.resolvedIPs.first(where: { IPValidator.isValidIPv4($0) }),
                  IPValidator.isValidDomain(rule.target) else { continue }
            entries.append("\(ip) \(rule.target)")
        }
        return entries
    }

    func buildDesiredResolvers(rules snapshot: [RouteRule]) -> [(domain: String, dnsIP: String)] {
        var list: [(domain: String, dnsIP: String)] = []
        var seen = Set<String>()
        for rule in snapshot where rule.isEnabled && !rule.useVPN {
            if rule.isWildcardDomain {
                guard let suffix = rule.wildcardSuffix,
                      let dnsIP = dnsServer(for: rule.dnsServerID)?.ip,
                      IPValidator.isValidIPv4(dnsIP),
                      IPValidator.isValidResolverSuffix(suffix),
                      !seen.contains(suffix) else { continue }
                seen.insert(suffix)
                list.append((domain: suffix, dnsIP: dnsIP))
            } else if rule.isDomain && rule.syncHosts {
                guard let dnsIP = dnsServer(for: rule.dnsServerID)?.ip,
                      IPValidator.isValidIPv4(dnsIP),
                      IPValidator.isValidDomain(rule.target),
                      !seen.contains(rule.target) else { continue }
                seen.insert(rule.target)
                list.append((domain: rule.target, dnsIP: dnsIP))
            }
        }
        return list
    }

    nonisolated static let dnsSyncHelperPath = "/usr/local/bin/rabbit-dns-sync"

    func enablePasswordlessMode() {
        lastError = nil
        let user = NSUserName()
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_.-"))
        guard !user.isEmpty, user.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            lastError = "Unexpected username format: \(user)"
            return
        }

        let helperScript = """
        #!/bin/sh
        set -e
        STAGE="$1"
        [ -d "$STAGE" ] || exit 1

        if [ -f "$STAGE/hosts" ]; then
          /bin/cp "$STAGE/hosts" /etc/hosts
          /bin/chmod 644 /etc/hosts
        fi

        if [ -d "$STAGE/resolvers" ]; then
          /bin/mkdir -p /etc/resolver
          /bin/chmod 755 /etc/resolver
          for f in /etc/resolver/*; do
            [ -f "$f" ] || continue
            if /usr/bin/grep -q "# Managed by WiFiBypass" "$f" 2>/dev/null; then
              /bin/rm -f "$f"
            fi
          done
          for f in "$STAGE/resolvers"/*; do
            [ -f "$f" ] || continue
            NAME=$(/usr/bin/basename "$f")
            case "$NAME" in
              *[!a-z0-9.-]*|.*|*..*|*.) continue ;;
            esac
            /bin/cp "$f" "/etc/resolver/$NAME"
            /bin/chmod 644 "/etc/resolver/$NAME"
          done
        fi

        /usr/bin/dscacheutil -flushcache >/dev/null 2>&1 || true
        /usr/bin/killall -HUP mDNSResponder >/dev/null 2>&1 || true
        """

        let tempHelper = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("rabbit-dns-sync-\(UUID().uuidString).sh")
        let tempKSHelper = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("rabbit-ks-sync-\(UUID().uuidString).sh")
        do {
            try helperScript.write(to: tempHelper, atomically: true, encoding: .utf8)
            try KillSwitchManager.helperScript.write(to: tempKSHelper, atomically: true, encoding: .utf8)
        } catch {
            lastError = error.localizedDescription
            return
        }

        let safeTempHelper = tempHelper.path.replacingOccurrences(of: "'", with: "'\\''")
        let safeTempKSHelper = tempKSHelper.path.replacingOccurrences(of: "'", with: "'\\''")
        let ruleLine = "\(user) ALL=(ALL) NOPASSWD: /sbin/route, \(Self.dnsSyncHelperPath), \(KillSwitchManager.helperPath)"
        let setupCmd = [
            "/bin/mkdir -p /usr/local/bin",
            "/bin/cp '\(safeTempHelper)' '\(Self.dnsSyncHelperPath)'",
            "/usr/sbin/chown root:wheel '\(Self.dnsSyncHelperPath)'",
            "/bin/chmod 0755 '\(Self.dnsSyncHelperPath)'",
            "/bin/cp '\(safeTempKSHelper)' '\(KillSwitchManager.helperPath)'",
            "/usr/sbin/chown root:wheel '\(KillSwitchManager.helperPath)'",
            "/bin/chmod 0755 '\(KillSwitchManager.helperPath)'",
            "umask 0277 && printf '%s\\n' '\(ruleLine)' > /etc/sudoers.d/wifibypass.tmp && /usr/sbin/visudo -cf /etc/sudoers.d/wifibypass.tmp && /bin/mv /etc/sudoers.d/wifibypass.tmp /etc/sudoers.d/wifibypass && /bin/chmod 0440 /etc/sudoers.d/wifibypass"
        ].joined(separator: " && ")

        isBusy = true
        log("Enabling full No-Password mode (route + DNS/hosts + Kill Switch helpers) for user \(user)...")

        Task {
            let result = await Task.detached(priority: .userInitiated) {
                defer {
                    try? FileManager.default.removeItem(at: tempHelper)
                    try? FileManager.default.removeItem(at: tempKSHelper)
                }
                return Self.runWithAdminPrivileges(setupCmd)
            }.value

            isBusy = false
            switch result {
            case .success:
                hasPasswordlessRoute = Self.checkPasswordlessRoute()
                log(hasPasswordlessRoute ? "Full No-Password mode enabled (route + DNS + Kill Switch)!" : "Setup completed.")
            case .failure(let error):
                lastError = error.localizedDescription
                log("Error enabling No-Password mode: \(error.localizedDescription)")
            }
        }
    }

    func applyRoutes() {
        lastError = nil
        guard rules.contains(where: { $0.isEnabled }) else {
            lastError = "Enable at least one IP, CIDR, domain, or wildcard rule first."
            return
        }

        isBusy = true
        let detected = Self.detectEndpoints()
        wifiEndpoint = detected.wifi
        lanEndpoint = detected.lan
        syncAutoInterfaceDNS()
        let enabledDomains = rules.filter {
            $0.isEnabled
            && (!$0.useVPN || $0.killSwitch)
            && $0.isDomain
            && !($0.isActive && !$0.resolvedIPs.isEmpty)
        }.map { rule -> (UUID, String, String?, String) in
            let server = rule.useVPN ? nil : dnsServer(for: rule.dnsServerID)
            return (rule.id, rule.target, server?.ip, server?.displayLabel ?? "System DNS")
        }
        let enabledAppRules = rules.filter { $0.isEnabled && !$0.useVPN && $0.isAppRule }.map { ($0.id, $0.appName ?? $0.target) }
        log("Applying enabled routes & DNS resolvers...")

        Task {
            if !enabledAppRules.isEmpty {
                for (id, appName) in enabledAppRules {
                    let liveIPs = await Task.detached(priority: .userInitiated) {
                        AppScanner.fetchIPs(forAppName: appName)
                    }.value
                    if let idx = rules.firstIndex(where: { $0.id == id }) {
                        let merged = Array(Set(rules[idx].resolvedIPs).union(liveIPs)).sorted()
                        rules[idx].resolvedIPs = merged
                        log("App rule \"\(appName)\": \(merged.count) IP(s) tracked (+\(liveIPs.count) live)")
                    }
                }
                saveRules()
            }
            if !enabledDomains.isEmpty {
                for (id, domain, dnsIP, dnsLabel) in enabledDomains {
                    let ips = await Task.detached(priority: .userInitiated) {
                        Self.resolveIPv4(domain: domain, dnsIP: dnsIP)
                    }.value
                    if let idx = rules.firstIndex(where: { $0.id == id }) {
                        rules[idx].resolvedIPs = ips
                    }
                    if ips.isEmpty {
                        log("Warning: DNS resolve failed for \(domain) using \(dnsLabel)")
                    } else {
                        log("Resolved \(domain) via \(dnsLabel) -> \(ips.joined(separator: ", "))")
                    }
                }
                saveRules()
            }

            let pendingRules = rules.filter { !$0.isActive || $0.isAppRule }
            let skippedCount = rules.filter { $0.isEnabled && $0.isActive && !$0.isAppRule }.count
            if skippedCount > 0 {
                log("Skipped \(skippedCount) already-active route(s).")
            }
            let built = buildApplyRouteCommands(rules: pendingRules)
            let hostEntries = buildDesiredHostsEntries(rules: rules)
            let resolvers = buildDesiredResolvers(rules: rules)

            guard !built.commands.isEmpty || !hostEntries.isEmpty || !resolvers.isEmpty || skippedCount > 0 else {
                isBusy = false
                lastError = built.errors.isEmpty
                    ? "No valid IPs or custom DNS resolvers found to apply (select a DNS server for wildcard rules)."
                    : built.errors.joined(separator: " | ")
                log("Apply aborted: \(lastError ?? "")")
                return
            }

            if !built.errors.isEmpty {
                log("Warnings: \(built.errors.joined(separator: " | "))")
            }

            var routeSucceeded = true
            if !built.commands.isEmpty {
                let routeResult = await Task.detached(priority: .userInitiated) {
                    Self.executeRouteCommands(built.commands)
                }.value

                switch routeResult {
                case .success(let output):
                    let trimmed = output.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !trimmed.isEmpty {
                        log("Route output: \(trimmed)")
                    }
                    log("Routes applied successfully.")
                case .failure(let error):
                    routeSucceeded = false
                    lastError = error.localizedDescription
                    log("Error: \(error.localizedDescription)")
                }
            }

            if routeSucceeded {
                let hostsResult = await Task.detached(priority: .userInitiated) {
                    Self.syncHostsAndResolvers(entries: hostEntries, resolvers: resolvers)
                }.value
                switch hostsResult {
                case .success(let msg):
                    if !msg.isEmpty {
                        log(msg)
                    }
                case .failure(let err):
                    lastError = err.localizedDescription
                    log("Split-DNS sync error: \(err.localizedDescription)")
                }
                hasPasswordlessRoute = Self.checkPasswordlessRoute()
                refreshRouteStatuses()
                if killSwitchEnabled {
                    syncKillSwitch()
                }
            }

            isBusy = false
        }
    }

    func setRuleKillSwitch(ruleID: UUID, enabled: Bool) {
        guard let idx = rules.firstIndex(where: { $0.id == ruleID }) else { return }
        rules[idx].killSwitch = enabled
        saveRules()
        log("\(rules[idx].target): Kill Switch \(enabled ? "locked" : "unlocked")")
        if enabled && !killSwitchEnabled {
            killSwitchEnabled = true
            UserDefaults.standard.set(true, forKey: "killSwitchEnabled")
            log("Master Kill Switch auto-enabled.")
        }
        if enabled && rules[idx].isDomain && rules[idx].resolvedIPs.isEmpty {
            let domain = rules[idx].target
            let dnsIP = rules[idx].useVPN ? nil : dnsServer(for: rules[idx].dnsServerID)?.ip
            Task {
                let ips = await Task.detached(priority: .userInitiated) {
                    Self.resolveIPv4(domain: domain, dnsIP: dnsIP)
                }.value
                if let cIdx = rules.firstIndex(where: { $0.id == ruleID }), !ips.isEmpty {
                    rules[cIdx].resolvedIPs = ips
                    saveRules()
                    log("Resolved \(domain) for Kill Switch -> \(ips.joined(separator: ", "))")
                }
                if killSwitchEnabled {
                    syncKillSwitch()
                }
            }
            return
        }
        if killSwitchEnabled {
            syncKillSwitch()
        }
    }

    func setMasterKillSwitch(_ enabled: Bool) {
        killSwitchEnabled = enabled
        UserDefaults.standard.set(enabled, forKey: "killSwitchEnabled")
        log("Master Kill Switch turned \(enabled ? "ON" : "OFF")")
        syncKillSwitch()
    }

    func syncKillSwitch(force: Bool = false) {
        let shouldBlock = killSwitchEnabled
        let pfLines = shouldBlock
            ? KillSwitchManager.buildRules(
                rules: rules,
                wifiDevice: wifiEndpoint?.device,
                lanDevice: lanEndpoint?.device
            )
            : []

        if !force && pfLines == lastAppliedPFLines {
            log("Kill Switch unchanged — skipped pfctl (no password prompt).")
            return
        }

        let targetLines = pfLines
        Task {
            let result = await Task.detached(priority: .userInitiated) {
                targetLines.isEmpty ? KillSwitchManager.clear() : KillSwitchManager.apply(lines: targetLines)
            }.value
            switch result {
            case .success:
                self.lastAppliedPFLines = targetLines
                if targetLines.isEmpty {
                    log("Kill Switch cleared (pf anchor com.rabbit.killswitch flushed).")
                } else {
                    log("Kill Switch applied (\(targetLines.count) pf rule(s) in com.rabbit.killswitch).")
                }
            case .failure(let err):
                lastError = "Kill Switch error: \(err.localizedDescription)"
                log("Kill Switch error: \(err.localizedDescription)")
            }
        }
    }

    func addOrUpdateAppRule(appName: String, initialIPs: [String], routeVia: RouteInterfaceOption) {
        let clean = appName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        if let idx = rules.firstIndex(where: { ($0.appName ?? "").caseInsensitiveCompare(clean) == .orderedSame }) {
            let merged = Array(Set(rules[idx].resolvedIPs).union(initialIPs)).sorted()
            rules[idx].resolvedIPs = merged
            rules[idx].routeVia = routeVia
            rules[idx].isEnabled = true
            rules[idx].useVPN = false
            saveRules()
            log("Updated App rule \"\(clean)\" (\(merged.count) IP(s) tracked via \(routeVia.label))")
        } else {
            let rule = RouteRule(
                target: clean,
                note: "All app traffic",
                isEnabled: true,
                useVPN: false,
                routeVia: routeVia,
                dnsServerID: nil,
                syncHosts: false,
                resolvedIPs: Array(Set(initialIPs)).sorted(),
                appName: clean
            )
            rules.append(rule)
            saveRules()
            log("Added App rule \"\(clean)\" (\(rule.resolvedIPs.count) IP(s) tracked via \(routeVia.label))")
        }
        refreshRouteStatuses()
        scheduleAutoApply()
    }

    func refreshAppRule(id: UUID) {
        guard let idx = rules.firstIndex(where: { $0.id == id }),
              let appName = rules[idx].appName else { return }
        Task {
            let liveIPs = await Task.detached(priority: .userInitiated) {
                AppScanner.fetchIPs(forAppName: appName)
            }.value
            if let currentIdx = rules.firstIndex(where: { $0.id == id }) {
                let merged = Array(Set(rules[currentIdx].resolvedIPs).union(liveIPs)).sorted()
                let added = merged.count - rules[currentIdx].resolvedIPs.count
                rules[currentIdx].resolvedIPs = merged
                saveRules()
                refreshRouteStatuses()
                log("Synced App rule \"\(appName)\": \(merged.count) IP(s) total (+\(max(0, added)) new)")
                if added > 0 {
                    scheduleAutoApply()
                }
            }
        }
    }

    // MARK: - Route Folders / Groups

    func toggleGroupCollapsed(_ name: String) {
        if collapsedGroups.contains(name) {
            collapsedGroups.remove(name)
        } else {
            collapsedGroups.insert(name)
        }
        UserDefaults.standard.set(Array(collapsedGroups), forKey: "collapsedGroups")
    }

    private func persistRulesInBackground() {
        let rulesSnapshot = rules
        let activeID = activeProfileID
        if let idx = profiles.firstIndex(where: { $0.id == activeID }) {
            profiles[idx].rules = rulesSnapshot
        }
        let backup = RabbitBackup(version: 1, exportedAt: Date(), activeProfileID: activeID, profiles: profiles)
        let storeRef = store
        Task.detached(priority: .utility) {
            storeRef.save(rulesSnapshot)
            storeRef.saveProfiles(backup)
        }
    }

    func setRuleGroup(ruleID: UUID, groupName: String?) {
        guard let idx = rules.firstIndex(where: { $0.id == ruleID }) else { return }
        let cleaned = groupName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalized = (cleaned?.isEmpty == false) ? cleaned : nil
        guard rules[idx].groupName != normalized else { return }

        var copy = rules
        copy[idx].groupName = normalized
        rules = copy
        if let g = normalized {
            collapsedGroups.remove(g)
            UserDefaults.standard.set(Array(collapsedGroups), forKey: "collapsedGroups")
        }
        persistRulesInBackground()
    }

    func moveRule(idString: String, toGroup groupName: String?) {
        guard let uuid = UUID(uuidString: idString.trimmingCharacters(in: .whitespacesAndNewlines)) else { return }
        setRuleGroup(ruleID: uuid, groupName: groupName)
    }

    func moveRule(idString: String, beforeRuleID targetID: UUID) {
        guard let sourceID = UUID(uuidString: idString.trimmingCharacters(in: .whitespacesAndNewlines)),
              sourceID != targetID,
              let srcIdx = rules.firstIndex(where: { $0.id == sourceID }),
              let dstIdx = rules.firstIndex(where: { $0.id == targetID }) else { return }

        var copy = rules
        let targetGroup = copy[dstIdx].groupName
        var moving = copy.remove(at: srcIdx)
        moving.groupName = targetGroup
        let insertIdx = copy.firstIndex(where: { $0.id == targetID }) ?? copy.endIndex
        copy.insert(moving, at: insertIdx)
        rules = copy
        persistRulesInBackground()
    }

    func setGroupEnabled(groupName: String, enabled: Bool) {
        var changed = false
        for i in rules.indices where (rules[i].groupName ?? "") == groupName {
            if rules[i].isEnabled != enabled {
                rules[i].isEnabled = enabled
                changed = true
            }
        }
        if changed {
            saveRules()
            refreshRouteStatuses()
            log("Folder \"\(groupName)\": set all rules \(enabled ? "ON" : "OFF")")
            scheduleAutoApply()
        }
    }

    func renameGroup(from oldName: String, to newName: String) {
        let cleaned = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty, cleaned != oldName else { return }
        for i in rules.indices where (rules[i].groupName ?? "") == oldName {
            rules[i].groupName = cleaned
        }
        if let idx = customGroupNames.firstIndex(of: oldName) {
            customGroupNames[idx] = cleaned
            UserDefaults.standard.set(customGroupNames, forKey: "customGroupNames")
        }
        if collapsedGroups.remove(oldName) != nil {
            collapsedGroups.insert(cleaned)
            UserDefaults.standard.set(Array(collapsedGroups), forKey: "collapsedGroups")
        }
        saveRules()
        log("Renamed folder \"\(oldName)\" -> \"\(cleaned)\"")
    }

    func deleteGroup(groupName: String) {
        for i in rules.indices where (rules[i].groupName ?? "") == groupName {
            rules[i].groupName = nil
        }
        customGroupNames.removeAll { $0 == groupName }
        UserDefaults.standard.set(customGroupNames, forKey: "customGroupNames")
        collapsedGroups.remove(groupName)
        UserDefaults.standard.set(Array(collapsedGroups), forKey: "collapsedGroups")
        saveRules()
        log("Ungrouped folder \"\(groupName)\" (rules kept)")
    }

    func promptNewFolder(for ruleID: UUID?) {
        pendingFolderRuleID = ruleID
        renamingFolderOldName = nil
        folderNameInput = ""
        showFolderAlert = true
    }

    func promptRenameFolder(_ oldName: String) {
        pendingFolderRuleID = nil
        renamingFolderOldName = oldName
        folderNameInput = oldName
        showFolderAlert = true
    }

    func commitFolderAlert() {
        let name = folderNameInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        if let oldName = renamingFolderOldName {
            renameGroup(from: oldName, to: name)
        } else if let ruleID = pendingFolderRuleID {
            if !customGroupNames.contains(name) {
                customGroupNames.append(name)
                UserDefaults.standard.set(customGroupNames, forKey: "customGroupNames")
            }
            setRuleGroup(ruleID: ruleID, groupName: name)
        } else {
            if !customGroupNames.contains(name) {
                customGroupNames.append(name)
                UserDefaults.standard.set(customGroupNames, forKey: "customGroupNames")
            }
            collapsedGroups.remove(name)
            UserDefaults.standard.set(Array(collapsedGroups), forKey: "collapsedGroups")
            log("Created folder \"\(name)\"")
        }
        pendingFolderRuleID = nil
        renamingFolderOldName = nil
        folderNameInput = ""
    }

    func removeRuleRoutes() {
        lastError = nil
        let commands = buildRemoveRuleRouteCommands()
        isBusy = true
        log("Removing rule routes and WiFiBypass Split-DNS entries...")

        Task {
            if !commands.isEmpty {
                let result = await Task.detached(priority: .userInitiated) {
                    Self.executeRouteCommands(commands)
                }.value
                if case .failure(let error) = result {
                    lastError = error.localizedDescription
                    log("Error: \(error.localizedDescription)")
                } else {
                    log("Rule routes removed.")
                }
            }

            let hostsResult = await Task.detached(priority: .userInitiated) {
                Self.syncHostsAndResolvers(entries: [], resolvers: [])
            }.value
            if case .success(let msg) = hostsResult, !msg.isEmpty {
                log(msg)
            } else if case .failure(let err) = hostsResult {
                log("Split-DNS cleanup error: \(err.localizedDescription)")
            }

            isBusy = false
            refreshRouteStatuses()
        }
    }

    func resetAllStaticRoutes() {
        lastError = nil
        let entries = Self.readRoutingTable()
        let staticEntries = Self.filterUserStaticRoutes(entries)
        guard !staticEntries.isEmpty else {
            log("No extra static routes found in routing table.")
            return
        }

        var commands: [[String]] = []
        for entry in staticEntries {
            let dest = entry.destination
            if dest.contains("/") {
                guard IPValidator.isValidTarget(dest) else { continue }
                commands.append(["-n", "delete", "-net", dest])
            } else {
                guard IPValidator.isValidIPv4(dest) else { continue }
                commands.append(["-n", "delete", "-host", dest])
            }
        }
        guard !commands.isEmpty else {
            log("No deletable static routes found.")
            return
        }

        isBusy = true
        log("Resetting \(commands.count) static route(s)...")

        Task {
            let result = await Task.detached(priority: .userInitiated) {
                Self.executeRouteCommands(commands)
            }.value

            isBusy = false
            switch result {
            case .success(let output):
                let trimmed = output.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    log("Reset output: \(trimmed)")
                }
                log("Cleared \(commands.count) static route(s) from routing table.")
                refreshRouteStatuses()
            case .failure(let error):
                lastError = error.localizedDescription
                log("Reset error: \(error.localizedDescription)")
            }
        }
    }

    func copySudoCommand() {
        let built = buildApplyShellCommand(rules: rules)
        guard let shellCommand = built.command else {
            lastError = "No valid rules/gateways available to generate sudo commands."
            return
        }
        let formatted = shellCommand
            .components(separatedBy: "; ")
            .map { "sudo \($0)" }
            .joined(separator: "\n")
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(formatted, forType: .string)
        log("Copied Terminal sudo commands to clipboard.")
    }

    func openLogFile() {
        if !FileManager.default.fileExists(atPath: store.logFileURL.path) {
            store.appendLog("Log file initialized.")
        }
        NSWorkspace.shared.open(store.logFileURL)
    }

    // MARK: - Non-isolated system helpers

    nonisolated private static func resolveIPv4(domain: String, dnsIP: String?) -> [String] {
        if let dnsIP = dnsIP, IPValidator.isValidIPv4(dnsIP) {
            let (status, output) = runProcess("/usr/bin/dig", arguments: ["@\(dnsIP)", "+short", "+time=2", "+tries=1", domain])
            if status == 0 {
                var ips: [String] = []
                for line in output.components(separatedBy: "\n") {
                    let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                    if IPValidator.isValidIPv4(trimmed) && !ips.contains(trimmed) {
                        ips.append(trimmed)
                    }
                }
                if !ips.isEmpty {
                    return ips
                }
            }
            return []
        }

        // System DNS fallback via getaddrinfo
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM

        var res: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(domain, nil, &hints, &res)
        guard status == 0, let first = res else { return [] }
        defer { freeaddrinfo(first) }

        var ips: [String] = []
        var ptr: UnsafeMutablePointer<addrinfo>? = first
        while let current = ptr {
            if let addrPtr = current.pointee.ai_addr {
                addrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    var addr = sin.pointee.sin_addr
                    var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &addr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil {
                        let ip = String(cString: buffer)
                        if IPValidator.isValidIPv4(ip) && !ips.contains(ip) {
                            ips.append(ip)
                        }
                    }
                }
            }
            ptr = current.pointee.ai_next
        }
        return ips
    }

    /// Updates `/etc/hosts` AND `/etc/resolver/<domain>` files (managed via marker comments).
    /// `/etc/resolver/<domain>` has higher specificity than ExpressVPN's matchDomains=[""] resolver!
    /// Skips writing (and prompting for password) if both already match.
    nonisolated private static func syncHostsAndResolvers(entries: [String], resolvers: [(domain: String, dnsIP: String)]) -> Result<String, NSError> {
        let hostsPath = "/etc/hosts"
        let resolverDir = "/etc/resolver"
        let resolverMarker = "# Managed by WiFiBypass"

        guard let originalHosts = try? String(contentsOfFile: hostsPath, encoding: .utf8) else {
            return .failure(NSError(domain: "WiFiBypass", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Could not read /etc/hosts"
            ]))
        }

        let strippedHosts = stripManagedHostsBlock(from: originalHosts)
        let desiredHosts: String
        if entries.isEmpty {
            desiredHosts = strippedHosts
        } else {
            let block = ([hostsBeginMarker] + entries + [hostsEndMarker]).joined(separator: "\n")
            let trimmedBase = strippedHosts.trimmingCharacters(in: .newlines)
            desiredHosts = trimmedBase + "\n\n" + block + "\n"
        }

        let hostsChanged = (desiredHosts != originalHosts)

        // Compare existing managed `/etc/resolver/*` files with desired ones
        var existingManaged: [String: String] = [:]
        if let files = try? FileManager.default.contentsOfDirectory(atPath: resolverDir) {
            for file in files {
                let fullPath = resolverDir + "/" + file
                if let content = try? String(contentsOfFile: fullPath, encoding: .utf8),
                   content.contains(resolverMarker) {
                    existingManaged[file] = content
                }
            }
        }

        var desiredResolvers: [String: String] = [:]
        for item in resolvers {
            guard IPValidator.isValidResolverSuffix(item.domain), IPValidator.isValidIPv4(item.dnsIP) else { continue }
            desiredResolvers[item.domain] = "\(resolverMarker)\nnameserver \(item.dnsIP)\n"
        }

        let resolversChanged = (existingManaged != desiredResolvers)
        if !hostsChanged && !resolversChanged {
            return .success("")
        }

        // Fast, silent path: use the root-owned helper via passwordless sudo if enabled
        if checkPasswordlessDNSSync() {
            let stageDir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("rabbit-stage-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: stageDir) }
            do {
                try FileManager.default.createDirectory(at: stageDir, withIntermediateDirectories: true)
                if hostsChanged {
                    try desiredHosts.write(to: stageDir.appendingPathComponent("hosts"), atomically: true, encoding: .utf8)
                }
                if resolversChanged {
                    let resDir = stageDir.appendingPathComponent("resolvers", isDirectory: true)
                    try FileManager.default.createDirectory(at: resDir, withIntermediateDirectories: true)
                    for (domain, content) in desiredResolvers {
                        guard IPValidator.isValidResolverSuffix(domain) else { continue }
                        try content.write(to: resDir.appendingPathComponent(domain), atomically: true, encoding: .utf8)
                    }
                }
            } catch {
                return .failure(error as NSError)
            }

            let (status, out): (Int32, String)
            if geteuid() == 0 {
                (status, out) = runProcess(dnsSyncHelperPath, arguments: [stageDir.path])
            } else {
                (status, out) = runProcess("/usr/bin/sudo", arguments: ["-n", dnsSyncHelperPath, stageDir.path])
            }
            if status == 0 {
                if entries.isEmpty && desiredResolvers.isEmpty {
                    return .success("Cleaned WiFiBypass entries from /etc/hosts & /etc/resolver and flushed DNS.")
                }
                return .success("Updated /etc/hosts (\(entries.count)) & /etc/resolver (\(desiredResolvers.count)) and flushed DNS.")
            } else {
                return .failure(NSError(domain: "WiFiBypass", code: Int(status), userInfo: [
                    NSLocalizedDescriptionKey: out.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        ? "DNS sync helper failed (exit \(status))"
                        : out.trimmingCharacters(in: .whitespacesAndNewlines)
                ]))
            }
        }

        var shellSteps: [String] = []
        var tempFiles: [URL] = []
        defer {
            for url in tempFiles {
                try? FileManager.default.removeItem(at: url)
            }
        }

        if hostsChanged {
            let tempURL = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("wifibypass-hosts-\(UUID().uuidString).tmp")
            do {
                try desiredHosts.write(to: tempURL, atomically: true, encoding: .utf8)
                tempFiles.append(tempURL)
            } catch {
                return .failure(error as NSError)
            }
            let safePath = tempURL.path.replacingOccurrences(of: "'", with: "'\\''")
            shellSteps.append("/bin/cp '\(safePath)' /etc/hosts && /bin/chmod 644 /etc/hosts")
        }

        if resolversChanged {
            shellSteps.append("/bin/mkdir -p /etc/resolver && /bin/chmod 755 /etc/resolver")
            for (domain, _) in existingManaged where desiredResolvers[domain] == nil {
                guard IPValidator.isValidResolverSuffix(domain) else { continue }
                shellSteps.append("/bin/rm -f '/etc/resolver/\(domain)'")
            }
            for (domain, content) in desiredResolvers where existingManaged[domain] != content {
                guard IPValidator.isValidResolverSuffix(domain) else { continue }
                let tempURL = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("wifibypass-res-\(UUID().uuidString).tmp")
                do {
                    try content.write(to: tempURL, atomically: true, encoding: .utf8)
                    tempFiles.append(tempURL)
                } catch {
                    return .failure(error as NSError)
                }
                let safePath = tempURL.path.replacingOccurrences(of: "'", with: "'\\''")
                shellSteps.append("/bin/cp '\(safePath)' '/etc/resolver/\(domain)' && /bin/chmod 644 '/etc/resolver/\(domain)'")
            }
        }

        shellSteps.append("/usr/bin/dscacheutil -flushcache && /usr/bin/killall -HUP mDNSResponder >/dev/null 2>&1 || true")
        let cmd = shellSteps.joined(separator: " && ")

        let result = runWithAdminPrivileges(cmd)
        switch result {
        case .success:
            if entries.isEmpty && desiredResolvers.isEmpty {
                return .success("Cleaned WiFiBypass entries from /etc/hosts & /etc/resolver and flushed DNS.")
            }
            return .success("Updated /etc/hosts (\(entries.count)) & /etc/resolver (\(desiredResolvers.count)) and flushed DNS.")
        case .failure(let err):
            return .failure(err)
        }
    }

    nonisolated private static func stripManagedHostsBlock(from content: String) -> String {
        let lines = content.components(separatedBy: "\n")
        var result: [String] = []
        var inside = false
        for line in lines {
            if line.trimmingCharacters(in: .whitespaces) == hostsBeginMarker {
                inside = true
                continue
            }
            if line.trimmingCharacters(in: .whitespaces) == hostsEndMarker {
                inside = false
                continue
            }
            if !inside {
                result.append(line)
            }
        }
        return result.joined(separator: "\n")
            .replacingOccurrences(of: "\n\n\n", with: "\n\n")
            .trimmingCharacters(in: .newlines) + "\n"
    }

    nonisolated private static func runProcess(_ launchPath: String, arguments: [String]) -> (status: Int32, output: String) {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: launchPath)
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardError = pipe

        do {
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            let output = String(data: data, encoding: .utf8) ?? ""
            return (process.terminationStatus, output)
        } catch {
            return (-1, error.localizedDescription)
        }
    }

    nonisolated private static func detectEndpoints() -> (wifi: NetworkEndpoint?, lan: NetworkEndpoint?) {
        let (_, output) = runProcess("/usr/sbin/networksetup", arguments: ["-listallhardwareports"])
        let blocks = output.components(separatedBy: "\n\n")
        let table = readRoutingTable()

        var wifi: NetworkEndpoint?
        var lanCandidates: [NetworkEndpoint] = []

        for block in blocks {
            var portName = ""
            var device = ""
            for line in block.components(separatedBy: "\n") {
                if line.hasPrefix("Hardware Port: ") {
                    portName = line.replacingOccurrences(of: "Hardware Port: ", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
                } else if line.hasPrefix("Device: ") {
                    device = line.replacingOccurrences(of: "Device: ", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
                }
            }
            guard !device.isEmpty else { continue }

            let lower = portName.lowercased()
            if lower == "wi-fi" || lower == "airport" {
                let gw = detectGateway(for: device, table: table) ?? ""
                let dns = detectDHCPDNS(for: device, fallbackGateway: gw)
                wifi = NetworkEndpoint(kind: .wifi, serviceName: portName, device: device, gateway: gw, dnsIP: dns, isActive: !gw.isEmpty)
            } else if lower.contains("ethernet") || lower.contains("lan") {
                let gw = detectGateway(for: device, table: table) ?? ""
                let dns = detectDHCPDNS(for: device, fallbackGateway: gw)
                lanCandidates.append(NetworkEndpoint(kind: .lan, serviceName: portName, device: device, gateway: gw, dnsIP: dns, isActive: !gw.isEmpty))
            }
        }

        let lan = lanCandidates.first(where: { $0.isActive }) ?? lanCandidates.first
        return (wifi, lan)
    }

    nonisolated private static func detectDHCPDNS(for interface: String, fallbackGateway: String) -> String {
        let (status, output) = runProcess("/usr/sbin/ipconfig", arguments: ["getpacket", interface])
        if status == 0 {
            for line in output.components(separatedBy: "\n") {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("domain_name_server") {
                    // Format: domain_name_server (ip_mult): {192.168.1.1, 8.8.8.8}
                    if let open = trimmed.firstIndex(of: "{"),
                       let close = trimmed.firstIndex(of: "}"),
                       open < close {
                        let inner = String(trimmed[trimmed.index(after: open)..<close])
                        let candidates = inner.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                        if let firstValid = candidates.first(where: { IPValidator.isValidIPv4($0) }) {
                            return firstValid
                        }
                    }
                }
            }
        }
        return IPValidator.isValidIPv4(fallbackGateway) ? fallbackGateway : ""
    }

    nonisolated private static func detectGateway(for interface: String, table: [RouteEntry]) -> String? {
        let (status, routerOutput) = runProcess("/usr/sbin/ipconfig", arguments: ["getoption", interface, "router"])
        let router = routerOutput.trimmingCharacters(in: .whitespacesAndNewlines)
        if status == 0 && IPValidator.isValidIPv4(router) {
            return router
        }

        if let entry = table.first(where: { $0.destination == "default" && $0.netif == interface && IPValidator.isValidIPv4($0.gateway) }) {
            return entry.gateway
        }
        return nil
    }

    nonisolated private static func readRoutingTable() -> [RouteEntry] {
        let (_, output) = runProcess("/usr/sbin/netstat", arguments: ["-rn", "-f", "inet"])
        var entries: [RouteEntry] = []
        for line in output.components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("Routing") || trimmed.hasPrefix("Internet") || trimmed.hasPrefix("Destination") {
                continue
            }
            let columns = trimmed.split(whereSeparator: { $0.isWhitespace }).map(String.init)
            guard columns.count >= 4 else { continue }
            entries.append(RouteEntry(destination: columns[0], gateway: columns[1], flags: columns[2], netif: columns[3]))
        }
        return entries
    }

    nonisolated private static func filterUserStaticRoutes(_ entries: [RouteEntry]) -> [RouteEntry] {
        entries.filter { entry in
            entry.flags.contains("S")
                && entry.flags.contains("G")
                && entry.destination != "default"
                && !entry.gateway.hasPrefix("link#")
                && !entry.netif.hasPrefix("lo")
                && !entry.netif.hasPrefix("utun")
                && IPValidator.isValidIPv4(entry.gateway)
        }
    }

    nonisolated private static func inspectRoute(for ip: String) -> (gateway: String?, interface: String?) {
        guard IPValidator.isValidIPv4(ip) else { return (nil, nil) }
        let (status, output) = runProcess("/sbin/route", arguments: ["-n", "get", ip])
        guard status == 0 else { return (nil, nil) }
        var gw: String?
        var iface: String?
        for line in output.components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("gateway:") {
                gw = trimmed.replacingOccurrences(of: "gateway:", with: "").trimmingCharacters(in: .whitespaces)
            } else if trimmed.hasPrefix("interface:") {
                iface = trimmed.replacingOccurrences(of: "interface:", with: "").trimmingCharacters(in: .whitespaces)
            }
        }
        return (gw, iface)
    }

    nonisolated private static func checkPasswordlessDNSSync() -> Bool {
        guard FileManager.default.isExecutableFile(atPath: dnsSyncHelperPath) else { return false }
        if geteuid() == 0 { return true }
        let (status, _) = runProcess("/usr/bin/sudo", arguments: ["-n", "-l", dnsSyncHelperPath])
        return status == 0
    }

    nonisolated private static func checkPasswordlessRoute() -> Bool {
        if geteuid() == 0 {
            return true
        }
        let (status, _) = runProcess("/usr/bin/sudo", arguments: ["-n", "-l", "/sbin/route"])
        return status == 0 && checkPasswordlessDNSSync() && KillSwitchManager.hasPasswordlessHelper()
    }

    nonisolated private static func executeRouteCommands(_ commands: [[String]]) -> Result<String, NSError> {
        let isRoot = geteuid() == 0
        if isRoot || checkPasswordlessRoute() {
            var outputs: [String] = []
            for args in commands {
                let (status, output): (Int32, String)
                if isRoot {
                    (status, output) = runProcess("/sbin/route", arguments: args)
                } else {
                    (status, output) = runProcess("/usr/bin/sudo", arguments: ["-n", "/sbin/route"] + args)
                }
                let trimmed = output.trimmingCharacters(in: .whitespacesAndNewlines)
                let isDelete = args.contains("delete")
                if status != 0 && !isDelete {
                    return .failure(NSError(domain: "WiFiBypass", code: Int(status), userInfo: [
                        NSLocalizedDescriptionKey: trimmed.isEmpty ? "route command failed (exit \(status))" : trimmed
                    ]))
                }
                if !trimmed.isEmpty && !isDelete {
                    outputs.append(trimmed)
                }
            }
            return .success(outputs.joined(separator: "\n"))
        }

        let lines = commands.map { args -> String in
            let cmd = "/sbin/route " + args.joined(separator: " ")
            return args.contains("delete") ? "\(cmd) >/dev/null 2>&1 || true" : cmd
        }
        return runWithAdminPrivileges(lines.joined(separator: "; "))
    }

    nonisolated private static func executeBulkRouteScript(pairs: [(cidr: String, gw: String)], deleteOnly: Bool) -> Result<String, NSError> {
        let isRoot = geteuid() == 0
        let useSudoN = !isRoot && checkPasswordlessRoute()
        let prefix = isRoot ? "/sbin/route" : (useSudoN ? "/usr/bin/sudo -n /sbin/route" : "/sbin/route")

        var scriptLines = ["#!/bin/sh"]
        for pair in pairs {
            guard IPValidator.isValidTarget(pair.cidr) else { continue }
            if deleteOnly {
                scriptLines.append("\(prefix) -n delete -net \(pair.cidr) >/dev/null 2>&1 || true")
            } else {
                guard IPValidator.isValidIPv4(pair.gw) else { continue }
                scriptLines.append("\(prefix) -n add -net \(pair.cidr) \(pair.gw) >/dev/null 2>&1 || \(prefix) -n change -net \(pair.cidr) \(pair.gw) >/dev/null 2>&1 || true")
            }
        }

        let tempScript = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("rabbit-geo-\(UUID().uuidString).sh")
        defer { try? FileManager.default.removeItem(at: tempScript) }
        do {
            try scriptLines.joined(separator: "\n").write(to: tempScript, atomically: true, encoding: .utf8)
        } catch {
            return .failure(error as NSError)
        }

        if isRoot || useSudoN {
            let (status, output) = runProcess("/bin/sh", arguments: [tempScript.path])
            if status == 0 {
                return .success(output)
            }
            return .failure(NSError(domain: "WiFiBypass", code: Int(status), userInfo: [
                NSLocalizedDescriptionKey: output.trimmingCharacters(in: .whitespacesAndNewlines)
            ]))
        }

        let safePath = tempScript.path.replacingOccurrences(of: "'", with: "'\\''")
        return runWithAdminPrivileges("/bin/sh '\(safePath)'")
    }

    nonisolated private static func runWithAdminPrivileges(_ shellCommand: String) -> Result<String, NSError> {
        let escaped = shellCommand
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escaped)\" with administrator privileges"

        let (status, output) = runProcess("/usr/bin/osascript", arguments: ["-e", script])
        if status == 0 {
            return .success(output)
        } else {
            let message = output.contains("-128")
                ? "Administrator prompt was cancelled."
                : output.trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(NSError(domain: "WiFiBypass", code: Int(status), userInfo: [
                NSLocalizedDescriptionKey: message.isEmpty ? "Command failed with exit code \(status)" : message
            ]))
        }
    }
}
