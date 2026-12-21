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
    @Published var hasPasswordlessRoute: Bool = false
    @Published var themeMode: AppThemeMode = .light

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
    let store = RuleStore()
    nonisolated static let hostsBeginMarker = "# BEGIN WiFiBypass"
    nonisolated static let hostsEndMarker = "# END WiFiBypass"

    init() {
        rules = store.load()
        dnsServers = store.loadDNS()
        if let savedTheme = UserDefaults.standard.string(forKey: "themeMode"),
           let mode = AppThemeMode(rawValue: savedTheme) {
            themeMode = mode
        }
        hasPasswordlessRoute = Self.checkPasswordlessRoute()
        refreshNetworkAndStatus()
        seedDefaultDNSIfNeeded()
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

    func saveRules() {
        store.save(rules)
    }

    func saveDNS() {
        store.saveDNS(dnsServers)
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
    }

    func setRuleDNS(ruleID: UUID, dnsID: UUID?) {
        guard let idx = rules.firstIndex(where: { $0.id == ruleID }) else { return }
        rules[idx].dnsServerID = dnsID
        saveRules()
        let dnsLabel = dnsServer(for: dnsID)?.displayLabel ?? "System DNS"
        log("Updated \(rules[idx].target) DNS to \(dnsLabel)")
        if rules[idx].isWildcardDomain {
            refreshRouteStatuses()
        } else {
            resolveDomainRule(id: ruleID)
        }
    }

    func setRuleSyncHosts(ruleID: UUID, enabled: Bool) {
        guard let idx = rules.firstIndex(where: { $0.id == ruleID }) else { return }
        rules[idx].syncHosts = enabled
        saveRules()
        log("Updated \(rules[idx].target) /etc/hosts sync to \(enabled ? "ON" : "OFF")")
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
    }

    // MARK: - Network & Route Inspection

    func refreshNetworkAndStatus() {
        hasPasswordlessRoute = Self.checkPasswordlessRoute()
        let detected = Self.detectEndpoints()
        wifiEndpoint = detected.wifi
        lanEndpoint = detected.lan

        if let w = wifiEndpoint {
            log("Wi-Fi: \(w.device) -> GW \(w.gateway.isEmpty ? "none" : w.gateway)")
        }
        if let l = lanEndpoint {
            log("LAN: \(l.device) -> GW \(l.gateway.isEmpty ? "none" : l.gateway)")
        }

        refreshRouteStatuses()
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
        for rule in snapshot where rule.isEnabled && rule.isDomain && rule.syncHosts {
            guard let ip = rule.resolvedIPs.first(where: { IPValidator.isValidIPv4($0) }),
                  IPValidator.isValidDomain(rule.target) else { continue }
            entries.append("\(ip) \(rule.target)")
        }
        return entries
    }

    func buildDesiredResolvers(rules snapshot: [RouteRule]) -> [(domain: String, dnsIP: String)] {
        var list: [(domain: String, dnsIP: String)] = []
        var seen = Set<String>()
        for rule in snapshot where rule.isEnabled {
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

    func enablePasswordlessMode() {
        lastError = nil
        let user = NSUserName()
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_.-"))
        guard !user.isEmpty, user.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            lastError = "Unexpected username format: \(user)"
            return
        }

        let ruleLine = "\(user) ALL=(ALL) NOPASSWD: /sbin/route"
        let setupCmd = "umask 0277 && printf '%s\\n' '\(ruleLine)' > /etc/sudoers.d/wifibypass.tmp && /usr/sbin/visudo -cf /etc/sudoers.d/wifibypass.tmp && mv /etc/sudoers.d/wifibypass.tmp /etc/sudoers.d/wifibypass && chmod 0440 /etc/sudoers.d/wifibypass"

        isBusy = true
        log("Enabling passwordless mode for /sbin/route (user: \(user))...")

        Task {
            let result = await Task.detached(priority: .userInitiated) {
                Self.runWithAdminPrivileges(setupCmd)
            }.value

            isBusy = false
            switch result {
            case .success:
                hasPasswordlessRoute = Self.checkPasswordlessRoute()
                log(hasPasswordlessRoute ? "Passwordless mode enabled!" : "Sudoers file created.")
            case .failure(let error):
                lastError = error.localizedDescription
                log("Error enabling passwordless mode: \(error.localizedDescription)")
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
        let enabledDomains = rules.filter { $0.isEnabled && $0.isDomain }.map { rule -> (UUID, String, String?, String) in
            let server = dnsServer(for: rule.dnsServerID)
            return (rule.id, rule.target, server?.ip, server?.displayLabel ?? "System DNS")
        }
        log("Applying enabled routes & DNS resolvers...")

        Task {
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

            let built = buildApplyRouteCommands(rules: rules)
            let hostEntries = buildDesiredHostsEntries(rules: rules)
            let resolvers = buildDesiredResolvers(rules: rules)

            guard !built.commands.isEmpty || !hostEntries.isEmpty || !resolvers.isEmpty else {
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
            }

            isBusy = false
        }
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
            // Remove stale managed resolver files
            for (domain, _) in existingManaged where desiredResolvers[domain] == nil {
                guard IPValidator.isValidResolverSuffix(domain) else { continue }
                shellSteps.append("/bin/rm -f '/etc/resolver/\(domain)'")
            }
            // Write new/updated managed resolver files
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
                wifi = NetworkEndpoint(kind: .wifi, serviceName: portName, device: device, gateway: gw, isActive: !gw.isEmpty)
            } else if lower.contains("ethernet") || lower.contains("lan") {
                let gw = detectGateway(for: device, table: table) ?? ""
                lanCandidates.append(NetworkEndpoint(kind: .lan, serviceName: portName, device: device, gateway: gw, isActive: !gw.isEmpty))
            }
        }

        let lan = lanCandidates.first(where: { $0.isActive }) ?? lanCandidates.first
        return (wifi, lan)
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

    nonisolated private static func checkPasswordlessRoute() -> Bool {
        if geteuid() == 0 {
            return true
        }
        let (status, _) = runProcess("/usr/bin/sudo", arguments: ["-n", "-l", "/sbin/route"])
        return status == 0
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
