import Foundation

enum RouteInterfaceOption: String, Codable, CaseIterable, Identifiable {
    case wifi = "wifi"
    case lan = "lan"

    var id: String { rawValue }

    var label: String {
        switch self {
        case .wifi: return "Wi-Fi"
        case .lan: return "LAN"
        }
    }

    var iconName: String {
        switch self {
        case .wifi: return "wifi"
        case .lan: return "cable.connector"
        }
    }
}

struct DNSServer: Identifiable, Codable, Equatable {
    var id: UUID = UUID()
    var name: String
    var ip: String
    var isAuto: Bool = false

    enum CodingKeys: String, CodingKey {
        case id, name, ip, isAuto
    }

    init(id: UUID = UUID(), name: String, ip: String, isAuto: Bool = false) {
        self.id = id
        self.name = name
        self.ip = ip
        self.isAuto = isAuto
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try container.decode(String.self, forKey: .name)
        ip = try container.decode(String.self, forKey: .ip)
        isAuto = try container.decodeIfPresent(Bool.self, forKey: .isAuto) ?? false
    }

    var displayLabel: String {
        "\(name) (\(ip))"
    }
}

struct NetworkEndpoint: Identifiable, Equatable {
    var id: String { device }
    let kind: RouteInterfaceOption
    let serviceName: String
    let device: String
    let gateway: String
    let dnsIP: String
    let isActive: Bool
}

struct RouteRule: Identifiable, Codable, Equatable {
    var id: UUID = UUID()
    var target: String
    var note: String = ""
    var isEnabled: Bool = true
    var useVPN: Bool = false
    var routeVia: RouteInterfaceOption = .wifi
    var dnsServerID: UUID? = nil
    var syncHosts: Bool = true
    var resolvedIPs: [String] = []
    var killSwitch: Bool = false
    var appName: String? = nil
    var groupName: String? = nil

    // Runtime-only status fields (not persisted)
    var isActive: Bool = false
    var actualRouteDesc: String = ""

    enum CodingKeys: String, CodingKey {
        case id, target, note, isEnabled, useVPN, routeVia, dnsServerID, syncHosts, resolvedIPs, killSwitch, appName, groupName
    }

    init(
        id: UUID = UUID(),
        target: String,
        note: String = "",
        isEnabled: Bool = true,
        useVPN: Bool = false,
        routeVia: RouteInterfaceOption = .wifi,
        dnsServerID: UUID? = nil,
        syncHosts: Bool = true,
        resolvedIPs: [String] = [],
        killSwitch: Bool = false,
        appName: String? = nil,
        groupName: String? = nil,
        isActive: Bool = false,
        actualRouteDesc: String = ""
    ) {
        self.id = id
        self.target = target
        self.note = note
        self.isEnabled = isEnabled
        self.useVPN = useVPN
        self.routeVia = routeVia
        self.dnsServerID = dnsServerID
        self.syncHosts = syncHosts
        self.resolvedIPs = resolvedIPs
        self.killSwitch = killSwitch
        self.appName = appName
        self.groupName = groupName
        self.isActive = isActive
        self.actualRouteDesc = actualRouteDesc
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        target = try container.decode(String.self, forKey: .target)
        note = try container.decodeIfPresent(String.self, forKey: .note) ?? ""
        isEnabled = try container.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? true
        useVPN = try container.decodeIfPresent(Bool.self, forKey: .useVPN) ?? false
        routeVia = try container.decodeIfPresent(RouteInterfaceOption.self, forKey: .routeVia) ?? .wifi
        dnsServerID = try container.decodeIfPresent(UUID.self, forKey: .dnsServerID)
        syncHosts = try container.decodeIfPresent(Bool.self, forKey: .syncHosts) ?? true
        resolvedIPs = try container.decodeIfPresent([String].self, forKey: .resolvedIPs) ?? []
        killSwitch = try container.decodeIfPresent(Bool.self, forKey: .killSwitch) ?? false
        appName = try container.decodeIfPresent(String.self, forKey: .appName)
        groupName = try container.decodeIfPresent(String.self, forKey: .groupName)
        isActive = false
        actualRouteDesc = ""
    }

    var isAppRule: Bool {
        guard let n = appName else { return false }
        return !n.trimmingCharacters(in: .whitespaces).isEmpty
    }

    var isCIDR: Bool {
        !isAppRule && target.contains("/")
    }

    var isWildcardDomain: Bool {
        !isAppRule && IPValidator.isValidWildcardDomain(target)
    }

    /// For `*.ir` returns `ir`; for `*.example.com` returns `example.com`.
    var wildcardSuffix: String? {
        isAppRule ? nil : IPValidator.extractWildcardSuffix(from: target)
    }

    var isDomain: Bool {
        !isAppRule && !isWildcardDomain && !IPValidator.isValidTarget(target) && IPValidator.isValidDomain(target)
    }

    var normalizedDisplay: String {
        target.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var routeArgs: [String] {
        if isWildcardDomain {
            return []
        }
        if isAppRule || isDomain {
            return resolvedIPs.filter { IPValidator.isValidIPv4($0) }.map { "-host \($0)" }
        }
        let cleaned = normalizedDisplay
        guard IPValidator.isValidTarget(cleaned) else { return [] }
        return [cleaned.contains("/") ? "-net \(cleaned)" : "-host \(cleaned)"]
    }

    var probeIPs: [String] {
        if isWildcardDomain {
            return []
        }
        if isAppRule || isDomain {
            return resolvedIPs.filter { IPValidator.isValidIPv4($0) }
        }
        if target.contains("/") {
            let ip = String(target.split(separator: "/")[0])
            return IPValidator.isValidIPv4(ip) ? [ip] : []
        }
        return IPValidator.isValidIPv4(target) ? [target] : []
    }
}

enum TargetKind {
    case ipOrCIDR(String)
    case domain(String)
    case wildcardDomain(String)
}

enum IPValidator {
    static func isValidIPv4(_ ip: String) -> Bool {
        let parts = ip.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        for part in parts {
            guard !part.isEmpty, part.count <= 3,
                  part.allSatisfy({ $0.isNumber }),
                  let value = Int(part),
                  value >= 0 && value <= 255 else {
                return false
            }
        }
        return true
    }

    static func isValidTarget(_ input: String) -> Bool {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.contains("/") {
            let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2 else { return false }
            let ip = String(parts[0])
            let prefixStr = String(parts[1])
            guard isValidIPv4(ip),
                  !prefixStr.isEmpty,
                  prefixStr.allSatisfy({ $0.isNumber }),
                  let prefix = Int(prefixStr),
                  prefix >= 1 && prefix <= 32 else {
                return false
            }
            return true
        }
        return isValidIPv4(trimmed)
    }

    static func extractHost(from input: String) -> String {
        var s = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.hasPrefix("http://") || s.hasPrefix("https://") {
            if let url = URL(string: s), let host = url.host {
                return host
            }
        }
        if let slashIdx = s.firstIndex(of: "/"), !isValidTarget(s) {
            s = String(s[..<slashIdx])
        }
        if let colonIdx = s.firstIndex(of: ":") {
            s = String(s[..<colonIdx])
        }
        if s.hasSuffix(".") {
            s.removeLast()
        }
        return s
    }

    /// Validates a safe DNS suffix for `/etc/resolver/<suffix>` (1+ labels, e.g. `ir`, `example.com`).
    static func isValidResolverSuffix(_ suffix: String) -> Bool {
        guard !suffix.isEmpty, suffix.count <= 253 else { return false }
        guard !isValidIPv4(suffix) else { return false }
        let labels = suffix.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789-")
        for label in labels {
            guard !label.isEmpty, label.count <= 63 else { return false }
            guard !label.hasPrefix("-"), !label.hasSuffix("-") else { return false }
            guard label.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return false }
        }
        // Single-label TLD/suffix must contain at least one letter (avoid bare numbers)
        if labels.count == 1 && !suffix.contains(where: { $0.isLetter }) {
            return false
        }
        return true
    }

    /// Accepts `*.ir`, `.ir`, `*.example.com`, `.example.com` and returns the clean suffix (e.g. `ir` or `example.com`).
    static func extractWildcardSuffix(from input: String) -> String? {
        var s = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.hasPrefix("*.") {
            s = String(s.dropFirst(2))
        } else if s.hasPrefix(".") {
            s = String(s.dropFirst(1))
        } else {
            return nil
        }
        if s.hasSuffix(".") { s.removeLast() }
        guard isValidResolverSuffix(s) else { return nil }
        return s
    }

    static func isValidWildcardDomain(_ input: String) -> Bool {
        extractWildcardSuffix(from: input) != nil
    }

    static func isValidDomain(_ input: String) -> Bool {
        let host = extractHost(from: input)
        guard !host.isEmpty, host.count <= 253 else { return false }
        guard !isValidIPv4(host) else { return false }
        guard host.contains(".") else { return false }

        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }

        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789-")
        for label in labels {
            guard !label.isEmpty, label.count <= 63 else { return false }
            guard !label.hasPrefix("-"), !label.hasSuffix("-") else { return false }
            guard label.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return false }
        }
        return true
    }

    static func classify(_ input: String) -> TargetKind? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if let suffix = extractWildcardSuffix(from: trimmed) {
            return .wildcardDomain("*.\(suffix)")
        }
        if let normalized = normalizeTarget(trimmed) {
            return .ipOrCIDR(normalized)
        }
        let host = extractHost(from: trimmed)
        if isValidDomain(host) {
            return .domain(host)
        }
        return nil
    }

    static func normalizeTarget(_ input: String) -> String? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isValidTarget(trimmed) else { return nil }
        guard trimmed.contains("/") else { return trimmed }

        let parts = trimmed.split(separator: "/")
        let ipParts = parts[0].split(separator: ".").compactMap { UInt32($0) }
        guard ipParts.count == 4, let prefix = Int(parts[1]) else { return nil }

        let ipNum: UInt32 = (ipParts[0] << 24) | (ipParts[1] << 16) | (ipParts[2] << 8) | ipParts[3]
        let mask: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << (32 - prefix))
        let network = ipNum & mask

        let b1 = (network >> 24) & 0xFF
        let b2 = (network >> 16) & 0xFF
        let b3 = (network >> 8) & 0xFF
        let b4 = network & 0xFF
        return "\(b1).\(b2).\(b3).\(b4)/\(prefix)"
    }

    static func matchesNetstatDestination(ruleTarget: String, netstatDest: String) -> Bool {
        if !ruleTarget.contains("/") {
            return netstatDest == ruleTarget
        }
        let parts = ruleTarget.split(separator: "/")
        guard parts.count == 2,
              let prefix = Int(parts[1]) else { return false }
        let ip = String(parts[0])
        if prefix == 32 {
            return netstatDest == ip
        }
        let octets = ip.split(separator: ".").map(String.init)
        guard octets.count == 4 else { return false }

        if netstatDest == ruleTarget { return true }
        if prefix == 24 && (netstatDest == "\(octets[0]).\(octets[1]).\(octets[2])/24" || netstatDest == "\(octets[0]).\(octets[1]).\(octets[2])") { return true }
        if prefix == 16 && (netstatDest == "\(octets[0]).\(octets[1])/16" || netstatDest == "\(octets[0]).\(octets[1])") { return true }
        if prefix == 8 && (netstatDest == "\(octets[0])/8" || netstatDest == "\(octets[0])") { return true }

        let trimmedOctets: [String]
        if prefix <= 8 {
            trimmedOctets = Array(octets.prefix(1))
        } else if prefix <= 16 {
            trimmedOctets = Array(octets.prefix(2))
        } else if prefix <= 24 {
            trimmedOctets = Array(octets.prefix(3))
        } else {
            trimmedOctets = octets
        }
        let shortened = trimmedOctets.joined(separator: ".") + "/\(prefix)"
        return netstatDest == shortened
    }
}

struct GeoCountryPreset: Identifiable, Hashable {
    var id: String { code }
    let code: String
    let name: String
    let flag: String

    static let popular: [GeoCountryPreset] = [
        GeoCountryPreset(code: "ir", name: "Iran", flag: "🇮🇷"),
        GeoCountryPreset(code: "cn", name: "China", flag: "🇨🇳"),
        GeoCountryPreset(code: "ru", name: "Russia", flag: "🇷🇺"),
        GeoCountryPreset(code: "tr", name: "Turkey", flag: "🇹🇷"),
        GeoCountryPreset(code: "ae", name: "UAE", flag: "🇦🇪"),
        GeoCountryPreset(code: "de", name: "Germany", flag: "🇩🇪"),
        GeoCountryPreset(code: "gb", name: "United Kingdom", flag: "🇬🇧"),
        GeoCountryPreset(code: "us", name: "United States", flag: "🇺🇸")
    ]
}

struct GeoBypassRule: Identifiable, Codable, Equatable {
    var id: UUID = UUID()
    var countryCode: String
    var name: String
    var isEnabled: Bool = true
    var routeVia: RouteInterfaceOption = .wifi
    var cidrCount: Int = 0
    var lastUpdated: Date? = nil
    var isActive: Bool = false

    enum CodingKeys: String, CodingKey {
        case id, countryCode, name, isEnabled, routeVia, cidrCount, lastUpdated
    }

    init(
        id: UUID = UUID(),
        countryCode: String,
        name: String,
        isEnabled: Bool = true,
        routeVia: RouteInterfaceOption = .wifi,
        cidrCount: Int = 0,
        lastUpdated: Date? = nil,
        isActive: Bool = false
    ) {
        self.id = id
        self.countryCode = countryCode.lowercased()
        self.name = name
        self.isEnabled = isEnabled
        self.routeVia = routeVia
        self.cidrCount = cidrCount
        self.lastUpdated = lastUpdated
        self.isActive = isActive
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        countryCode = (try c.decode(String.self, forKey: .countryCode)).lowercased()
        name = try c.decode(String.self, forKey: .name)
        isEnabled = try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? true
        routeVia = try c.decodeIfPresent(RouteInterfaceOption.self, forKey: .routeVia) ?? .wifi
        cidrCount = try c.decodeIfPresent(Int.self, forKey: .cidrCount) ?? 0
        lastUpdated = try c.decodeIfPresent(Date.self, forKey: .lastUpdated)
        isActive = false
    }

    var flag: String {
        if let preset = GeoCountryPreset.popular.first(where: { $0.code == countryCode }) {
            return preset.flag
        }
        let upper = countryCode.uppercased()
        guard upper.count == 2, upper.unicodeScalars.allSatisfy({ ("A"..."Z").contains($0) }) else { return "🌐" }
        let scalars = upper.unicodeScalars.compactMap { UnicodeScalar(127_397 + $0.value) }
        return String(String.UnicodeScalarView(scalars))
    }
}

struct BypassProfile: Identifiable, Codable, Equatable {
    var id: UUID = UUID()
    var name: String
    var rules: [RouteRule] = []
    var dnsServers: [DNSServer] = []
    var geoRules: [GeoBypassRule] = []

    enum CodingKeys: String, CodingKey {
        case id, name, rules, dnsServers, geoRules
    }

    init(id: UUID = UUID(), name: String, rules: [RouteRule] = [], dnsServers: [DNSServer] = [], geoRules: [GeoBypassRule] = []) {
        self.id = id
        self.name = name
        self.rules = rules
        self.dnsServers = dnsServers
        self.geoRules = geoRules
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try c.decode(String.self, forKey: .name)
        rules = try c.decodeIfPresent([RouteRule].self, forKey: .rules) ?? []
        dnsServers = try c.decodeIfPresent([DNSServer].self, forKey: .dnsServers) ?? []
        geoRules = try c.decodeIfPresent([GeoBypassRule].self, forKey: .geoRules) ?? []
    }
}

struct RabbitBackup: Codable {
    var version: Int = 1
    var exportedAt: Date = Date()
    var activeProfileID: UUID? = nil
    var profiles: [BypassProfile] = []
}

final class RuleStore {
    let dirURL: URL
    private let fileURL: URL
    private let dnsFileURL: URL
    private let profilesFileURL: URL
    let logFileURL: URL

    init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        self.dirURL = appSupport.appendingPathComponent("WiFiBypass", isDirectory: true)
        try? FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)
        self.fileURL = dirURL.appendingPathComponent("rules.json")
        self.dnsFileURL = dirURL.appendingPathComponent("dns.json")
        self.profilesFileURL = dirURL.appendingPathComponent("profiles.json")
        self.logFileURL = dirURL.appendingPathComponent("app.log")
    }

    func load() -> [RouteRule] {
        guard let data = try? Data(contentsOf: fileURL),
              let rules = try? JSONDecoder().decode([RouteRule].self, from: data) else {
            return []
        }
        return rules
    }

    func save(_ rules: [RouteRule]) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(rules) else { return }
        try? data.write(to: fileURL, options: .atomic)
    }

    func loadDNS() -> [DNSServer] {
        guard let data = try? Data(contentsOf: dnsFileURL),
              let servers = try? JSONDecoder().decode([DNSServer].self, from: data) else {
            return []
        }
        return servers
    }

    func saveDNS(_ servers: [DNSServer]) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(servers) else { return }
        try? data.write(to: dnsFileURL, options: .atomic)
    }

    func loadProfiles() -> RabbitBackup? {
        guard let data = try? Data(contentsOf: profilesFileURL) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(RabbitBackup.self, from: data)
    }

    func saveProfiles(_ backup: RabbitBackup) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(backup) else { return }
        try? data.write(to: profilesFileURL, options: .atomic)
    }

    func appendLog(_ line: String) {
        let text = line + "\n"
        guard let data = text.data(using: .utf8) else { return }
        if FileManager.default.fileExists(atPath: logFileURL.path) {
            if let handle = try? FileHandle(forWritingTo: logFileURL) {
                defer { try? handle.close() }
                _ = try? handle.seekToEnd()
                try? handle.write(contentsOf: data)
            }
        } else {
            try? data.write(to: logFileURL, options: .atomic)
        }
    }
}
