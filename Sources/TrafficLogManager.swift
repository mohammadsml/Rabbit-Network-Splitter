import Foundation
import Darwin

enum TrafficLogTab: String, CaseIterable, Identifiable {
    case liveTraffic = "Live OS Traffic"
    case activityLog = "App Logs"

    var id: String { rawValue }
}

enum TrafficRouteCategory: String, CaseIterable, Identifiable, Sendable {
    case all = "All"
    case vpn = "VPN"
    case wifi = "Wi-Fi"
    case lan = "LAN"
    case other = "Other"

    var id: String { rawValue }
}

struct LiveConnectionEntry: Identifiable, Sendable {
    var id: String { "\(pid)|\(proto)|\(remoteIP):\(remotePort)" }
    let pid: Int
    let processName: String
    let proto: String
    let remoteIP: String
    let remotePort: String
    var domainHint: String
    let interfaceName: String
    let gateway: String
    let category: TrafficRouteCategory

    var routeBadgeText: String {
        switch category {
        case .vpn:
            return "VPN (\(interfaceName))"
        case .wifi:
            return gateway.isEmpty ? "Wi-Fi (\(interfaceName))" : "Wi-Fi (\(interfaceName) • \(gateway))"
        case .lan:
            return gateway.isEmpty ? "LAN (\(interfaceName))" : "LAN (\(interfaceName) • \(gateway))"
        case .other, .all:
            if interfaceName.isEmpty { return "Unknown" }
            return gateway.isEmpty ? interfaceName : "\(interfaceName) • \(gateway)"
        }
    }
}

@MainActor
final class TrafficLogViewModel: ObservableObject {
    @Published var selectedTab: TrafficLogTab = .liveTraffic
    @Published var searchText: String = ""
    @Published var routeFilter: TrafficRouteCategory = .all
    @Published var autoRefresh: Bool = true
    @Published var isScanning: Bool = false
    @Published var connections: [LiveConnectionEntry] = []
    @Published var lastUpdated: Date?

    private var timer: Timer?
    private var ptrCache: [String: String] = [:]
    private var ptrPending: Set<String> = []
    private var wifiDev: String = ""
    private var lanDev: String = ""

    var totalCount: Int { connections.count }
    var vpnCount: Int { connections.filter { $0.category == .vpn }.count }
    var wifiCount: Int { connections.filter { $0.category == .wifi }.count }
    var lanCount: Int { connections.filter { $0.category == .lan }.count }

    var filteredConnections: [LiveConnectionEntry] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return connections.filter { conn in
            if routeFilter != .all && conn.category != routeFilter {
                return false
            }
            if q.isEmpty { return true }
            return conn.processName.lowercased().contains(q)
                || conn.remoteIP.lowercased().contains(q)
                || conn.remotePort.lowercased().contains(q)
                || conn.domainHint.lowercased().contains(q)
                || conn.interfaceName.lowercased().contains(q)
                || conn.gateway.lowercased().contains(q)
                || conn.routeBadgeText.lowercased().contains(q)
                || "\(conn.pid)".contains(q)
        }
    }

    func start(wifiDevice: String, lanDevice: String) {
        self.wifiDev = wifiDevice
        self.lanDev = lanDevice
        scanNow()
        restartTimer()
    }

    func updateDevices(wifiDevice: String, lanDevice: String) {
        self.wifiDev = wifiDevice
        self.lanDev = lanDevice
    }

    func stop() {
        timer?.invalidate()
        timer = nil
    }

    func setAutoRefresh(_ enabled: Bool) {
        autoRefresh = enabled
        restartTimer()
    }

    private func restartTimer() {
        timer?.invalidate()
        timer = nil
        guard autoRefresh else { return }
        timer = Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.scanNow()
            }
        }
    }

    func scanNow() {
        guard !isScanning else { return }
        isScanning = true
        let wDev = wifiDev
        let lDev = lanDev
        let cachedPTR = ptrCache

        Task {
            let entries = await Task.detached(priority: .userInitiated) {
                Self.collectConnections(wifiDev: wDev, lanDev: lDev, cachedPTR: cachedPTR)
            }.value

            self.connections = entries
            self.lastUpdated = Date()
            self.isScanning = false

            // Kick off async PTR lookups separately for any uncached IPs
            let uncached = Array(Set(entries.map(\.remoteIP).filter { self.ptrCache[$0] == nil && !self.ptrPending.contains($0) }))
            if !uncached.isEmpty {
                for ip in uncached {
                    self.ptrPending.insert(ip)
                    Task.detached(priority: .utility) {
                        let host = Self.reverseDNS(ip: ip)
                        await MainActor.run {
                            self.ptrCache[ip] = host
                            self.ptrPending.remove(ip)
                            if !host.isEmpty {
                                for i in self.connections.indices where self.connections[i].remoteIP == ip {
                                    self.connections[i].domainHint = host
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    nonisolated private static func runCommand(_ path: String, args: [String]) -> String {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = Pipe()
        do {
            try proc.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            return String(data: data, encoding: .utf8) ?? ""
        } catch {
            return ""
        }
    }

    nonisolated private static func reverseDNS(ip: String) -> String {
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, ip, &sin.sin_addr) == 1 else { return "" }
        var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let st = withUnsafePointer(to: &sin) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { ptr in
                getnameinfo(ptr, socklen_t(MemoryLayout<sockaddr_in>.size), &buf, socklen_t(buf.count), nil, 0, NI_NAMEREQD)
            }
        }
        return st == 0 ? String(cString: buf) : ""
    }

    nonisolated private static func inspectRoute(ip: String) -> (gateway: String, iface: String) {
        let out = runCommand("/sbin/route", args: ["-n", "get", ip])
        var gw = ""
        var iface = ""
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("gateway:") {
                gw = t.replacingOccurrences(of: "gateway:", with: "").trimmingCharacters(in: .whitespaces)
            } else if t.hasPrefix("interface:") {
                iface = t.replacingOccurrences(of: "interface:", with: "").trimmingCharacters(in: .whitespaces)
            }
        }
        return (gw, iface)
    }

    nonisolated private static func classify(iface: String, wifiDev: String, lanDev: String) -> TrafficRouteCategory {
        if iface.hasPrefix("utun") || iface.hasPrefix("tun") || iface.hasPrefix("ppp") || iface.hasPrefix("wg") {
            return .vpn
        }
        if !wifiDev.isEmpty && iface == wifiDev {
            return .wifi
        }
        if !lanDev.isEmpty && iface == lanDev {
            return .lan
        }
        if iface == "en1" {
            return .wifi
        }
        if iface == "en0" {
            return .lan
        }
        return .other
    }

    nonisolated private static func collectConnections(
        wifiDev: String,
        lanDev: String,
        cachedPTR: [String: String]
    ) -> [LiveConnectionEntry] {
        // -i4: IPv4, -n: numeric IPs, -P: numeric ports, -Fpcn: machine-parseable fields
        let out = runCommand("/usr/sbin/lsof", args: ["-i4", "-n", "-P", "-sTCP:ESTABLISHED", "-Fpcn"])
        var curPID = 0
        var curCmd = "Unknown"
        var seen = Set<String>()
        var routeCache: [String: (gateway: String, iface: String)] = [:]
        var entries: [LiveConnectionEntry] = []

        for rawLine in out.split(separator: "\n") {
            guard let prefix = rawLine.first else { continue }
            let val = String(rawLine.dropFirst())
            switch prefix {
            case "p":
                curPID = Int(val) ?? 0
            case "c":
                curCmd = val.replacingOccurrences(of: "\\x20", with: " ")
            case "n":
                // Format: local_ip:port->remote_ip:port
                guard let arrowRange = val.range(of: "->") else { continue }
                let remote = String(val[arrowRange.upperBound...])
                guard let colon = remote.lastIndex(of: ":") else { continue }
                let ip = String(remote[..<colon])
                let port = String(remote[remote.index(after: colon)...])
                if ip.hasPrefix("127.") || ip.hasPrefix("0.") || ip.hasPrefix("169.254.") {
                    continue
                }
                let dedupKey = "\(curPID)|\(ip):\(port)"
                if seen.contains(dedupKey) { continue }
                seen.insert(dedupKey)

                let routeInfo: (gateway: String, iface: String)
                if let cached = routeCache[ip] {
                    routeInfo = cached
                } else {
                    let r = inspectRoute(ip: ip)
                    routeCache[ip] = r
                    routeInfo = r
                }

                let domain = cachedPTR[ip] ?? ""
                let cat = classify(iface: routeInfo.iface, wifiDev: wifiDev, lanDev: lanDev)
                entries.append(
                    LiveConnectionEntry(
                        pid: curPID,
                        processName: curCmd,
                        proto: "TCP",
                        remoteIP: ip,
                        remotePort: port,
                        domainHint: domain,
                        interfaceName: routeInfo.iface,
                        gateway: routeInfo.gateway,
                        category: cat
                    )
                )
            default:
                break
            }
        }

        entries.sort { a, b in
            if a.category != b.category {
                let order: [TrafficRouteCategory: Int] = [.lan: 0, .wifi: 1, .vpn: 2, .other: 3, .all: 4]
                return (order[a.category] ?? 9) < (order[b.category] ?? 9)
            }
            if a.processName.lowercased() != b.processName.lowercased() {
                return a.processName.lowercased() < b.processName.lowercased()
            }
            return a.remoteIP < b.remoteIP
        }
        return entries
    }
}
