import Foundation
import AppKit
import Darwin

struct AppConnection: Identifiable, Equatable {
    var id: String { "\(ip):\(port)" }
    let ip: String
    let port: String
    let proto: String
    let state: String
    var host: String = ""
    var routeDesc: String = ""
    var isOnVPN: Bool = false
    var isSelected: Bool = false
}

struct ScannedApp: Identifiable, Equatable {
    var id: Int32 { pid }
    let pid: Int32
    let name: String
    let bundleID: String?
    var connections: [AppConnection]

    var uniqueIPCount: Int {
        Set(connections.map(\.ip)).count
    }

    static func == (lhs: ScannedApp, rhs: ScannedApp) -> Bool {
        lhs.pid == rhs.pid && lhs.name == rhs.name && lhs.connections == rhs.connections
    }
}

@MainActor
final class AppScanner: ObservableObject {
    @Published var apps: [ScannedApp] = []
    @Published var selectedPID: Int32? = nil
    @Published var searchText: String = ""
    @Published var isScanning: Bool = false
    @Published var hideLocalPrivate: Bool = false
    @Published var importVia: RouteInterfaceOption = .wifi
    @Published var lastScanError: String? = nil

    private var iconCache: [Int32: NSImage] = [:]

    var filteredApps: [ScannedApp] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return apps }
        return apps.filter { $0.name.lowercased().contains(q) }
    }

    var selectedAppIndex: Int? {
        guard let pid = selectedPID else { return nil }
        return apps.firstIndex(where: { $0.pid == pid })
    }

    var selectedApp: ScannedApp? {
        guard let idx = selectedAppIndex else { return nil }
        return apps[idx]
    }

    var visibleConnections: [AppConnection] {
        guard let app = selectedApp else { return [] }
        if hideLocalPrivate {
            return app.connections.filter { !Self.isPrivateOrLocal($0.ip) }
        }
        return app.connections
    }

    var selectedIPs: [String] {
        var seen = Set<String>()
        var result: [String] = []
        for conn in visibleConnections where conn.isSelected {
            if !seen.contains(conn.ip) {
                seen.insert(conn.ip)
                result.append(conn.ip)
            }
        }
        return result
    }

    func icon(for app: ScannedApp) -> NSImage? {
        if let cached = iconCache[app.pid] {
            return cached
        }
        if let running = NSRunningApplication(processIdentifier: app.pid),
           let img = running.icon {
            iconCache[app.pid] = img
            return img
        }
        if let fallback = NSImage(systemSymbolName: "app.fill", accessibilityDescription: app.name) {
            return fallback
        }
        return nil
    }

    func scan(wifiDevice: String?, lanDevice: String?) {
        isScanning = true
        lastScanError = nil

        Task {
            let scanned = await Task.detached(priority: .userInitiated) {
                Self.runLsofScan(wifiDevice: wifiDevice, lanDevice: lanDevice)
            }.value

            isScanning = false
            switch scanned {
            case .success(let list):
                apps = list
                if let current = selectedPID, list.contains(where: { $0.pid == current }) {
                    // keep selection
                } else {
                    selectedPID = list.first?.pid
                }
                if let pid = selectedPID {
                    resolveHostsForApp(pid: pid)
                }
            case .failure(let err):
                lastScanError = err.localizedDescription
            }
        }
    }

    func selectApp(pid: Int32) {
        selectedPID = pid
        resolveHostsForApp(pid: pid)
    }

    func toggleConnection(id: String) {
        guard let appIdx = selectedAppIndex,
              let connIdx = apps[appIdx].connections.firstIndex(where: { $0.id == id }) else { return }
        apps[appIdx].connections[connIdx].isSelected.toggle()
    }

    func toggleSelectAll() {
        guard let appIdx = selectedAppIndex else { return }
        let visibleIDs = Set(visibleConnections.map(\.id))
        let allSelected = !visibleConnections.isEmpty && visibleConnections.allSatisfy(\.isSelected)
        for i in apps[appIdx].connections.indices {
            if visibleIDs.contains(apps[appIdx].connections[i].id) {
                apps[appIdx].connections[i].isSelected = !allSelected
            }
        }
    }

    private func resolveHostsForApp(pid: Int32) {
        guard let appIdx = apps.firstIndex(where: { $0.pid == pid }) else { return }
        let pendingIPs = Array(Set(apps[appIdx].connections.filter { $0.host.isEmpty }.map(\.ip)))
        guard !pendingIPs.isEmpty else { return }

        Task {
            let resolved = await Task.detached(priority: .utility) {
                var map: [String: String] = [:]
                for ip in pendingIPs.prefix(25) {
                    map[ip] = Self.reverseDNS(ip: ip)
                }
                return map
            }.value

            guard let currentIdx = apps.firstIndex(where: { $0.pid == pid }) else { return }
            for i in apps[currentIdx].connections.indices {
                let ip = apps[currentIdx].connections[i].ip
                if let host = resolved[ip], !host.isEmpty {
                    apps[currentIdx].connections[i].host = host
                } else if apps[currentIdx].connections[i].host.isEmpty {
                    apps[currentIdx].connections[i].host = "—"
                }
            }
        }
    }

    // MARK: - Non-isolated helpers

    nonisolated private static func runProcess(_ launchPath: String, arguments: [String]) -> (status: Int32, output: String) {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: launchPath)
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardError = Pipe()

        do {
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            let output = String(data: data, encoding: .utf8) ?? ""
            return (process.terminationStatus, output)
        } catch {
            return (-1, "")
        }
    }

    nonisolated private static func resolveAppOwners() -> (
        byPID: [Int32: (name: String, bundleID: String?, ownerPID: Int32)],
        appNames: [String: (ownerPID: Int32, bundleID: String?)]
    ) {
        var guiByPID: [Int32: (name: String, bundleID: String?)] = [:]
        var appNames: [String: (ownerPID: Int32, bundleID: String?)] = [:]
        for app in NSWorkspace.shared.runningApplications {
            if let name = app.localizedName, !name.isEmpty {
                guiByPID[app.processIdentifier] = (name, app.bundleIdentifier)
                appNames[name.lowercased()] = (app.processIdentifier, app.bundleIdentifier)
            }
        }

        let (_, psOut) = runProcess("/bin/ps", arguments: ["-axo", "pid=,ppid=,comm="])
        var parentMap: [Int32: Int32] = [:]
        var pathMap: [Int32: String] = [:]
        for raw in psOut.components(separatedBy: "\n") {
            let t = raw.trimmingCharacters(in: .whitespaces)
            guard !t.isEmpty else { continue }
            let parts = t.split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: { $0.isWhitespace })
            guard parts.count >= 3, let pid = Int32(parts[0]), let ppid = Int32(parts[1]) else { continue }
            parentMap[pid] = ppid
            pathMap[pid] = String(parts[2])
        }

        var resolved: [Int32: (name: String, bundleID: String?, ownerPID: Int32)] = [:]
        func appNameFromPath(_ path: String) -> String? {
            guard let appRange = path.range(of: ".app/") else { return nil }
            let prefix = path[..<appRange.lowerBound]
            guard let lastSlash = prefix.lastIndex(of: "/") else { return String(prefix) }
            let name = String(prefix[prefix.index(after: lastSlash)...])
            return name.isEmpty ? nil : name
        }

        for (pid, path) in pathMap {
            if let gui = guiByPID[pid] {
                resolved[pid] = (gui.name, gui.bundleID, pid)
                continue
            }
            if let bundleName = appNameFromPath(path) {
                let matched = appNames[bundleName.lowercased()]
                resolved[pid] = (bundleName, matched?.bundleID, matched?.ownerPID ?? pid)
                continue
            }
            // Walk up parent chain to find a GUI app or .app bundle owner
            var cur = parentMap[pid] ?? 0
            var depth = 0
            var found: (name: String, bundleID: String?, ownerPID: Int32)? = nil
            while cur > 1 && depth < 12 {
                if let gui = guiByPID[cur] {
                    found = (gui.name, gui.bundleID, cur)
                    break
                }
                if let pPath = pathMap[cur], let bundleName = appNameFromPath(pPath) {
                    let matched = appNames[bundleName.lowercased()]
                    found = (bundleName, matched?.bundleID, matched?.ownerPID ?? cur)
                    break
                }
                cur = parentMap[cur] ?? 0
                depth += 1
            }
            if let found {
                resolved[pid] = found
            }
        }
        return (resolved, appNames)
    }

    nonisolated static func fetchIPs(forAppName targetAppName: String) -> [String] {
        let needle = targetAppName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !needle.isEmpty else { return [] }
        let (status, output) = runProcess("/usr/sbin/lsof", arguments: ["-i4", "-n", "-P", "-sTCP:ESTABLISHED", "-Fpcn"])
        guard status == 0 || !output.isEmpty else { return [] }

        let (owners, _) = resolveAppOwners()
        var seen = Set<String>()
        var ips: [String] = []
        var curPID: Int32 = 0
        var curCmd = ""

        for rawLine in output.components(separatedBy: "\n") {
            guard let prefix = rawLine.first else { continue }
            let val = String(rawLine.dropFirst())
            switch prefix {
            case "p":
                curPID = Int32(val) ?? 0
            case "c":
                curCmd = val.replacingOccurrences(of: "\\x20", with: " ")
            case "n":
                let name = (owners[curPID]?.name ?? curCmd).lowercased()
                guard name == needle else { continue }
                guard let arrowRange = val.range(of: "->") else { continue }
                let remotePart = String(val[arrowRange.upperBound...])
                guard let colon = remotePart.lastIndex(of: ":") else { continue }
                let remoteIP = String(remotePart[..<colon])
                guard IPValidator.isValidIPv4(remoteIP) else { continue }
                if remoteIP.hasPrefix("127.") || remoteIP.hasPrefix("0.") || remoteIP.hasPrefix("169.254.") { continue }
                if !seen.contains(remoteIP) {
                    seen.insert(remoteIP)
                    ips.append(remoteIP)
                }
            default:
                break
            }
        }
        return ips.sorted()
    }

    nonisolated private static func runLsofScan(wifiDevice: String?, lanDevice: String?) -> Result<[ScannedApp], NSError> {
        let (status, output) = runProcess("/usr/sbin/lsof", arguments: ["-i4", "-n", "-P", "-sTCP:ESTABLISHED", "-Fpcn"])
        guard status == 0 || !output.isEmpty else {
            return .failure(NSError(domain: "AppScanner", code: Int(status), userInfo: [
                NSLocalizedDescriptionKey: "No active IPv4 TCP connections found."
            ]))
        }

        let (owners, _) = resolveAppOwners()
        var grouped: [String: (ownerPID: Int32, name: String, bundleID: String?, conns: [AppConnection], seen: Set<String>)] = [:]
        var routeCache: [String: (String, Bool)] = [:]

        var curPID: Int32 = 0
        var curCmd = "Unknown"

        for rawLine in output.components(separatedBy: "\n") {
            guard let prefix = rawLine.first else { continue }
            let val = String(rawLine.dropFirst())
            switch prefix {
            case "p":
                curPID = Int32(val) ?? 0
            case "c":
                curCmd = val.replacingOccurrences(of: "\\x20", with: " ")
            case "n":
                guard let arrowRange = val.range(of: "->") else { continue }
                let remotePart = String(val[arrowRange.upperBound...])
                guard let colon = remotePart.lastIndex(of: ":") else { continue }
                let remoteIP = String(remotePart[..<colon])
                let remotePort = String(remotePart[remotePart.index(after: colon)...])
                guard IPValidator.isValidIPv4(remoteIP) else { continue }
                if remoteIP.hasPrefix("127.") || remoteIP.hasPrefix("0.") || remoteIP.hasPrefix("169.254.") {
                    continue
                }

                let owner = owners[curPID]
                let displayName = owner?.name ?? curCmd
                let bundleID = owner?.bundleID
                let ownerPID = owner?.ownerPID ?? curPID
                let groupKey = owner != nil ? "app:\(displayName.lowercased())" : "pid:\(curPID)"

                let connKey = "\(remoteIP):\(remotePort)"
                if grouped[groupKey] == nil {
                    grouped[groupKey] = (ownerPID, displayName, bundleID, [], Set<String>())
                }
                if grouped[groupKey]!.seen.contains(connKey) { continue }
                grouped[groupKey]!.seen.insert(connKey)

                let routeInfo: (String, Bool)
                if let cached = routeCache[remoteIP] {
                    routeInfo = cached
                } else {
                    routeInfo = inspectRouteBadge(ip: remoteIP, wifiDevice: wifiDevice, lanDevice: lanDevice)
                    routeCache[remoteIP] = routeInfo
                }

                let conn = AppConnection(
                    ip: remoteIP,
                    port: remotePort,
                    proto: "TCP",
                    state: "ESTABLISHED",
                    host: "",
                    routeDesc: routeInfo.0,
                    isOnVPN: routeInfo.1,
                    isSelected: false
                )
                grouped[groupKey]!.conns.append(conn)
            default:
                break
            }
        }

        let result = grouped.values.map { entry in
            ScannedApp(
                pid: entry.ownerPID,
                name: entry.name,
                bundleID: entry.bundleID,
                connections: entry.conns.sorted { ($0.ip, $0.port) < ($1.ip, $1.port) }
            )
        }
        .sorted { lhs, rhs in
            if lhs.uniqueIPCount != rhs.uniqueIPCount {
                return lhs.uniqueIPCount > rhs.uniqueIPCount
            }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }

        return .success(result)
    }

    nonisolated private static func inspectRouteBadge(ip: String, wifiDevice: String?, lanDevice: String?) -> (String, Bool) {
        let (status, output) = runProcess("/sbin/route", arguments: ["-n", "get", ip])
        guard status == 0 else { return ("Unknown", false) }
        var iface = ""
        for line in output.components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("interface:") {
                iface = trimmed.replacingOccurrences(of: "interface:", with: "").trimmingCharacters(in: .whitespaces)
                break
            }
        }
        if iface.hasPrefix("utun") {
            return ("VPN (\(iface))", true)
        }
        if let w = wifiDevice, iface == w {
            return ("Wi-Fi (\(iface))", false)
        }
        if let l = lanDevice, iface == l {
            return ("LAN (\(iface))", false)
        }
        return (iface.isEmpty ? "Unknown" : iface, false)
    }

    nonisolated private static func reverseDNS(ip: String) -> String {
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, ip, &sin.sin_addr) == 1 else { return "" }

        var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let status = withUnsafePointer(to: &sin) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { addrPtr in
                getnameinfo(addrPtr, socklen_t(MemoryLayout<sockaddr_in>.size), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NAMEREQD)
            }
        }
        guard status == 0 else { return "" }
        return String(cString: hostBuf)
    }

    nonisolated private static func isPrivateOrLocal(_ ip: String) -> Bool {
        if ip.hasPrefix("10.") || ip.hasPrefix("192.168.") || ip.hasPrefix("127.") {
            return true
        }
        if ip.hasPrefix("172.") {
            let parts = ip.split(separator: ".")
            if parts.count == 4, let second = Int(parts[1]), second >= 16 && second <= 31 {
                return true
            }
        }
        return false
    }
}
