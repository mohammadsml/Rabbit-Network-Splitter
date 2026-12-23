import Foundation
import Darwin

// MARK: - Models

struct IPIdentityInfo: Sendable {
    var ip: String
    var country: String = ""
    var countryCode: String = ""
    var region: String = ""
    var city: String = ""
    var asn: String = ""
    var isp: String = ""
    var timezone: String = ""
    var ptr: String = ""
    var ipv6: String = ""

    var flag: String {
        let upper = countryCode.uppercased()
        guard upper.count == 2, upper.unicodeScalars.allSatisfy({ $0.isASCII && CharacterSet.letters.contains($0) }) else {
            return "🌐"
        }
        return upper.unicodeScalars
            .compactMap { UnicodeScalar(127397 + $0.value) }
            .map { String($0) }
            .joined()
    }

    var locationText: String {
        let parts = [city, region, countryCode.uppercased()].filter { !$0.isEmpty }
        return parts.isEmpty ? (country.isEmpty ? "Unknown location" : country) : parts.joined(separator: ", ")
    }

    var asnOrgText: String {
        let parts = [asn, isp].filter { !$0.isEmpty }
        return parts.isEmpty ? "Unknown ISP" : parts.joined(separator: " ")
    }
}

struct STUNProbeResult: Sendable {
    var server: String
    var mappedIP: String?
    var mappedPort: UInt16?
    var latencyMs: Double?
    var error: String?
}

struct DNSLeakResolver: Identifiable, Sendable {
    let id = UUID()
    var ip: String
    var country: String
    var countryName: String
    var asn: String
}

struct DNSLeakCheckResult: Sendable {
    var testID: String
    var servers: [DNSLeakResolver] = []
    var conclusion: String = ""
    var error: String?
}

struct WhoisLookupInfo: Sendable {
    var query: String
    var resolvedIPs: [String] = []
    var ptr: String = ""
    var identity: IPIdentityInfo?
    var whoisSummary: [String] = []
    var rawWhois: String = ""
}

struct InterfaceTrafficRate: Identifiable, Sendable {
    var id: String { name }
    var name: String
    var displayName: String
    var downBps: Double
    var upBps: Double
}

struct TrafficSnapshotInfo: Sendable {
    var totalDownBps: Double = 0
    var totalUpBps: Double = 0
    var interfaces: [InterfaceTrafficRate] = []
    var internetVia: String = "Unknown"
    var internetDev: String = ""
    var isVPN: Bool = false
    var localIP: String = ""
}

// MARK: - Formatting

func formatTrafficRate(_ bps: Double) -> String {
    let val = max(0, bps)
    if val < 1024 {
        return "\(Int(val.rounded())) bytes/s"
    }
    if val < 1024 * 1024 {
        let kb = val / 1024.0
        if kb >= 10 {
            return "\(Int(kb.rounded())) KB/s"
        }
        let s = String(format: "%.1f", kb)
        return (s.hasSuffix(".0") ? String(s.dropLast(2)) : s) + " KB/s"
    }
    return String(format: "%.2f MB/s", val / (1024.0 * 1024.0))
}

// MARK: - Probes

enum LeakCheckProbes {
    private static let magicCookie: UInt32 = 0x2112A442

    private static func httpGetString(_ urlString: String, timeout: TimeInterval = 6) async -> String? {
        guard let url = URL(string: urlString) else { return nil }
        var req = URLRequest(url: url, timeoutInterval: timeout)
        req.setValue("RabbitNetworkSplitter-macOS/1.7", forHTTPHeaderField: "User-Agent")
        do {
            let (data, _) = try await URLSession.shared.data(for: req)
            return String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
        } catch {
            return nil
        }
    }

    static func geolocateIP(_ ip: String) async -> IPIdentityInfo? {
        let clean = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return nil }

        if let text = await httpGetString("https://ipwho.is/\(clean)", timeout: 7),
           let data = text.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           (obj["success"] as? Bool) != false,
           obj["ip"] != nil {
            let conn = obj["connection"] as? [String: Any] ?? [:]
            let tzObj = obj["timezone"] as? [String: Any] ?? [:]
            let asnStr: String
            if let num = conn["asn"] as? Int {
                asnStr = "AS\(num)"
            } else if let str = conn["asn"] as? String, !str.isEmpty {
                asnStr = str.hasPrefix("AS") ? str : "AS\(str)"
            } else {
                asnStr = ""
            }
            return IPIdentityInfo(
                ip: (obj["ip"] as? String) ?? clean,
                country: (obj["country"] as? String) ?? "",
                countryCode: (obj["country_code"] as? String) ?? "",
                region: (obj["region"] as? String) ?? "",
                city: (obj["city"] as? String) ?? "",
                asn: asnStr,
                isp: (conn["org"] as? String) ?? (conn["isp"] as? String) ?? "",
                timezone: (tzObj["id"] as? String) ?? ""
            )
        }

        if let text = await httpGetString("https://ipapi.co/\(clean)/json/", timeout: 7),
           let data = text.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           obj["error"] == nil,
           obj["ip"] != nil {
            return IPIdentityInfo(
                ip: (obj["ip"] as? String) ?? clean,
                country: (obj["country_name"] as? String) ?? "",
                countryCode: (obj["country_code"] as? String) ?? "",
                region: (obj["region"] as? String) ?? "",
                city: (obj["city"] as? String) ?? "",
                asn: (obj["asn"] as? String) ?? "",
                isp: (obj["org"] as? String) ?? "",
                timezone: (obj["timezone"] as? String) ?? ""
            )
        }

        return IPIdentityInfo(ip: clean)
    }

    static func fetchPublicIPv4() async -> String? {
        for url in ["https://api.ipify.org", "https://ipv4.icanhazip.com"] {
            if let ip = await httpGetString(url, timeout: 6), IPValidator.isValidIPv4(ip) {
                return ip
            }
        }
        return nil
    }

    static func fetchPublicIPv6() async -> String {
        for url in ["https://api6.ipify.org", "https://ipv6.icanhazip.com"] {
            if let ip = await httpGetString(url, timeout: 4), ip.contains(":"), ip.count <= 64 {
                return ip
            }
        }
        return ""
    }

    static func fetchPublicIdentity() async -> IPIdentityInfo? {
        guard let ipv4 = await fetchPublicIPv4() else { return nil }
        async let geoTask = geolocateIP(ipv4)
        async let v6Task = fetchPublicIPv6()
        let ptr = reverseDNS(ip: ipv4)
        var info = (await geoTask) ?? IPIdentityInfo(ip: ipv4)
        info.ptr = ptr
        info.ipv6 = await v6Task
        return info
    }

    static func reverseDNS(ip: String) -> String {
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

    /// Native RFC 5389 STUN Binding Request over UDP using BSD sockets.
    static func stunProbe(host: String = "stun.cloudflare.com", port: UInt16 = 3478, timeoutSec: Int = 5) -> STUNProbeResult {
        let serverLabel = "\(host):\(port)"
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, "\(port)", &hints, &res) == 0, let info = res else {
            return STUNProbeResult(server: serverLabel, error: "Could not resolve STUN host")
        }
        defer { freeaddrinfo(res) }

        let sock = socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
        guard sock >= 0 else {
            return STUNProbeResult(server: serverLabel, error: "Could not create UDP socket")
        }
        defer { close(sock) }

        var tv = timeval(tv_sec: timeoutSec, tv_usec: 0)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var packet: [UInt8] = [0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42]
        for _ in 0..<12 { packet.append(UInt8.random(in: 0...255)) }

        let start = Date()
        let sent = packet.withUnsafeBytes { raw in
            sendto(sock, raw.baseAddress, raw.count, 0, info.pointee.ai_addr, info.pointee.ai_addrlen)
        }
        guard sent == packet.count else {
            return STUNProbeResult(server: serverLabel, error: "Failed to send STUN UDP packet")
        }

        var recvBuf = [UInt8](repeating: 0, count: 2048)
        let n = recvfrom(sock, &recvBuf, recvBuf.count, 0, nil, nil)
        let latency = Date().timeIntervalSince(start) * 1000.0
        guard n >= 20 else {
            return STUNProbeResult(server: serverLabel, error: "STUN request timed out (UDP may be blocked)")
        }

        if let parsed = parseSTUNResponse(Array(recvBuf[0..<n])) {
            return STUNProbeResult(server: serverLabel, mappedIP: parsed.ip, mappedPort: parsed.port, latencyMs: latency)
        }
        return STUNProbeResult(server: serverLabel, error: "Invalid STUN response")
    }

    static func parseSTUNResponse(_ bytes: [UInt8]) -> (ip: String, port: UInt16)? {
        guard bytes.count >= 20, bytes[0] == 0x01, bytes[1] == 0x01 else { return nil }
        let msgLen = (Int(bytes[2]) << 8) | Int(bytes[3])
        let end = min(bytes.count, 20 + msgLen)
        var offset = 20
        var fallback: (String, UInt16)?

        while offset + 4 <= end {
            let attrType = (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
            let attrLen = (Int(bytes[offset + 2]) << 8) | Int(bytes[offset + 3])
            let valStart = offset + 4
            guard valStart + attrLen <= end else { break }

            if (attrType == 0x0020 || attrType == 0x0001), attrLen >= 8, bytes[valStart + 1] == 0x01 {
                let rawPort = (UInt16(bytes[valStart + 2]) << 8) | UInt16(bytes[valStart + 3])
                let b0 = bytes[valStart + 4]
                let b1 = bytes[valStart + 5]
                let b2 = bytes[valStart + 6]
                let b3 = bytes[valStart + 7]
                if attrType == 0x0020 {
                    let port = rawPort ^ UInt16((magicCookie >> 16) & 0xFFFF)
                    let ip = "\(b0 ^ UInt8((magicCookie >> 24) & 0xFF)).\(b1 ^ UInt8((magicCookie >> 16) & 0xFF)).\(b2 ^ UInt8((magicCookie >> 8) & 0xFF)).\(b3 ^ UInt8(magicCookie & 0xFF))"
                    return (ip, port)
                }
                fallback = ("\(b0).\(b1).\(b2).\(b3)", rawPort)
            }
            offset = valStart + ((attrLen + 3) & ~3)
        }
        return fallback
    }

    static func runDNSLeakTest() async -> DNSLeakCheckResult {
        let testID = "\(Int.random(in: 1_000_000_000...9_999_999_999))"
        for i in 1...4 {
            let host = "\(i).\(testID).bash.ws"
            var hints = addrinfo()
            hints.ai_family = AF_INET
            var res: UnsafeMutablePointer<addrinfo>?
            if getaddrinfo(host, nil, &hints, &res) == 0 {
                freeaddrinfo(res)
            }
        }
        guard let text = await httpGetString("https://bash.ws/dnsleak/test/\(testID)?json", timeout: 8),
              let data = text.data(using: .utf8),
              let rows = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return DNSLeakCheckResult(testID: testID, error: "Could not fetch DNS leak results from bash.ws")
        }
        var servers: [DNSLeakResolver] = []
        var conclusion = ""
        for item in rows {
            let kind = (item["type"] as? String) ?? ""
            if kind == "dns" {
                servers.append(
                    DNSLeakResolver(
                        ip: (item["ip"] as? String) ?? "",
                        country: (item["country"] as? String) ?? "",
                        countryName: (item["country_name"] as? String) ?? "",
                        asn: (item["asn"] as? String) ?? ""
                    )
                )
            } else if kind == "conclusion" {
                conclusion = (item["ip"] as? String) ?? ""
            }
        }
        return DNSLeakCheckResult(testID: testID, servers: servers, conclusion: conclusion)
    }

    private static func runCommand(_ path: String, args: [String]) -> String {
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

    static func whoisLookup(query: String) async -> WhoisLookupInfo {
        let cleaned = query.trimmingCharacters(in: .whitespacesAndNewlines)
        var resolved: [String] = []
        let targetIP: String
        if IPValidator.isValidIPv4(cleaned) || cleaned.contains(":") {
            targetIP = cleaned
            resolved = [cleaned]
        } else {
            var hints = addrinfo()
            hints.ai_family = AF_INET
            hints.ai_socktype = SOCK_STREAM
            var res: UnsafeMutablePointer<addrinfo>?
            if getaddrinfo(cleaned, nil, &hints, &res) == 0 {
                var cur = res
                var seen = Set<String>()
                while let p = cur {
                    if p.pointee.ai_family == AF_INET {
                        var addr = p.pointee.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                        if inet_ntop(AF_INET, &addr, &buf, socklen_t(buf.count)) != nil {
                            let ip = String(cString: buf)
                            if !seen.contains(ip) {
                                seen.insert(ip)
                                resolved.append(ip)
                            }
                        }
                    }
                    cur = p.pointee.ai_next
                }
                freeaddrinfo(res)
            }
            targetIP = resolved.first ?? ""
        }

        async let geoTask: IPIdentityInfo? = targetIP.isEmpty ? nil : geolocateIP(targetIP)
        let ptr = IPValidator.isValidIPv4(targetIP) ? reverseDNS(ip: targetIP) : ""
        let whoisOut = runCommand("/usr/bin/whois", args: [targetIP.isEmpty ? cleaned : targetIP])

        let keys = [
            "orgname:", "org-name:", "organization:", "netname:", "cidr:",
            "inetnum:", "country:", "originas:", "origin:", "registrar:",
            "creation date:", "registry expiry date:"
        ]
        var summary: [String] = []
        var seen = Set<String>()
        for line in whoisOut.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("%") || trimmed.hasPrefix("#") { continue }
            let lower = trimmed.lowercased()
            for k in keys {
                if lower.hasPrefix(k) && !seen.contains(k) {
                    seen.insert(k)
                    summary.append(trimmed)
                    break
                }
            }
        }

        return WhoisLookupInfo(
            query: cleaned,
            resolvedIPs: resolved,
            ptr: ptr,
            identity: await geoTask,
            whoisSummary: summary,
            rawWhois: whoisOut
        )
    }

    static func readInterfaceBytes() -> [String: (rx: UInt64, tx: UInt64)] {
        var result: [String: (UInt64, UInt64)] = [:]
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return result }
        defer { freeifaddrs(ifaddr) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let current = ptr {
            if let addr = current.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_LINK),
               let dataPtr = current.pointee.ifa_data {
                let name = String(cString: current.pointee.ifa_name)
                if name != "lo0" {
                    let netData = dataPtr.assumingMemoryBound(to: if_data.self).pointee
                    result[name] = (UInt64(netData.ifi_ibytes), UInt64(netData.ifi_obytes))
                }
            }
            ptr = current.pointee.ifa_next
        }
        return result
    }

    static func detectInternetExit() -> (label: String, dev: String, isVPN: Bool, localIP: String) {
        let out = runCommand("/sbin/route", args: ["-n", "get", "1.1.1.1"])
        var dev = ""
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("interface:") {
                dev = t.replacingOccurrences(of: "interface:", with: "").trimmingCharacters(in: .whitespaces)
                break
            }
        }
        let isVPN = dev.hasPrefix("utun") || dev.hasPrefix("tun") || dev.hasPrefix("ppp") || dev.hasPrefix("wg")
        let label: String
        if isVPN {
            label = "Full-tunnel VPN (\(dev))"
        } else if dev == "en0" || dev == "en1" {
            label = "Wi-Fi (\(dev))"
        } else if !dev.isEmpty {
            label = dev
        } else {
            label = "Unknown"
        }

        // Local IP from active interface
        var localIP = ""
        var sock = socket(AF_INET, SOCK_DGRAM, 0)
        if sock >= 0 {
            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_port = in_port_t(80).bigEndian
            inet_pton(AF_INET, "1.1.1.1", &sin.sin_addr)
            let ok = withUnsafePointer(to: &sin) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { ptr in
                    connect(sock, ptr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if ok == 0 {
                var local = sockaddr_in()
                var len = socklen_t(MemoryLayout<sockaddr_in>.size)
                if withUnsafeMutablePointer(to: &local, {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { ptr in
                        getsockname(sock, ptr, &len)
                    }
                }) == 0 {
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &local.sin_addr, &buf, socklen_t(buf.count)) != nil {
                        localIP = String(cString: buf)
                    }
                }
            }
            close(sock)
            sock = -1
        }
        return (label, dev, isVPN, localIP)
    }
}

// MARK: - Observable State for Menu Bar Popover

@MainActor
final class MenuBarTelemetry: ObservableObject {
    @Published var identity: IPIdentityInfo?
    @Published var isLoadingIP: Bool = false
    @Published var traffic = TrafficSnapshotInfo()
    @Published var copiedIP: Bool = false

    private var lastBytes: [String: (rx: UInt64, tx: UInt64)] = [:]
    private var lastTime: Date?
    private var timer: Timer?

    func start() {
        refreshAll()
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.sampleTraffic()
            }
        }
    }

    func stop() {
        timer?.invalidate()
        timer = nil
    }

    func refreshAll() {
        sampleTraffic()
        refreshIP()
    }

    func refreshIP() {
        guard !isLoadingIP else { return }
        isLoadingIP = true
        Task {
            let ident = await LeakCheckProbes.fetchPublicIdentity()
            self.identity = ident
            self.isLoadingIP = false
        }
    }

    private func sampleTraffic() {
        let now = Date()
        let current = LeakCheckProbes.readInterfaceBytes()
        let exitInfo = LeakCheckProbes.detectInternetExit()

        var rates: [InterfaceTrafficRate] = []
        var totalDown: Double = 0
        var totalUp: Double = 0

        if let prevTime = lastTime {
            let dt = now.timeIntervalSince(prevTime)
            if dt > 0.2 {
                for (name, cur) in current {
                    guard let prev = lastBytes[name] else { continue }
                    let dBps = cur.rx >= prev.rx ? Double(cur.rx - prev.rx) / dt : 0
                    let uBps = cur.tx >= prev.tx ? Double(cur.tx - prev.tx) / dt : 0
                    if name == exitInfo.dev {
                        totalDown = dBps
                        totalUp = uBps
                    }
                    let isRelevant = name == exitInfo.dev || name.hasPrefix("en") || (name.hasPrefix("utun") && (dBps > 0 || uBps > 0))
                    if isRelevant {
                        let label: String
                        if name.hasPrefix("utun") {
                            label = "Full-tunnel VPN (\(name))"
                        } else if name == "en0" || name == "en1" {
                            label = "Wi-Fi (\(name))"
                        } else {
                            label = name
                        }
                        rates.append(InterfaceTrafficRate(name: name, displayName: label, downBps: dBps, upBps: uBps))
                    }
                }
            }
        }

        lastBytes = current
        lastTime = now
        rates.sort { a, b in
            if a.name == exitInfo.dev { return true }
            if b.name == exitInfo.dev { return false }
            return (a.downBps + a.upBps) > (b.downBps + b.upBps)
        }

        traffic = TrafficSnapshotInfo(
            totalDownBps: totalDown,
            totalUpBps: totalUp,
            interfaces: Array(rates.prefix(3)),
            internetVia: exitInfo.label,
            internetDev: exitInfo.dev,
            isVPN: exitInfo.isVPN,
            localIP: exitInfo.localIP
        )
    }
}
