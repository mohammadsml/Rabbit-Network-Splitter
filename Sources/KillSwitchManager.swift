import Foundation

enum KillSwitchManager {
    static let anchorName = "com.rabbit.killswitch"
    static let anchorFilePath = "/etc/pf.anchors/rabbit-killswitch"
    static let mainWrapperPath = "/etc/pf.anchors/rabbit-main.conf"

    static func buildRules(
        rules: [RouteRule],
        wifiDevice: String?,
        lanDevice: String?
    ) -> [String] {
        var lines: [String] = []
        var physSet = Set<String>()
        if let w = wifiDevice?.trimmingCharacters(in: .whitespaces), !w.isEmpty { physSet.insert(w) }
        if let l = lanDevice?.trimmingCharacters(in: .whitespaces), !l.isEmpty { physSet.insert(l) }
        if physSet.isEmpty {
            physSet.insert("en0")
            physSet.insert("en1")
        }
        let uniquePhys = Array(physSet).sorted()

        var seen = Set<String>()
        for rule in rules where rule.isEnabled && rule.killSwitch && !rule.isWildcardDomain {
            let targets = (rule.isAppRule || rule.isDomain) ? rule.resolvedIPs : [rule.target]
            for target in targets where IPValidator.isValidTarget(target) {
                let ruleLine: String
                if rule.useVPN {
                    // Only allow via VPN (utun*): drop ALL traffic (TCP/UDP/ICMP) trying to exit via Wi-Fi / LAN
                    if uniquePhys.count == 1 {
                        ruleLine = "block drop out quick on \(uniquePhys[0]) inet to \(target) label \"rabbit-ks\""
                    } else {
                        let joined = uniquePhys.joined(separator: " ")
                        ruleLine = "block drop out quick on { \(joined) } inet to \(target) label \"rabbit-ks\""
                    }
                } else {
                    // Only allow via selected bypass interface (Wi-Fi or LAN)
                    let allowedIface = rule.routeVia == .lan ? lanDevice : wifiDevice
                    guard let iface = allowedIface, !iface.isEmpty else { continue }
                    ruleLine = "block drop out quick on ! \(iface) inet to \(target) label \"rabbit-ks\""
                }
                if !seen.contains(ruleLine) {
                    seen.insert(ruleLine)
                    lines.append(ruleLine)
                }
            }
        }
        return lines
    }

    private static func escapeForAppleScript(_ s: String) -> String {
        s.replacingOccurrences(of: "\\", with: "\\\\")
         .replacingOccurrences(of: "\"", with: "\\\"")
    }

    private static func runPrivilegedShell(_ command: String) -> Result<String, Error> {
        let script = "do shell script \"\(escapeForAppleScript(command))\" with administrator privileges"
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = ["-e", script]
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        do {
            try proc.run()
            let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            if proc.terminationStatus == 0 {
                return .success(String(data: outData, encoding: .utf8) ?? "")
            }
            let msg = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "Command failed"
            return .failure(NSError(domain: "KillSwitch", code: Int(proc.terminationStatus), userInfo: [NSLocalizedDescriptionKey: msg]))
        } catch {
            return .failure(error)
        }
    }

    static func apply(lines: [String]) -> Result<String, Error> {
        if lines.isEmpty {
            return clear()
        }
        let anchorContent = "# Managed by Rabbit Network Splitter Kill Switch\n" + lines.joined(separator: "\n") + "\n"
        let tmpAnchorURL = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("rabbit-ks-\(UUID().uuidString).conf")
        do {
            try anchorContent.write(to: tmpAnchorURL, atomically: true, encoding: .utf8)
        } catch {
            return .failure(error)
        }
        defer { try? FileManager.default.removeItem(at: tmpAnchorURL) }

        // Build wrapper loading stock /etc/pf.conf PLUS our anchor so macOS actually evaluates our block rules!
        let cmd = """
        mkdir -p /etc/pf.anchors && \
        cp "\(tmpAnchorURL.path)" "\(anchorFilePath)" && \
        chmod 644 "\(anchorFilePath)" && \
        { cat /etc/pf.conf; echo ''; echo 'anchor "\(anchorName)"'; echo 'load anchor "\(anchorName)" from "\(anchorFilePath)"'; } > "\(mainWrapperPath)" && \
        chmod 644 "\(mainWrapperPath)" && \
        /sbin/pfctl -n -f "\(mainWrapperPath)" && \
        /sbin/pfctl -f "\(mainWrapperPath)" && \
        (/sbin/pfctl -E >/dev/null 2>&1 || true) && \
        /sbin/pfctl -F states >/dev/null 2>&1 || true
        """
        return runPrivilegedShell(cmd)
    }

    static func clear() -> Result<String, Error> {
        let cmd = """
        /sbin/pfctl -a "\(anchorName)" -F all >/dev/null 2>&1 || true; \
        /sbin/pfctl -f /etc/pf.conf >/dev/null 2>&1 || true; \
        rm -f "\(anchorFilePath)" "\(mainWrapperPath)"
        """
        return runPrivilegedShell(cmd)
    }
}
