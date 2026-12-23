import Foundation

enum GeoIPManager {
    static var cacheDir: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = appSupport.appendingPathComponent("WiFiBypass/geoip", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    static func cacheFileURL(for code: String) -> URL {
        cacheDir.appendingPathComponent("\(code.lowercased()).zone")
    }

    static func isValidCountryCode(_ code: String) -> Bool {
        let clean = code.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return clean.count == 2 && clean.unicodeScalars.allSatisfy { ("a"..."z").contains($0) }
    }

    static func loadCachedCIDRs(for code: String) -> [String] {
        let url = cacheFileURL(for: code)
        guard let content = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        return parseValidCIDRs(from: content)
    }

    static func parseValidCIDRs(from text: String) -> [String] {
        var result: [String] = []
        var seen = Set<String>()
        for line in text.components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, !trimmed.hasPrefix("#"), trimmed.contains("/"),
                  let normalized = IPValidator.normalizeTarget(trimmed),
                  !seen.contains(normalized) else { continue }
            seen.insert(normalized)
            result.append(normalized)
        }
        return result
    }

    static func downloadZone(for code: String) async throws -> [String] {
        let clean = code.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard isValidCountryCode(clean) else {
            throw NSError(domain: "GeoIP", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Invalid 2-letter ISO country code: \(code)"
            ])
        }
        guard let url = URL(string: "https://www.ipdeny.com/ipblocks/data/aggregated/\(clean)-aggregated.zone") else {
            throw NSError(domain: "GeoIP", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Invalid zone URL for \(clean)"
            ])
        }

        var request = URLRequest(url: url, timeoutInterval: 15)
        request.setValue("RabbitNetworkSplitter/1.7", forHTTPHeaderField: "User-Agent")

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            let code = (response as? HTTPURLResponse)?.statusCode ?? -1
            throw NSError(domain: "GeoIP", code: code, userInfo: [
                NSLocalizedDescriptionKey: "Could not download zone for \"\(clean.uppercased())\" (HTTP \(code))."
            ])
        }

        guard let text = String(data: data, encoding: .utf8) else {
            throw NSError(domain: "GeoIP", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "Invalid UTF-8 response for \(clean.uppercased())."
            ])
        }

        let cidrs = parseValidCIDRs(from: text)
        guard !cidrs.isEmpty else {
            throw NSError(domain: "GeoIP", code: 4, userInfo: [
                NSLocalizedDescriptionKey: "No valid IPv4 CIDR ranges returned for \(clean.uppercased())."
            ])
        }

        try cidrs.joined(separator: "\n").write(to: cacheFileURL(for: clean), atomically: true, encoding: .utf8)
        return cidrs
    }

    static func countryName(for code: String) -> String {
        let clean = code.lowercased()
        if let preset = GeoCountryPreset.popular.first(where: { $0.code == clean }) {
            return preset.name
        }
        return Locale.current.localizedString(forRegionCode: clean.uppercased()) ?? clean.uppercased()
    }
}
