import Foundation
import Security
import CryptoKit

// MARK: - Models

enum CertTab: String, CaseIterable, Identifiable {
    case overview = "Overview"
    case subject = "Subject"
    case issuer = "Issuer"
    case sans = "SANs"
    case keys = "Keys & Hashes"
    case pinning = "SSL Pinning"
    case pem = "Cert PEM"
    case chain = "Chain PEMs"

    var id: String { rawValue }

    var icon: String {
        switch self {
        case .overview: return "checkmark.shield"
        case .subject: return "person.circle"
        case .issuer: return "building.2"
        case .sans: return "globe"
        case .keys: return "key"
        case .pinning: return "lock.rectangle"
        case .pem: return "doc.text"
        case .chain: return "link"
        }
    }
}

struct CertKV: Identifiable, Sendable {
    let id = UUID()
    let key: String
    let value: String
}

struct ParsedCertificate: Identifiable, Sendable {
    let id = UUID()
    let index: Int
    let role: String // "Leaf / Server Certificate", "Intermediate CA", "Root / Anchor CA"
    let commonName: String
    let issuerCN: String
    let subjectFields: [CertKV]
    let issuerFields: [CertKV]
    let serialNumber: String
    let version: String
    let signatureAlgorithm: String
    let publicKeyDesc: String
    let notBefore: String
    let notAfter: String
    let daysRemaining: Int
    let isExpired: Bool
    let isNotYetValid: Bool
    let sans: [String]
    let sha256Fingerprint: String
    let sha1Fingerprint: String
    let spkiSHA256Base64: String
    let spkiSHA256Hex: String
    let ocspURL: String?
    let pem: String

    var statusLabel: String {
        if isExpired {
            return "Expired (\(abs(daysRemaining)) days ago)"
        }
        if isNotYetValid {
            return "Not yet valid"
        }
        return "Valid (\(daysRemaining) days left)"
    }
}

struct ChainTrustReport: Sendable {
    var isTrusted: Bool
    var summary: String
    var ocspStatus: String
    var ocspIsWarning: Bool
    var ocspIsRevoked: Bool
    var ocspHasURL: Bool
}

struct CertInspectionResult: Sendable {
    let host: String
    let port: Int
    let certificates: [ParsedCertificate]
    let trustReport: ChainTrustReport
    let chainPEM: String
}

// MARK: - Inspector Engine

enum CertFinderEngine {
    static func normalizeHostAndPort(_ raw: String) -> (host: String, port: Int)? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        if s.lowercased().hasPrefix("https://") {
            s = String(s.dropFirst(8))
        } else if s.lowercased().hasPrefix("http://") {
            s = String(s.dropFirst(7))
        }
        if let slash = s.firstIndex(of: "/") {
            s = String(s[..<slash])
        }
        var port = 443
        if let colon = s.lastIndex(of: ":"), !s.contains("]") {
            let pStr = String(s[s.index(after: colon)...])
            if let p = Int(pStr), (1...65535).contains(p) {
                port = p
                s = String(s[..<colon])
            }
        }
        s = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !s.isEmpty, s.contains(".") else { return nil }
        return (s, port)
    }

    private static func runProc(_ exec: String, args: [String], stdin: Data? = nil) -> (code: Int32, out: String, err: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: exec)
        proc.arguments = args
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        let inPipe = Pipe()
        proc.standardInput = inPipe
        do {
            try proc.run()
            if let stdin {
                inPipe.fileHandleForWriting.write(stdin)
            }
            try? inPipe.fileHandleForWriting.close()
            let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            return (
                proc.terminationStatus,
                String(data: outData, encoding: .utf8) ?? "",
                String(data: errData, encoding: .utf8) ?? ""
            )
        } catch {
            return (-1, "", error.localizedDescription)
        }
    }

    private static func extractPEMBlocks(from text: String) -> [String] {
        let begin = "-----BEGIN CERTIFICATE-----"
        let end = "-----END CERTIFICATE-----"
        var blocks: [String] = []
        var searchRange = text.startIndex..<text.endIndex
        while let bRange = text.range(of: begin, range: searchRange),
              let eRange = text.range(of: end, range: bRange.lowerBound..<text.endIndex) {
            let pem = String(text[bRange.lowerBound..<eRange.upperBound]).trimmingCharacters(in: .whitespacesAndNewlines)
            blocks.append(pem + "\n")
            searchRange = eRange.upperBound..<text.endIndex
        }
        return blocks
    }

    private static func parseDN(_ raw: String) -> [CertKV] {
        let cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return [] }
        var items: [CertKV] = []
        for part in cleaned.split(separator: ",") {
            let t = part.trimmingCharacters(in: .whitespaces)
            if let eq = t.firstIndex(of: "=") {
                let k = String(t[..<eq]).trimmingCharacters(in: .whitespaces)
                let v = String(t[t.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
                items.append(CertKV(key: k, value: v))
            }
        }
        return items
    }

    private static func parseOpenSSLDate(_ raw: String) -> Date? {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.timeZone = TimeZone(abbreviation: "GMT")
        fmt.dateFormat = "MMM d HH:mm:ss yyyy z"
        if let d = fmt.date(from: raw.trimmingCharacters(in: .whitespaces)) {
            return d
        }
        fmt.dateFormat = "MMM  d HH:mm:ss yyyy z"
        return fmt.date(from: raw.trimmingCharacters(in: .whitespaces))
    }

    private static func formatDisplayDate(_ date: Date?) -> String {
        guard let date else { return "—" }
        let fmt = DateFormatter()
        fmt.dateStyle = .long
        fmt.timeStyle = .medium
        return fmt.string(from: date)
    }

    private static func parseCertificate(pem: String, index: Int, total: Int) -> ParsedCertificate {
        let data = pem.data(using: .utf8) ?? Data()
        let x509 = runProc("/usr/bin/openssl", args: ["x509", "-noout", "-text", "-subject", "-issuer", "-serial", "-dates", "-fingerprint", "-sha256"], stdin: data).out
        let sha1Out = runProc("/usr/bin/openssl", args: ["x509", "-noout", "-fingerprint", "-sha1"], stdin: data).out
        let ocspOut = runProc("/usr/bin/openssl", args: ["x509", "-noout", "-ocsp_uri"], stdin: data).out.trimmingCharacters(in: .whitespacesAndNewlines)

        // SPKI SHA-256 (standard SSL pinning hash)
        let pubkeyPEM = runProc("/usr/bin/openssl", args: ["x509", "-pubkey", "-noout"], stdin: data).out
        var spkiB64 = ""
        var spkiHex = ""
        if let pkData = pubkeyPEM.data(using: .utf8) {
            let derProc = Process()
            derProc.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
            derProc.arguments = ["pkey", "-pubin", "-outform", "DER"]
            let outP = Pipe()
            let inP = Pipe()
            derProc.standardOutput = outP
            derProc.standardError = Pipe()
            derProc.standardInput = inP
            if (try? derProc.run()) != nil {
                inP.fileHandleForWriting.write(pkData)
                try? inP.fileHandleForWriting.close()
                let derData = outP.fileHandleForReading.readDataToEndOfFile()
                derProc.waitUntilExit()
                if !derData.isEmpty {
                    let digest = SHA256.hash(data: derData)
                    let digestBytes = Data(digest)
                    spkiB64 = digestBytes.base64EncodedString()
                    spkiHex = digestBytes.map { String(format: "%02X", $0) }.joined(separator: ":")
                }
            }
        }

        var subjectRaw = ""
        var issuerRaw = ""
        var serial = ""
        var notBeforeRaw = ""
        var notAfterRaw = ""
        var sha256 = ""
        var version = "v3"
        var sigAlg = "—"
        var pubKeyDesc = "—"
        var sans: [String] = []
        var expectSAN = false

        for line in x509.split(separator: "\n", omittingEmptySubsequences: false) {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("subject=") {
                subjectRaw = String(t.dropFirst(8))
            } else if t.hasPrefix("issuer=") {
                issuerRaw = String(t.dropFirst(7))
            } else if t.hasPrefix("serial=") {
                let raw = String(t.dropFirst(7)).uppercased()
                serial = stride(from: 0, to: raw.count, by: 2).map { i -> String in
                    let s = raw.index(raw.startIndex, offsetBy: i)
                    let e = raw.index(s, offsetBy: min(2, raw.count - i))
                    return String(raw[s..<e])
                }.joined(separator: " ")
            } else if t.hasPrefix("notBefore=") {
                notBeforeRaw = String(t.dropFirst(10))
            } else if t.hasPrefix("notAfter=") {
                notAfterRaw = String(t.dropFirst(9))
            } else if t.uppercased().hasPrefix("SHA256 FINGERPRINT=") || t.uppercased().hasPrefix("SHA256 FINGERPRINT ") {
                if let eq = t.firstIndex(of: "=") {
                    sha256 = String(t[t.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
                }
            } else if t.hasPrefix("Version:") {
                if t.contains("3") { version = "v3" }
                else if t.contains("2") { version = "v2" }
                else if t.contains("1") { version = "v1" }
            } else if t.hasPrefix("Signature Algorithm:") && sigAlg == "—" {
                sigAlg = String(t.dropFirst(20)).trimmingCharacters(in: .whitespaces)
            } else if t.hasPrefix("Public-Key:") || t.hasPrefix("RSA Public-Key:") {
                pubKeyDesc = t.replacingOccurrences(of: "Public-Key:", with: "").replacingOccurrences(of: "RSA ", with: "RSA ").trimmingCharacters(in: .whitespaces)
            } else if t.hasPrefix("Public Key Algorithm:") && pubKeyDesc == "—" {
                let alg = String(t.dropFirst(21)).trimmingCharacters(in: .whitespaces)
                pubKeyDesc = alg
            } else if t.contains("X509v3 Subject Alternative Name:") {
                expectSAN = true
            } else if expectSAN {
                expectSAN = false
                sans = t.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            }
        }

        // SHA-1 fingerprint
        var sha1 = ""
        if let eq = sha1Out.firstIndex(of: "=") {
            sha1 = String(sha1Out[sha1Out.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
        }

        let subjectFields = parseDN(subjectRaw)
        let issuerFields = parseDN(issuerRaw)
        let cn = subjectFields.first(where: { $0.key == "CN" })?.value ?? subjectFields.first?.value ?? "Certificate #\(index + 1)"
        let issuerCN = issuerFields.first(where: { $0.key == "CN" })?.value ?? issuerFields.first?.value ?? "Unknown Issuer"

        let nbDate = parseOpenSSLDate(notBeforeRaw)
        let naDate = parseOpenSSLDate(notAfterRaw)
        let now = Date()
        let daysLeft = naDate.map { Int($0.timeIntervalSince(now) / 86400.0) } ?? 0
        let isExpired = naDate.map { $0 < now } ?? false
        let isNotYetValid = nbDate.map { $0 > now } ?? false

        let role: String
        if index == 0 {
            role = "Leaf / Server Certificate"
        } else if index == total - 1 && (subjectRaw == issuerRaw || total > 1) {
            role = "Root / Anchor CA"
        } else {
            role = "Intermediate CA"
        }

        return ParsedCertificate(
            index: index,
            role: role,
            commonName: cn,
            issuerCN: issuerCN,
            subjectFields: subjectFields,
            issuerFields: issuerFields,
            serialNumber: serial.isEmpty ? "—" : serial,
            version: version,
            signatureAlgorithm: sigAlg,
            publicKeyDesc: pubKeyDesc,
            notBefore: formatDisplayDate(nbDate),
            notAfter: formatDisplayDate(naDate),
            daysRemaining: daysLeft,
            isExpired: isExpired,
            isNotYetValid: isNotYetValid,
            sans: sans,
            sha256Fingerprint: sha256.isEmpty ? "—" : sha256,
            sha1Fingerprint: sha1.isEmpty ? "—" : sha1,
            spkiSHA256Base64: spkiB64,
            spkiSHA256Hex: spkiHex,
            ocspURL: ocspOut.isEmpty ? nil : ocspOut,
            pem: pem
        )
    }

    private static func evaluateTrust(host: String, pems: [String]) -> (trusted: Bool, summary: String) {
        var secCerts: [SecCertificate] = []
        for pem in pems {
            let b64 = pem
                .replacingOccurrences(of: "-----BEGIN CERTIFICATE-----", with: "")
                .replacingOccurrences(of: "-----END CERTIFICATE-----", with: "")
                .replacingOccurrences(of: "\n", with: "")
                .replacingOccurrences(of: "\r", with: "")
                .trimmingCharacters(in: .whitespaces)
            if let der = Data(base64Encoded: b64),
               let cert = SecCertificateCreateWithData(nil, der as CFData) {
                secCerts.append(cert)
            }
        }
        guard !secCerts.isEmpty else {
            return (false, "Could not parse certificates for trust evaluation.")
        }
        let policy = SecPolicyCreateSSL(true, host as CFString)
        var trust: SecTrust?
        let status = SecTrustCreateWithCertificates(secCerts as CFArray, policy, &trust)
        guard status == errSecSuccess, let t = trust else {
            return (false, "SecTrust creation failed (OSStatus \(status)).")
        }
        var err: CFError?
        let ok = SecTrustEvaluateWithError(t, &err)
        if ok {
            return (true, "Valid & Trusted chain for \"\(host)\"")
        }
        let msg = (err as Error?)?.localizedDescription ?? "Untrusted or incomplete certificate chain."
        return (false, "Invalid / Incomplete Chain (\(msg))")
    }

    static func checkOCSP(leafPEM: String, issuerPEM: String?, ocspURL: String?) -> (status: String, isWarning: Bool, isRevoked: Bool) {
        guard let url = ocspURL, !url.isEmpty else {
            return ("No OCSP responder URL defined in this certificate.", true, false)
        }
        guard let issuerPEM else {
            return ("Issuer certificate required for live OCSP check.", true, false)
        }
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("rabbit-ocsp-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let leafFile = tmp.appendingPathComponent("leaf.pem")
        let issuerFile = tmp.appendingPathComponent("issuer.pem")
        try? leafPEM.write(to: leafFile, atomically: true, encoding: .utf8)
        try? issuerPEM.write(to: issuerFile, atomically: true, encoding: .utf8)

        let res = runProc("/usr/bin/openssl", args: [
            "ocsp", "-issuer", issuerFile.path, "-cert", leafFile.path, "-url", url, "-no_nonce"
        ])
        let combined = (res.out + "\n" + res.err).lowercased()
        if combined.contains(": good") {
            return ("Good — Not revoked (OCSP verified)", false, false)
        } else if combined.contains(": revoked") {
            return ("REVOKED by CA (OCSP)", false, true)
        }
        return ("Could not reach OCSP responder (\(url))", true, false)
    }

    static func inspect(rawTarget: String) async throws -> CertInspectionResult {
        guard let (host, port) = normalizeHostAndPort(rawTarget) else {
            throw NSError(domain: "CertFinder", code: 1, userInfo: [NSLocalizedDescriptionKey: "Enter a valid domain or URL (e.g. apple.com or https://github.com)."])
        }

        let res = runProc(
            "/usr/bin/openssl",
            args: ["s_client", "-servername", host, "-connect", "\(host):\(port)", "-showcerts"],
            stdin: Data()
        )
        let pems = extractPEMBlocks(from: res.out)
        guard !pems.isEmpty else {
            let errText = res.err.trimmingCharacters(in: .whitespacesAndNewlines)
            throw NSError(
                domain: "CertFinder",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: errText.isEmpty ? "No TLS certificates returned from \(host):\(port)." : errText]
            )
        }

        let parsed = pems.enumerated().map { idx, pem in
            parseCertificate(pem: pem, index: idx, total: pems.count)
        }
        let trust = evaluateTrust(host: host, pems: pems)
        let leaf = parsed.first
        let issuerPEM = pems.count > 1 ? pems[1] : nil
        let ocsp = checkOCSP(leafPEM: pems[0], issuerPEM: issuerPEM, ocspURL: leaf?.ocspURL)

        let report = ChainTrustReport(
            isTrusted: trust.trusted,
            summary: trust.summary,
            ocspStatus: ocsp.status,
            ocspIsWarning: ocsp.isWarning,
            ocspIsRevoked: ocsp.isRevoked,
            ocspHasURL: leaf?.ocspURL != nil
        )
        return CertInspectionResult(
            host: host,
            port: port,
            certificates: parsed,
            trustReport: report,
            chainPEM: pems.joined(separator: "\n")
        )
    }
}

// MARK: - ViewModel (no @State macros for CLT compatibility)

@MainActor
final class CertFinderViewModel: ObservableObject {
    @Published var query: String = ""
    @Published var isLoading: Bool = false
    @Published var errorMessage: String?
    @Published var result: CertInspectionResult?
    @Published var selectedIndex: Int = 0
    @Published var selectedTab: CertTab = .overview
    @Published var ocspStatusOverride: (status: String, isWarning: Bool, isRevoked: Bool)?

    var selectedCert: ParsedCertificate? {
        guard let certs = result?.certificates, !certs.isEmpty else { return nil }
        let idx = min(max(0, selectedIndex), certs.count - 1)
        return certs[idx]
    }

    func inspect(_ overrideQuery: String? = nil) {
        if let overrideQuery {
            query = overrideQuery
        }
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty, !isLoading else { return }
        isLoading = true
        errorMessage = nil
        ocspStatusOverride = nil
        Task {
            do {
                let inspected = try await Task.detached(priority: .userInitiated) {
                    try await CertFinderEngine.inspect(rawTarget: q)
                }.value
                self.result = inspected
                self.selectedIndex = 0
                self.selectedTab = .overview
            } catch {
                self.errorMessage = error.localizedDescription
            }
            self.isLoading = false
        }
    }

    func refreshOCSP() {
        guard let res = result, !res.certificates.isEmpty else { return }
        let leaf = res.certificates[0]
        let issuerPEM = res.certificates.count > 1 ? res.certificates[1].pem : nil
        Task {
            let ocsp = await Task.detached(priority: .userInitiated) {
                CertFinderEngine.checkOCSP(leafPEM: leaf.pem, issuerPEM: issuerPEM, ocspURL: leaf.ocspURL)
            }.value
            self.ocspStatusOverride = ocsp
        }
    }
}
