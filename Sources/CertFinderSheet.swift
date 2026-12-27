import SwiftUI
import AppKit
import UniformTypeIdentifiers

struct CertFinderSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var vm: CertFinderViewModel

    private let quickExamples = ["apple.com", "google.com", "github.com", "cloudflare.com"]

    var body: some View {
        VStack(spacing: 0) {
            topSearchHeader
            Divider()

            if vm.isLoading {
                VStack(spacing: 12) {
                    Spacer()
                    ProgressView()
                    Text("Fetching TLS certificate chain…")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
            } else if let err = vm.errorMessage {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.largeTitle)
                        .foregroundStyle(.orange)
                    Text(err)
                        .font(.callout)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 40)
                    Spacer()
                }
            } else if let res = vm.result, let cert = vm.selectedCert {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        chainSelector(res)
                        heroCard(cert)
                        tabBar(cert, chainCount: res.certificates.count)
                        tabContent(cert, result: res)
                    }
                    .padding(18)
                }
            } else {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "lock.shield")
                        .font(.system(size: 42))
                        .foregroundStyle(.secondary)
                    Text("Certificate Finder & SSL Inspector")
                        .font(.headline)
                    Text("Enter any domain or URL above to inspect its TLS chain, trust status, OCSP revocation, SANs, hashes, and SSL pinning snippets.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 460)
                    Spacer()
                }
            }

            Divider()
            HStack {
                if let res = vm.result {
                    Text("\(res.host):\(res.port) • \(res.certificates.count) certificate(s)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Close") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 10)
        }
        .frame(minWidth: 680, idealWidth: 940, maxWidth: .infinity, minHeight: 520, idealHeight: 720, maxHeight: .infinity)
    }

    // MARK: - Search Header

    private var topSearchHeader: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "globe")
                        .foregroundStyle(.secondary)
                    TextField("Enter domain or URL (e.g. apple.com)", text: $vm.query)
                        .textFieldStyle(.plain)
                        .onSubmit { vm.inspect() }
                    if !vm.query.isEmpty {
                        Button {
                            vm.query = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.borderless)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(Color.primary.opacity(0.06))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.accentColor.opacity(0.45), lineWidth: 1))
                .cornerRadius(8)

                Button {
                    if let clip = NSPasteboard.general.string(forType: .string) {
                        vm.inspect(clip)
                    }
                } label: {
                    Label("Paste & Inspect", systemImage: "doc.on.clipboard")
                }
                .controlSize(.regular)

                Button {
                    vm.inspect()
                } label: {
                    Label("Inspect", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.borderedProminent)
                .disabled(vm.isLoading || vm.query.trimmingCharacters(in: .whitespaces).isEmpty)
            }

            HStack(spacing: 6) {
                Text("Quick Examples:")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                ForEach(quickExamples, id: \.self) { ex in
                    Button(ex) {
                        vm.inspect(ex)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
            }
        }
        .padding(16)
    }

    // MARK: - Chain Cards

    private func chainSelector(_ res: CertInspectionResult) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Certificate Chain (\(res.certificates.count) certificates):")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("Select the «Chain PEMs» tab to view all chain codes")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            ScrollView(.horizontal, showsIndicators: true) {
                HStack(spacing: 6) {
                    ForEach(res.certificates) { c in
                        let shortRole = c.index == 0 ? "Leaf" : (c.role.contains("Root") ? "Root CA" : "Intermediate")
                        Button {
                            vm.selectedIndex = c.index
                        } label: {
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(c.isExpired ? Color.red : (c.index == 0 ? Color.orange : Color.green))
                                    .frame(width: 7, height: 7)
                                VStack(alignment: .leading, spacing: 0) {
                                    Text(shortRole)
                                        .font(.system(size: 10))
                                        .foregroundStyle(.secondary)
                                    Text(c.commonName)
                                        .font(.caption.weight(.semibold))
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                            }
                            .frame(maxWidth: 175, alignment: .leading)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(vm.selectedIndex == c.index ? Color.accentColor.opacity(0.18) : Color.primary.opacity(0.06))
                            .overlay(
                                RoundedRectangle(cornerRadius: 7)
                                    .stroke(vm.selectedIndex == c.index ? Color.accentColor : Color.primary.opacity(0.15), lineWidth: vm.selectedIndex == c.index ? 1.5 : 1)
                            )
                            .cornerRadius(7)
                        }
                        .buttonStyle(.plain)
                        .help("\(c.role): \(c.commonName)")

                        if c.index < res.certificates.count - 1 {
                            Image(systemName: "arrow.right")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(.bottom, 4)
            }
        }
    }

    // MARK: - Hero Card

    private func heroCard(_ cert: ParsedCertificate) -> some View {
        HStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(Color.accentColor.opacity(0.20))
                    .frame(width: 48, height: 48)
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 22))
                    .foregroundStyle(Color.accentColor)
            }
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(cert.commonName)
                        .font(.title3.weight(.bold))
                        .lineLimit(1)
                    Text(cert.role)
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Color.primary.opacity(0.10))
                        .clipShape(Capsule())
                }
                Text("Issuer: \(cert.issuerCN)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 6) {
                HStack(spacing: 5) {
                    Image(systemName: cert.isExpired ? "xmark.circle.fill" : "checkmark.seal.fill")
                    Text(cert.statusLabel)
                }
                .font(.caption.weight(.semibold))
                .foregroundStyle(cert.isExpired ? .red : .green)
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background((cert.isExpired ? Color.red : Color.green).opacity(0.16))
                .clipShape(Capsule())

                HStack(spacing: 6) {
                    Button {
                        copyText(cert.pem)
                    } label: {
                        Label("Copy PEM", systemImage: "doc.on.doc")
                    }
                    .controlSize(.small)

                    Button {
                        savePEM(cert.pem, suggestedName: "\(cert.commonName).pem")
                    } label: {
                        Label("Save File…", systemImage: "square.and.arrow.down")
                    }
                    .controlSize(.small)
                }
            }
        }
        .padding(14)
        .background(Color.primary.opacity(0.06))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.primary.opacity(0.12), lineWidth: 1))
        .cornerRadius(12)
    }

    // MARK: - Tabs

    private func tabBar(_ cert: ParsedCertificate, chainCount: Int) -> some View {
        ScrollView(.horizontal, showsIndicators: true) {
            HStack(spacing: 6) {
                ForEach(CertTab.allCases) { tab in
                    let label: String = {
                        switch tab {
                        case .sans: return "SANs (\(cert.sans.count))"
                        case .chain: return "Chain PEMs (\(chainCount))"
                        default: return tab.rawValue
                        }
                    }()
                    Button {
                        vm.selectedTab = tab
                    } label: {
                        Label(label, systemImage: tab.icon)
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(vm.selectedTab == tab ? Color.accentColor : Color.primary.opacity(0.08))
                            .foregroundStyle(vm.selectedTab == tab ? Color.white : Color.primary)
                            .cornerRadius(7)
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    @ViewBuilder
    private func tabContent(_ cert: ParsedCertificate, result: CertInspectionResult) -> some View {
        switch vm.selectedTab {
        case .overview:
            let ocsp = vm.ocspStatusOverride ?? (result.trustReport.ocspStatus, result.trustReport.ocspIsWarning, result.trustReport.ocspIsRevoked)
            sectionCard(title: "Chain Trust & OCSP Revocation", icon: "checkmark.shield.fill") {
                HStack {
                    Text("Chain Trust Status")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(width: 150, alignment: .leading)
                    Image(systemName: result.trustReport.isTrusted ? "checkmark.circle.fill" : "xmark.circle.fill")
                        .foregroundStyle(result.trustReport.isTrusted ? .green : .red)
                    Text(result.trustReport.summary)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(result.trustReport.isTrusted ? .green : .red)
                    Spacer()
                }
                Divider()
                HStack {
                    Text("Live Revocation (OCSP)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(width: 150, alignment: .leading)
                    Image(systemName: ocsp.2 ? "xmark.octagon.fill" : (ocsp.1 ? "exclamationmark.triangle.fill" : "checkmark.circle.fill"))
                        .foregroundStyle(ocsp.2 ? .red : (ocsp.1 ? .orange : .green))
                    Text(ocsp.0)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(ocsp.2 ? .red : (ocsp.1 ? .orange : .green))
                    Spacer()
                    Button {
                        vm.refreshOCSP()
                    } label: {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }
                    .controlSize(.mini)
                }
            }

            sectionCard(title: "Validity Period", icon: "calendar") {
                copyRow("Expiry Status", cert.statusLabel)
                Divider()
                copyRow("Not Valid Before", cert.notBefore)
                Divider()
                copyRow("Not Valid After", cert.notAfter)
            }

            sectionCard(title: "General Information", icon: "doc.text.magnifyingglass") {
                copyRow("Common Name (CN)", cert.commonName)
                Divider()
                copyRow("Serial Number", cert.serialNumber, mono: true)
                Divider()
                copyRow("Version", cert.version)
                Divider()
                copyRow("Signature Algorithm", cert.signatureAlgorithm)
                Divider()
                copyRow("Public Key", cert.publicKeyDesc)
            }

        case .subject:
            sectionCard(title: "Subject Fields", icon: "person.circle") {
                if cert.subjectFields.isEmpty {
                    Text("No subject fields").font(.caption).foregroundStyle(.secondary)
                } else {
                    ForEach(cert.subjectFields) { kv in
                        copyRow(kv.key, kv.value)
                    }
                }
            }

        case .issuer:
            sectionCard(title: "Issuer Fields", icon: "building.2") {
                if cert.issuerFields.isEmpty {
                    Text("No issuer fields").font(.caption).foregroundStyle(.secondary)
                } else {
                    ForEach(cert.issuerFields) { kv in
                        copyRow(kv.key, kv.value)
                    }
                }
            }

        case .sans:
            sectionCard(title: "Subject Alternative Names (\(cert.sans.count))", icon: "globe") {
                if cert.sans.isEmpty {
                    Text("No SAN entries found for this certificate.").font(.caption).foregroundStyle(.secondary)
                } else {
                    ForEach(cert.sans, id: \.self) { san in
                        copyRow("SAN", san, mono: true)
                    }
                }
            }

        case .keys:
            sectionCard(title: "Keys & Fingerprints", icon: "key.fill") {
                copyRow("Public Key", cert.publicKeyDesc)
                Divider()
                copyRow("SHA-256 Fingerprint", cert.sha256Fingerprint, mono: true)
                Divider()
                copyRow("SHA-1 Fingerprint", cert.sha1Fingerprint, mono: true)
                Divider()
                copyRow("SPKI SHA-256 (Base64)", cert.spkiSHA256Base64, mono: true)
                Divider()
                copyRow("SPKI SHA-256 (Hex)", cert.spkiSHA256Hex, mono: true)
            }

        case .pinning:
            let pin = "sha256/\(cert.spkiSHA256Base64)"
            sectionCard(title: "SSL Pinning Snippets", icon: "lock.rectangle.fill") {
                copyRow("SPKI Pin", pin, mono: true)
                Divider()
                codeSnippet("OkHttp (Kotlin / Android)", """
CertificatePinner.Builder()
    .add("\(result.host)", "\(pin)")
    .build()
""")
                codeSnippet("curl (--pinnedpubkey)", "curl --pinnedpubkey \"sha256//\(cert.spkiSHA256Base64)\" https://\(result.host)")
                codeSnippet("TrustKit / Info.plist (iOS / macOS)", """
<key>\(result.host)</key>
<dict>
  <key>TSKPublicKeyHashes</key>
  <array><string>\(cert.spkiSHA256Base64)</string></array>
</dict>
""")
            }

        case .pem:
            sectionCard(title: "Certificate PEM", icon: "doc.text") {
                HStack {
                    Spacer()
                    Button("Copy PEM") { copyText(cert.pem) }.controlSize(.small)
                    Button("Save File…") { savePEM(cert.pem, suggestedName: "\(cert.commonName).pem") }.controlSize(.small)
                }
                pemBox(cert.pem)
            }

        case .chain:
            sectionCard(title: "Full Chain PEMs (\(result.certificates.count))", icon: "link") {
                HStack {
                    Spacer()
                    Button("Copy All PEMs") { copyText(result.chainPEM) }.controlSize(.small)
                    Button("Save Chain…") { savePEM(result.chainPEM, suggestedName: "\(result.host)-chain.pem") }.controlSize(.small)
                }
                pemBox(result.chainPEM)
            }
        }
    }

    // MARK: - Helpers

    private func sectionCard<Content: View>(title: String, icon: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(title, systemImage: icon)
                .font(.subheadline.weight(.semibold))
            VStack(alignment: .leading, spacing: 7) {
                content()
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.primary.opacity(0.05))
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.primary.opacity(0.10), lineWidth: 1))
            .cornerRadius(10)
        }
    }

    private func copyRow(_ label: String, _ value: String, mono: Bool = false) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 150, alignment: .leading)
            Text(value)
                .font(mono ? .system(size: 11, design: .monospaced) : .caption.weight(.medium))
                .textSelection(.enabled)
            Spacer()
            Button {
                copyText(value)
            } label: {
                Image(systemName: "doc.on.doc")
                    .font(.caption2)
            }
            .buttonStyle(.borderless)
            .help("Copy")
        }
    }

    private func codeSnippet(_ title: String, _ code: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title)
                    .font(.caption.weight(.semibold))
                Spacer()
                Button("Copy") { copyText(code) }
                    .controlSize(.mini)
            }
            Text(code)
                .font(.system(size: 11, design: .monospaced))
                .textSelection(.enabled)
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.black.opacity(0.20))
                .cornerRadius(6)
        }
    }

    private func pemBox(_ text: String) -> some View {
        ScrollView {
            Text(text)
                .font(.system(size: 11, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
        }
        .frame(height: 290)
        .background(Color.black.opacity(0.20))
        .cornerRadius(8)
    }

    private func copyText(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    private func savePEM(_ content: String, suggestedName: String) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedName
        panel.allowedContentTypes = [.init(filenameExtension: "pem") ?? .plainText]
        if panel.runModal() == .OK, let url = panel.url {
            try? content.write(to: url, atomically: true, encoding: .utf8)
        }
    }
}
