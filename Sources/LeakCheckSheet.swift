import SwiftUI

@MainActor
final class LeakCheckViewModel: ObservableObject {
    @Published var running = false
    @Published var identity: IPIdentityInfo?
    @Published var stunResult: STUNProbeResult?
    @Published var dnsResult: DNSLeakCheckResult?

    @Published var lookupQuery = ""
    @Published var lookingUp = false
    @Published var lookupResult: WhoisLookupInfo?
    @Published var showRawWhois = false

    func runFullCheck() async {
        running = true
        async let ipTask = LeakCheckProbes.fetchPublicIdentity()
        async let dnsTask = LeakCheckProbes.runDNSLeakTest()
        let stun = await Task.detached(priority: .userInitiated) {
            LeakCheckProbes.stunProbe()
        }.value
        identity = await ipTask
        stunResult = stun
        dnsResult = await dnsTask
        running = false
    }

    func runLookup() async {
        let q = lookupQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return }
        lookingUp = true
        lookupResult = await LeakCheckProbes.whoisLookup(query: q)
        lookingUp = false
    }
}

struct LeakCheckSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var vm: LeakCheckViewModel

    init(vm: LeakCheckViewModel) {
        self.vm = vm
    }

    var body: some View {
        VStack(spacing: 0) {
            // Header
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Leak Check & Lookup")
                        .font(.title2.weight(.bold))
                    Text("Test IPv4/IPv6, STUN (WebRTC UDP), and DNS leaks, plus WHOIS / ASN lookup")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    Task { await vm.runFullCheck() }
                } label: {
                    if vm.running {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("Run Full Check", systemImage: "play.fill")
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(vm.running)
            }
            .padding(20)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if vm.identity != nil || vm.stunResult != nil || vm.dnsResult != nil {
                        verdictBanner
                    }

                    ipIdentityCard
                    stunCard
                    dnsLeakCard
                    whoisCard
                }
                .padding(20)
            }

            Divider()

            HStack {
                Spacer()
                Button("Close") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
        }
        .frame(width: 760, height: 610)
    }

    private var issues: [String] {
        var list: [String] = []
        if let v6 = vm.identity?.ipv6, !v6.isEmpty {
            list.append("IPv6 is publicly reachable (check for IPv6 leak if your VPN is IPv4-only).")
        }
        if let id = vm.identity, let mapped = vm.stunResult?.mappedIP, mapped != id.ip {
            list.append("STUN UDP IP (\(mapped)) differs from HTTP IPv4 (\(id.ip)).")
        }
        return list
    }

    private var verdictBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: issues.isEmpty ? "checkmark.shield.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(issues.isEmpty ? .green : .orange)
            Text(issues.isEmpty ? "Looks good: No IPv4 / STUN UDP mismatch detected." : issues.joined(separator: " • "))
                .font(.caption.weight(.medium))
            Spacer()
        }
        .padding(12)
        .background((issues.isEmpty ? Color.green : Color.orange).opacity(0.12))
        .cornerRadius(10)
    }

    private func badge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(color.opacity(0.15))
            .clipShape(Capsule())
    }

    private var ipIdentityCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label("IPv4 & IPv6 Identity", systemImage: "globe")
                        .font(.headline)
                    Spacer()
                    if vm.running {
                        badge("Checking…", color: .blue)
                    } else if let id = vm.identity {
                        badge(id.countryCode.isEmpty ? "OK" : id.countryCode.uppercased(), color: id.ipv6.isEmpty ? .green : .orange)
                    } else {
                        badge("Not run", color: .secondary)
                    }
                }
                if let id = vm.identity {
                    VStack(alignment: .leading, spacing: 4) {
                        infoRow("Public IPv4", "\(id.flag) \(id.ip)")
                        infoRow("Location", id.locationText)
                        infoRow("ASN / ISP", id.asnOrgText)
                        infoRow("Timezone", id.timezone.isEmpty ? "—" : id.timezone)
                        infoRow("PTR (Reverse DNS)", id.ptr.isEmpty ? "—" : id.ptr)
                        infoRow("Public IPv6", id.ipv6.isEmpty ? "Not available" : id.ipv6)
                    }
                } else {
                    Text("Click Run Full Check to inspect your public IPv4, IPv6, Reverse DNS (PTR), location, and ASN.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
    }

    private var stunCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label("WebRTC / STUN UDP Leak Test", systemImage: "wave.3.right.circle")
                        .font(.headline)
                    Spacer()
                    if vm.running {
                        badge("Checking…", color: .blue)
                    } else if let s = vm.stunResult {
                        if s.error != nil {
                            badge("Blocked / Error", color: .orange)
                        } else if let id = vm.identity, s.mappedIP != id.ip {
                            badge("Mismatch", color: .red)
                        } else {
                            badge("No Leak", color: .green)
                        }
                    } else {
                        badge("Not run", color: .secondary)
                    }
                }
                if let s = vm.stunResult {
                    if let err = s.error {
                        Text("Server: \(s.server) — \(err)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        infoRow("Server", s.server)
                        infoRow("Mapped UDP IP", "\(s.mappedIP ?? "—"):\(s.mappedPort ?? 0)")
                        infoRow("Latency", s.latencyMs.map { String(format: "%.0f ms", $0) } ?? "—")
                    }
                } else {
                    Text("Sends a native RFC 5389 STUN Binding Request over UDP (the same mechanism WebRTC uses) to verify whether UDP traffic leaks your real IP outside the VPN.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
    }

    private var dnsLeakCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label("DNS Leak Test", systemImage: "exclamationmark.triangle")
                        .font(.headline)
                    Spacer()
                    if vm.running {
                        badge("Checking…", color: .blue)
                    } else if let d = vm.dnsResult {
                        if d.error != nil {
                            badge("Error", color: .red)
                        } else {
                            badge("\(d.servers.count) resolver(s)", color: d.servers.isEmpty ? .secondary : .green)
                        }
                    } else {
                        badge("Not run", color: .secondary)
                    }
                }
                if let d = vm.dnsResult {
                    if let err = d.error {
                        Text(err).font(.caption).foregroundStyle(.red)
                    } else {
                        ForEach(d.servers) { srv in
                            Text("• \(srv.ip) — \(srv.countryName.isEmpty ? srv.country : srv.countryName) (\(srv.asn))")
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                        }
                        if !d.conclusion.isEmpty {
                            Text(d.conclusion)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.top, 2)
                        }
                    }
                } else {
                    Text("Resolves unique test hostnames via bash.ws to see which DNS resolvers actually handle your queries.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
    }

    private var whoisCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                Label("IP / Domain Lookup & WHOIS", systemImage: "magnifyingglass.circle")
                    .font(.headline)
                Text("Inspect geolocation, ASN, Reverse DNS (PTR), and WHOIS ownership for any IP address or domain.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack {
                    TextField("IP or domain (e.g. 1.1.1.1 or example.com)", text: $vm.lookupQuery)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit {
                            Task { await vm.runLookup() }
                        }
                    Button {
                        Task { await vm.runLookup() }
                    } label: {
                        if vm.lookingUp {
                            ProgressView().controlSize(.small)
                        } else {
                            Label("Lookup", systemImage: "magnifyingglass")
                        }
                    }
                    .disabled(vm.lookingUp || vm.lookupQuery.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                if let res = vm.lookupResult {
                    Divider()
                    if !res.resolvedIPs.isEmpty {
                        infoRow("Resolved IPs", res.resolvedIPs.joined(separator: ", "))
                    }
                    if !res.ptr.isEmpty {
                        infoRow("PTR", res.ptr)
                    }
                    if let id = res.identity {
                        infoRow("Location", "\(id.flag) \(id.locationText)")
                        infoRow("ASN / ISP", id.asnOrgText)
                    }
                    if !res.whoisSummary.isEmpty {
                        Text("WHOIS Summary")
                            .font(.caption.weight(.semibold))
                            .padding(.top, 4)
                        ForEach(res.whoisSummary, id: \.self) { line in
                            Text("• \(line)")
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                        }
                    }
                    Toggle("Show raw WHOIS", isOn: $vm.showRawWhois)
                        .font(.caption)
                        .padding(.top, 4)
                    if vm.showRawWhois {
                        ScrollView {
                            Text(res.rawWhois)
                                .font(.system(size: 11, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .textSelection(.enabled)
                        }
                        .frame(height: 140)
                        .padding(8)
                        .background(Color.black.opacity(0.18))
                        .cornerRadius(6)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
    }

    private func infoRow(_ key: String, _ value: String) -> some View {
        HStack(alignment: .top) {
            Text(key)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 130, alignment: .leading)
            Text(value)
                .font(.caption.monospaced())
                .textSelection(.enabled)
            Spacer()
        }
    }
}
