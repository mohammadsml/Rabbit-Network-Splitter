import SwiftUI

struct GeoIPSheet: View {
    @ObservedObject var manager: NetworkManager

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            presetsBar
            Divider()
            countryList
            Divider()
            footer
        }
        .frame(width: 650, height: 500)
        .background(Color(NSColor.windowBackgroundColor))
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("GeoIP Country Bypass")
                    .font(.headline.weight(.semibold))
                Text("Route all IPv4 ranges of selected countries (Iran, China, Russia, etc.) directly over Wi-Fi or LAN.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                manager.showGeoIPSheet = false
            } label: {
                Image(systemName: "xmark")
                    .font(.callout.weight(.medium))
                    .foregroundStyle(.secondary)
                    .frame(width: 26, height: 26)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
    }

    private var presetsBar: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("Quick add:")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)

                Spacer()

                Text("Default via:")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Picker("", selection: $manager.geoDefaultVia) {
                    ForEach(RouteInterfaceOption.allCases) { option in
                        Text(option.label).tag(option)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 104)
            }

            LazyVGrid(columns: [GridItem(.adaptive(minimum: 120), spacing: 6)], spacing: 6) {
                ForEach(GeoCountryPreset.popular) { preset in
                    let exists = manager.geoRules.contains(where: { $0.countryCode == preset.code })
                    Button {
                        manager.addGeoCountry(code: preset.code, routeVia: manager.geoDefaultVia)
                    } label: {
                        HStack(spacing: 5) {
                            Text(preset.flag)
                            Text(preset.name)
                                .font(.caption.weight(.medium))
                                .lineLimit(1)
                            Spacer()
                            if exists {
                                Image(systemName: "checkmark")
                                    .font(.caption2)
                                    .foregroundStyle(.green)
                            } else {
                                Image(systemName: "plus")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(exists || manager.geoBusyCode != nil)
                }
            }

            HStack(spacing: 8) {
                TextField("Custom 2-letter ISO code (e.g. fr, jp, nl, in)", text: $manager.customCountryCode)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.caption, design: .monospaced))
                    .frame(width: 260)
                    .onSubmit(addCustom)
                Button("Add Country") {
                    addCustom()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(manager.customCountryCode.trimmingCharacters(in: .whitespaces).count != 2 || manager.geoBusyCode != nil)

                Spacer()

                Text("Source: ipdeny.com aggregated IPv4 zones")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .background(Color.secondary.opacity(0.04))
    }

    private var countryList: some View {
        Group {
            if manager.geoRules.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "globe.europe.africa")
                        .font(.largeTitle)
                        .foregroundStyle(.tertiary)
                    Text("No country bypass rules yet")
                        .font(.headline)
                        .foregroundStyle(.secondary)
                    Text("Click Iran, China, or any country above to download its IPv4 CIDR ranges and route them outside VPN.")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 380)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(24)
            } else {
                ScrollView {
                    LazyVStack(spacing: 6) {
                        ForEach(manager.geoRules) { rule in
                            HStack(spacing: 10) {
                                Toggle("", isOn: Binding(
                                    get: { rule.isEnabled },
                                    set: { _ in manager.toggleGeoRule(id: rule.id) }
                                ))
                                .labelsHidden()
                                .toggleStyle(.checkbox)

                                Text(rule.flag)
                                    .font(.title3)

                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(rule.name)
                                            .font(.callout.weight(.medium))
                                        Text(rule.countryCode.uppercased())
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                    }
                                    if manager.geoBusyCode == rule.countryCode {
                                        HStack(spacing: 4) {
                                            ProgressView().controlSize(.mini)
                                            Text("Downloading CIDR list…")
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                        }
                                    } else {
                                        let countText = rule.cidrCount > 0 ? "\(rule.cidrCount) IPv4 CIDR ranges" : "Not downloaded yet"
                                        Text(countText)
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(rule.cidrCount > 0 ? Color.secondary : Color.orange)
                                    }
                                }

                                Spacer()

                                if rule.isActive {
                                    HStack(spacing: 4) {
                                        Circle().fill(Color.green).frame(width: 6, height: 6)
                                        Text("Applied")
                                            .font(.caption2.weight(.medium))
                                            .foregroundStyle(.green)
                                    }
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(Color.green.opacity(0.12))
                                    .clipShape(Capsule())
                                }

                                Picker("", selection: Binding(
                                    get: { rule.routeVia },
                                    set: { manager.setGeoRuleRouteVia(id: rule.id, option: $0) }
                                )) {
                                    ForEach(RouteInterfaceOption.allCases) { option in
                                        Text(option.label).tag(option)
                                    }
                                }
                                .pickerStyle(.segmented)
                                .frame(width: 98)

                                Button {
                                    manager.refreshGeoZone(id: rule.id)
                                } label: {
                                    Image(systemName: "arrow.clockwise")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .disabled(manager.geoBusyCode != nil)
                                .help("Re-download latest CIDR list")

                                Button(role: .destructive) {
                                    manager.deleteGeoRule(id: rule.id)
                                } label: {
                                    Image(systemName: "trash")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .help("Remove country from list")
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .background(Color(NSColor.controlBackgroundColor))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                            .overlay(
                                RoundedRectangle(cornerRadius: 8)
                                    .stroke(Color.secondary.opacity(0.16), lineWidth: 1)
                            )
                        }
                    }
                    .padding(16)
                }
            }
        }
    }

    private var footer: some View {
        let totalCIDRs = manager.geoRules.filter(\.isEnabled).reduce(0) { $0 + $1.cidrCount }
        return HStack(spacing: 10) {
            Text("\(totalCIDRs) CIDR range(s) enabled")
                .font(.caption)
                .foregroundStyle(.secondary)

            Spacer()

            Button(role: .destructive) {
                manager.removeAllGeoRoutes()
            } label: {
                Label("Remove Country Routes", systemImage: "trash")
            }
            .disabled(manager.isBusy || manager.geoRules.isEmpty)

            Button {
                manager.applyGeoRules()
            } label: {
                if manager.isBusy {
                    ProgressView().controlSize(.small)
                } else {
                    Label("Apply Country Routes", systemImage: "checkmark.shield.fill")
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(RabbitTheme.accent)
            .disabled(manager.isBusy || manager.geoRules.filter(\.isEnabled).isEmpty)

            Button("Done") {
                manager.showGeoIPSheet = false
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }

    private func addCustom() {
        let code = manager.customCountryCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !code.isEmpty else { return }
        manager.addGeoCountry(code: code, routeVia: manager.geoDefaultVia)
        manager.customCountryCode = ""
    }
}
