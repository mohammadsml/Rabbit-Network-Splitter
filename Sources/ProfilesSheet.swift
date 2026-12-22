import SwiftUI

struct ProfilesSheet: View {
    @ObservedObject var manager: NetworkManager

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            addProfileBar
            Divider()
            profileList
            Divider()
            footer
        }
        .frame(width: 520, height: 420)
        .background(Color(NSColor.windowBackgroundColor))
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("Profiles & Backup")
                    .font(.headline.weight(.semibold))
                Text("Keep separate rules & DNS sets for Home, Office, or Travel, and transfer them via JSON.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                manager.showProfilesSheet = false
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

    private var addProfileBar: some View {
        HStack(spacing: 8) {
            TextField("New profile name (e.g. Home or Office)", text: $manager.newProfileName)
                .textFieldStyle(.roundedBorder)
                .onSubmit { createProfile(copyCurrent: false) }

            Button("New Empty") {
                createProfile(copyCurrent: false)
            }
            .buttonStyle(.bordered)
            .disabled(manager.newProfileName.trimmingCharacters(in: .whitespaces).isEmpty)

            Button("Copy Current") {
                createProfile(copyCurrent: true)
            }
            .buttonStyle(.borderedProminent)
            .tint(RabbitTheme.accent)
            .disabled(manager.newProfileName.trimmingCharacters(in: .whitespaces).isEmpty)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }

    private var profileList: some View {
        ScrollView {
            LazyVStack(spacing: 6) {
                ForEach(manager.profiles) { profile in
                    let isActive = (profile.id == manager.activeProfileID)
                    HStack(spacing: 10) {
                        Button {
                            manager.switchProfile(to: profile.id)
                        } label: {
                            Image(systemName: isActive ? "checkmark.circle.fill" : "circle")
                                .font(.title3)
                                .foregroundStyle(isActive ? Color.green : .secondary)
                        }
                        .buttonStyle(.plain)
                        .help(isActive ? "Active profile" : "Switch to this profile")

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(profile.name)
                                    .font(.callout.weight(isActive ? .semibold : .regular))
                                if isActive {
                                    Text("Active")
                                        .font(.caption2.weight(.medium))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1)
                                        .background(Color.green.opacity(0.14))
                                        .foregroundStyle(.green)
                                        .clipShape(Capsule())
                                }
                            }
                            Text("\(profile.rules.count) rule(s) • \(profile.dnsServers.count) DNS server(s)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }

                        Spacer()

                        if !isActive {
                            Button("Switch") {
                                manager.switchProfile(to: profile.id)
                            }
                            .controlSize(.small)
                        }

                        Button {
                            manager.duplicateProfile(id: profile.id)
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help("Duplicate profile")

                        Button(role: .destructive) {
                            manager.deleteProfile(id: profile.id)
                        } label: {
                            Image(systemName: "trash")
                                .foregroundStyle(manager.profiles.count > 1 ? Color.secondary : Color.secondary.opacity(0.3))
                        }
                        .buttonStyle(.plain)
                        .disabled(manager.profiles.count <= 1)
                        .help("Delete profile")
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    .background(isActive ? Color.green.opacity(0.06) : Color(NSColor.controlBackgroundColor))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(isActive ? Color.green.opacity(0.28) : Color.secondary.opacity(0.15), lineWidth: 1)
                    )
                }
            }
            .padding(16)
        }
    }

    private var footer: some View {
        HStack(spacing: 10) {
            Button {
                manager.exportBackup()
            } label: {
                Label("Export JSON…", systemImage: "square.and.arrow.up")
            }

            Button {
                manager.importBackup()
            } label: {
                Label("Import JSON…", systemImage: "square.and.arrow.down")
            }

            Spacer()

            Button("Done") {
                manager.showProfilesSheet = false
            }
            .keyboardShortcut(.defaultAction)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }

    private func createProfile(copyCurrent: Bool) {
        if manager.createProfile(name: manager.newProfileName, copyCurrent: copyCurrent) {
            manager.newProfileName = ""
        }
    }
}
