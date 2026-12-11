// Vault creation and relay settings, reachable while locked.

import SwiftUI

// A new personal vault (a team-of-one, spec §1) under a local name.
struct CreateVaultView: View {
	@Environment(AppState.self) private var state
	@Environment(\.dismiss) private var dismiss

	@State private var name = "personal"
	@State private var passphrase = ""
	@State private var confirm = ""
	@State private var useKeychain = true
	@State private var creating = false

	private var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
	private var canCreate: Bool { !trimmedName.isEmpty && !passphrase.isEmpty && passphrase == confirm && !creating }

	var body: some View {
		NavigationStack {
			Form {
				Section {
					TextField("Local vault name", text: $name)
						.textInputAutocapitalization(.never)
						.autocorrectionDisabled()
				}
				Section {
					SecureField("Passphrase", text: $passphrase)
					SecureField("Confirm passphrase", text: $confirm)
				} footer: {
					if !confirm.isEmpty && passphrase != confirm {
						Text("Passphrases don't match").foregroundStyle(.red)
					}
				}
				Section {
					Toggle("Protect with \(Biometry.name) / keychain", isOn: $useKeychain)
				} footer: {
					Text("\(Biometry.name) adds a hardware second factor so a stolen phone's storage can't be brute-forced.")
				}
				if let error = state.errorMessage {
					Section { Text(error).foregroundStyle(.red) }
				}
			}
			.navigationTitle("Create a vault")
			.navigationBarTitleDisplayMode(.inline)
			.toolbar {
				ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
				ToolbarItem(placement: .confirmationAction) {
					Button("Create", action: create).disabled(!canCreate)
				}
			}
			.interactiveDismissDisabled(creating)
			.onAppear { state.clearError() }
		}
	}

	private func create() {
		creating = true
		let n = trimmedName, p = passphrase, k = useKeychain
		Task {
			await state.createVault(name: n, passphrase: p, useKeychain: k)
			creating = false
			if state.phase == .unlocked { dismiss() }
		}
	}
}

// The §8 relay coordinates used for sync and stamped into enrollment tokens.
struct RelaySettingsView: View {
	@Environment(\.dismiss) private var dismiss
	@Bindable var settings: RelaySettings

	var body: some View {
		NavigationStack {
			Form {
				Section {
					TextField("Relay URL (https://…)", text: $settings.url)
						.keyboardType(.URL)
						.textContentType(.URL)
						.textInputAutocapitalization(.never)
						.autocorrectionDisabled()
				} footer: {
					Text("The always-on hub used to sync (spec §8). The URL is not secret; the tokens gate reachability.")
				}
				Section("Optional credentials") {
					SecureField("App-layer relay token", text: $settings.token)
					TextField("Cloudflare Access client ID", text: $settings.accessId)
						.textInputAutocapitalization(.never)
						.autocorrectionDisabled()
					SecureField("Cloudflare Access client secret", text: $settings.accessSecret)
				}
			}
			.navigationTitle("Relay settings")
			.navigationBarTitleDisplayMode(.inline)
			.toolbar {
				ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
			}
		}
	}
}
