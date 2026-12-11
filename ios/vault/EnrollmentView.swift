import SwiftUI

// Device enrollment (spec §9), the same token handshake as the Mac app:
//   • New device (this phone): `auth` → show Token A as a QR for the Mac to scan →
//     scan or paste Token B → `device-confirm` → compare the SAS → open the vault.
//   • Authorize a device: scan or paste its Token A → `device-add` → show Token B
//     and the SAS.
struct EnrollmentView: View {
	enum Role {
		case newDevice, authorize
		var title: String { self == .newDevice ? "This is a new device" : "Authorize a new device" }
	}

	@Environment(\.dismiss) private var dismiss
	let role: Role

	var body: some View {
		NavigationStack {
			Group {
				switch role {
				case .newDevice: NewDeviceFlow()
				case .authorize: AuthorizeFlow()
				}
			}
			.navigationTitle(role.title)
			.navigationBarTitleDisplayMode(.inline)
			.toolbar {
				ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } }
			}
		}
	}
}

private struct NewDeviceFlow: View {
	@Environment(AppState.self) private var state
	@Environment(\.dismiss) private var dismiss

	@State private var vaultName = ""
	@State private var passphrase = ""
	@State private var confirm = ""
	@State private var useKeychain = true
	@State private var tokenA: String?
	@State private var scanningTokenB = false
	@State private var sas: String?
	@State private var working = false

	var body: some View {
		Form {
			if let sas {
				SASSection(title: "Enrolled — verify this code matches the other device:", sas: sas)
				Section {
					Button("Open vault") {
						Task {
							await state.completeEnrollment()
							dismiss()
						}
					}
					.bold()
				}
			} else if scanningTokenB {
				ScanOrPaste(prompt: "Scan or paste Token B from the authorizing device") { value in
					guard !working else { return }
					working = true
					Task {
						sas = await state.confirmDevice(tokenB: value, useKeychain: useKeychain)
						working = false
						if sas != nil { scanningTokenB = false }
					}
				}
				if working { Section { ProgressView("Building this device's replica…") } }
			} else if let tokenA {
				Section {
					TokenQRView(token: tokenA)
				} header: {
					Text("Show this to an enrolled device (Token A)")
				} footer: {
					Text("On the Mac, unlock Vault, open the ⋯ menu, choose Authorize a new device…, then scan this code.")
				}
				Section {
					Button("I've shown it — scan Token B") { scanningTokenB = true }.bold()
				}
			} else {
				setupForm
			}
			if let error = state.errorMessage {
				Section { Text(error).foregroundStyle(.red) }
			}
		}
		.onAppear { state.clearError() }
	}

	@ViewBuilder
	private var setupForm: some View {
		Section {
			TextField("Local vault name (default: personal)", text: $vaultName)
				.textInputAutocapitalization(.never)
				.autocorrectionDisabled()
		} header: {
			Text("Set up this new device")
		}
		Section {
			SecureField("New passphrase for this device", text: $passphrase)
			SecureField("Confirm passphrase", text: $confirm)
		} footer: {
			if !confirm.isEmpty && passphrase != confirm {
				Text("Passphrases don't match").foregroundStyle(.red)
			} else {
				Text("Each device has its own passphrase; it never leaves this phone.")
			}
		}
		Section {
			Toggle("Protect with \(Biometry.name) / keychain", isOn: $useKeychain)
		}
		Section {
			Button {
				let candidate = passphrase
				let name = vaultName.trimmingCharacters(in: .whitespacesAndNewlines)
				working = true
				Task {
					tokenA = await state.startNewDeviceEnrollment(vault: name.isEmpty ? nil : name, passphrase: candidate)
					working = false
				}
			} label: {
				if working { ProgressView() } else { Text("Generate Token A").bold() }
			}
			.disabled(passphrase.isEmpty || passphrase != confirm || working)
		}
	}
}

private struct AuthorizeFlow: View {
	@Environment(AppState.self) private var state
	@State private var result: (sas: String, tokenB: String)?
	@State private var working = false

	var body: some View {
		Form {
			if let result {
				SASSection(title: "Verify this code matches the new device:", sas: result.sas)
				Section("Then have it scan Token B:") {
					TokenQRView(token: result.tokenB)
				}
			} else {
				ScanOrPaste(prompt: "Scan or paste the new device's Token A") { value in
					guard !working else { return }
					working = true
					Task {
						result = await state.authorizeDevice(tokenA: value)
						working = false
					}
				}
				if !state.relay.isConfigured {
					Section {
						Label("No relay configured — Token B won't carry sync coordinates.", systemImage: "exclamationmark.triangle")
							.foregroundStyle(.secondary)
					}
				}
			}
			if let error = state.errorMessage {
				Section { Text(error).foregroundStyle(.red) }
			}
		}
		.onAppear { state.clearError() }
	}
}

private struct SASSection: View {
	let title: String
	let sas: String

	var body: some View {
		Section {
			Text(sas)
				.font(.system(.largeTitle, design: .monospaced).bold())
				.frame(maxWidth: .infinity)
				.padding(.vertical, 8)
				.textSelection(.enabled)
		} header: {
			Label(title, systemImage: "checkmark.seal")
				.textCase(nil)
		} footer: {
			Text("If the codes differ, stop: someone may have swapped a token.")
		}
	}
}
