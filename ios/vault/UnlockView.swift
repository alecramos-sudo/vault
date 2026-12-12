// Passphrase unlock plus the locked-state setup. A fresh phone has no vault to unlock,
// so creating one and pairing with an existing vault are reachable from here. For a
// Secure-Enclave-protected vault, AppState asks for Face ID before the passphrase check.

import SwiftUI

struct UnlockView: View {
	@Environment(AppState.self) private var state
	@Environment(\.scenePhase) private var scenePhase
	@State private var passphrase = ""
	@State private var sheet: Sheet?
	@FocusState private var passphraseFocused: Bool

	private enum Sheet: String, Identifiable {
		case create, enroll, settings
		var id: String { rawValue }
	}

	private var busy: Bool { state.phase == .unlocking }

	var body: some View {
		NavigationStack {
			Form {
				Section {
					VStack(spacing: 12) {
						Image(systemName: "lock.shield")
							.font(.system(size: 56))
							.foregroundStyle(.tint)
						Text("Unlock your vault")
							.font(.title2.bold())
					}
					.frame(maxWidth: .infinity)
					.padding(.vertical, 8)
				}
				.listRowBackground(Color.clear)

				if state.vaults.isEmpty {
					emptyDevice
				} else {
					unlockSection
				}
			}
			.navigationTitle("Vault")
			.navigationBarTitleDisplayMode(.inline)
			.toolbar {
				ToolbarItem(placement: .topBarTrailing) {
					Menu {
						Button("Create a new vault…", systemImage: "plus") { sheet = .create }
						Button("Set up this device for an existing vault…", systemImage: "qrcode.viewfinder") {
							sheet = .enroll
						}
						Divider()
						Button("Settings…", systemImage: "gearshape") { sheet = .settings }
					} label: {
						Label("Set up", systemImage: "ellipsis.circle")
					}
				}
			}
			.task(id: state.selectedVault) { autoFaceID() }
			.onChange(of: scenePhase) { _, phase in
				if phase == .active { autoFaceID() }
			}
			.sheet(item: $sheet) { which in
				switch which {
				case .create: CreateVaultView()
				case .enroll: EnrollmentView(role: .newDevice)
				case .settings: SettingsView()
				}
			}
		}
	}

	private var unlockSection: some View {
		Group {
			if state.faceIDEnabled {
				Section {
					Button {
						Task { await state.unlockWithFaceID() }
					} label: {
						Label("Unlock with \(Biometry.name)", systemImage: "faceid")
							.frame(maxWidth: .infinity)
					}
					.disabled(busy)
				}
			}
			Section {
				if state.vaults.count > 1 {
					Picker("Vault", selection: vaultBinding) {
						ForEach(state.vaults, id: \.self) { Text($0).tag($0) }
					}
				} else {
					LabeledContent("Vault", value: state.selectedVault ?? state.vaults[0])
				}
				SecureField("Passphrase", text: $passphrase)
					.focused($passphraseFocused)
					.submitLabel(.go)
					.onSubmit(unlock)
					.disabled(busy)
					.privacySensitive()
			} footer: {
				if let error = state.errorMessage {
					Text(error).foregroundStyle(.red)
				}
			}

			Section {
				Button(action: unlock) {
					HStack {
						Spacer()
						if busy {
							ProgressView()
						} else {
							Text("Unlock").bold()
						}
						Spacer()
					}
				}
				.disabled(passphrase.isEmpty || busy)
			}
		}
	}

	private var emptyDevice: some View {
		Section {
			Button("Create a new vault…", systemImage: "plus") { sheet = .create }
			Button("Set up this device for an existing vault…", systemImage: "qrcode.viewfinder") { sheet = .enroll }
		} footer: {
			VStack(alignment: .leading, spacing: 8) {
				Text("No vaults on this device yet — create one or set it up as a new device.")
				if let error = state.errorMessage {
					Text(error).foregroundStyle(.red)
				}
			}
		}
	}

	private var vaultBinding: Binding<String> {
		Binding(
			get: { state.selectedVault ?? state.vaults.first ?? "" },
			set: { state.select(vault: $0) }
		)
	}

	private func autoFaceID() {
		guard scenePhase == .active, sheet == nil, state.consumeFaceIDAutoAttempt() else { return }
		Task { await state.unlockWithFaceID() }
	}

	private func unlock() {
		guard !passphrase.isEmpty, !busy else { return }
		let candidate = passphrase
		passphrase = ""
		passphraseFocused = false
		Task { await state.unlock(passphrase: candidate) }
	}
}
