#if canImport(FeedbackKit)
	import FeedbackKit
#endif
import SwiftUI

struct SettingsView: View {
	@Environment(AppState.self) private var state
	@Environment(\.dismiss) private var dismiss
	@State private var showRelay = false
	#if canImport(FeedbackKit)
		@State private var feedbackKind: FeedbackKind?
	#endif

	private var version: String {
		let info = Bundle.main.infoDictionary
		let short = info?["CFBundleShortVersionString"] as? String ?? "?"
		let build = info?["CFBundleVersion"] as? String ?? "?"
		return "\(short) (\(build))"
	}

	var body: some View {
		NavigationStack {
			Form {
				Section {
					Toggle(
						"Unlock with \(Biometry.name)",
						isOn: Binding(get: { state.faceIDEnabled }, set: { state.setFaceIDUnlock($0) }))
					.disabled(!FaceIDUnlockStore.biometryAvailable || (state.phase != .unlocked && !state.faceIDEnabled))
				} footer: {
					if !FaceIDUnlockStore.biometryAvailable {
						Text("Set up \(Biometry.name) in iOS Settings to use it here.")
					} else if state.phase != .unlocked && !state.faceIDEnabled {
						Text("Unlock the vault with its passphrase first.")
					} else {
						Text("Keeps this iPhone's passphrase for \(state.currentVault) behind \(Biometry.name). Your passcode alone can't read it, and adding a new face turns it off.")
					}
				}
				Section {
					Button("Relay settings…", systemImage: "antenna.radiowaves.left.and.right") { showRelay = true }
				}
				#if canImport(FeedbackKit)
					Section("Feedback") {
						ForEach([FeedbackKind.bug, .feature, .feedback]) { kind in
							Button("\(kind.title)…") { feedbackKind = kind }
						}
					}
				#endif
				Section {
					LabeledContent("Version", value: version)
				}
			}
			.navigationTitle("Settings")
			.navigationBarTitleDisplayMode(.inline)
			.toolbar {
				ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
			}
			.sheet(isPresented: $showRelay) { RelaySettingsView(settings: state.relay) }
			#if canImport(FeedbackKit)
				.sheet(item: $feedbackKind) { FeedbackSheet(kind: $0) }
			#endif
		}
	}
}
