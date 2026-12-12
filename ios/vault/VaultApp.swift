// Vault for iPhone: a SwiftUI shell over the linked Swift engine, like the Mac app.
// Create or unlock a vault, browse, search and edit items, copy secrets and one-time
// codes, sync, and pair this phone with an existing vault by QR. No crypto lives here.

import SwiftUI
import UIKit

@main
struct VaultApp: App {
	@State private var state: AppState

	init() {
		ProtectedStorage.prepare()
		_state = State(initialValue: AppState())
	}

	var body: some Scene {
		WindowGroup {
			RootView()
				.environment(state)
				.task {
					#if DEBUG
						await DemoSeed.runIfRequested()
					#endif
					await state.loadVaults()
				}
				.background(ActivityTracker { state.noteActivity() })
		}
	}
}

// Any phase but .active (app switcher, Face ID sheet) covers the UI. Locking keys off
// UIKit's background notification: scenePhase changes can coalesce across a quick
// background-and-return and skip .background.
struct RootView: View {
	@Environment(AppState.self) private var state
	private var offerBinding: Binding<Bool> {
		Binding(get: { state.offerFaceID }, set: { if !$0 { state.offerFaceID = false } })
	}
	@Environment(\.scenePhase) private var scenePhase

	var body: some View {
		Group {
			switch state.phase {
			case .locked, .unlocking:
				UnlockView()
			case .unlocked:
				ItemListView()
			}
		}
		.overlay {
			if scenePhase != .active { PrivacyCover() }
		}
		.alert("Unlock with \(Biometry.name) next time?", isPresented: offerBinding) {
			Button("Turn On") { state.setFaceIDUnlock(true) }
			Button("Not Now", role: .cancel) { state.declineFaceIDOffer() }
		} message: {
			Text("This iPhone keeps the passphrase behind \(Biometry.name), so you won't need to type it. You can change this in Settings.")
		}
		.onReceive(NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification)) { _ in
			state.lock()
		}
	}
}
