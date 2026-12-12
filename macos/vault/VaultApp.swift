// Vault.app entry point. A thin SwiftUI shell over the CLI:
// create/unlock vaults → browse/edit items → sync, plus the §9 device-enrollment
// and §5 people-sharing token handshakes (QR rendering + camera scanning) and
// in-app relay settings. No crypto lives here.

import AppKit
import SwiftUI
import VaultMacSupport

@main
struct VaultApp: App {
	@NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
	@StateObject private var state = AppState()

	var body: some Scene {
		MenuBarExtra("Vault", systemImage: "lock.shield") {
			RootView()
				.environmentObject(state)
				.environment(appDelegate.updater)
				.fixedSize()
				.task { await state.loadVaults() }
		}
		.menuBarExtraStyle(.window)

		WindowGroup("Feedback", id: FeedbackWindow.id, for: FeedbackTopic.self) { $topic in
			FeedbackWindow(topic: topic ?? .feedback)
		}
		.windowResizability(.contentSize)
	}
}

final class AppDelegate: NSObject, NSApplicationDelegate {
	// Debug builds are ad-hoc signed and can't install a signed update.
	#if DEBUG
		let updater = AppUpdater(enabled: false)
	#else
		let updater = AppUpdater(enabled: true)
	#endif

	func applicationDidFinishLaunching(_ notification: Notification) {
		updater.start()
	}
}

struct RootView: View {
	@EnvironmentObject private var state: AppState

	var body: some View {
		switch state.phase {
		case .locked, .unlocking:
			UnlockView()
		case .unlocked:
			VaultMainView()
		}
	}
}
