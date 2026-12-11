// Update and feedback items shared by the locked "Set up…" menu and the unlocked
// "…" menu. A menu bar app has no app or Help menu, so these live in its own menus.
// Each group shows only in builds that have it: release builds link Sparkle with a
// configured feed, and FeedbackKit.

import AppKit
import SwiftUI
import VaultMacSupport

struct AppMenuItems: View {
	@Environment(AppUpdater.self) private var updater
	@Environment(\.openWindow) private var openWindow

	var body: some View {
		if updater.isAvailable {
			@Bindable var updater = updater
			Divider()
			Button("Check for Updates…") { updater.checkForUpdates() }
				.disabled(!updater.canCheckForUpdates)
			Toggle("Check for Updates Automatically", isOn: $updater.automaticallyChecksForUpdates)
		}
		if VaultFeedback.isAvailable {
			Divider()
			ForEach(FeedbackTopic.allCases) { topic in
				Button(topic.menuTitle) {
					openWindow(id: FeedbackWindow.id, value: topic)
					// An accessory app's new window doesn't take keys until the app is active.
					NSApp.activate()
				}
			}
		}
	}
}
