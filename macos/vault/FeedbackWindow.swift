import SwiftUI
import VaultMacSupport

// Its own window, not a sheet in the menu bar panel, so a draft survives the panel closing.
struct FeedbackWindow: View {
	static let id = "feedback"

	let topic: FeedbackTopic
	@Environment(\.dismissWindow) private var dismissWindow

	var body: some View {
		VaultFeedbackForm(topic: topic) {
			dismissWindow(id: Self.id, value: topic)
		}
	}
}
