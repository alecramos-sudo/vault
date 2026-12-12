import SwiftUI

#if canImport(FeedbackKit)
	import FeedbackKit
#endif

public struct VaultFeedbackForm: View {
	private let topic: FeedbackTopic
	private let onFinish: () -> Void

	public init(topic: FeedbackTopic, onFinish: @escaping () -> Void) {
		self.topic = topic
		self.onFinish = onFinish
	}

	public var body: some View {
		NavigationStack {
			#if canImport(FeedbackKit)
				FeedbackForm(client: .vault, kind: FeedbackKind(topic), onFinish: onFinish)
			#else
				ContentUnavailableView(
					"Feedback isn't in this build", systemImage: "bubble.left",
					description: Text("Release builds include the feedback form."))
			#endif
		}
		.frame(width: 480, height: 560)
	}
}

#if canImport(FeedbackKit)
	extension FeedbackClient {
		// Issues land in this public repository. The form's optional email is printed in
		// the issue; feedback-kit has no switch to hide it yet.
		static let vault = FeedbackClient(
			endpoint: URL(string: "https://feedback-kit.peakperspective.workers.dev")!,
			app: "alecramos-sudo/vault")
	}

	extension FeedbackKind {
		init(_ topic: FeedbackTopic) {
			switch topic {
			case .bug: self = .bug
			case .feature: self = .feature
			case .feedback: self = .feedback
			}
		}
	}
#endif
