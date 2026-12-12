/// What the person wants to send. Mirrors FeedbackKit's kinds so the app compiles the
/// same with or without that package.
public enum FeedbackTopic: String, CaseIterable, Codable, Hashable, Identifiable, Sendable {
	case bug, feature, feedback

	public var id: String { rawValue }

	public var menuTitle: String {
		switch self {
		case .bug: "Report a Bug…"
		case .feature: "Suggest a Feature…"
		case .feedback: "Send Feedback…"
		}
	}
}
