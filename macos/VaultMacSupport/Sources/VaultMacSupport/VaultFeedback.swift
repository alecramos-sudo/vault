public enum VaultFeedback {
	/// True only in builds that link FeedbackKit (release builds).
	public static var isAvailable: Bool {
		#if canImport(FeedbackKit)
			true
		#else
			false
		#endif
	}
}
