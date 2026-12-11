#if canImport(FeedbackKit)
	import FeedbackKit
	import SwiftUI

	// FeedbackKit is a private package, so only release builds link it (ios/release.sh);
	// the public project builds without this file's contents.
	extension FeedbackClient {
		static let vault = FeedbackClient(
			endpoint: URL(string: "https://feedback-kit.peakperspective.workers.dev")!, app: "alecramos-sudo/vault")
	}

	// Feedback files an issue in a public repository, so this form has no email field and
	// warns against pasting secrets. It uses FeedbackClient.send rather than FeedbackKit's
	// form, which always offers an email field.
	struct FeedbackSheet: View {
		@Environment(\.dismiss) private var dismiss
		@State var kind: FeedbackKind

		@State private var title = ""
		@State private var message = ""
		@State private var includeDetails = true
		@State private var sending = false
		@State private var sentIssue: Int?
		@State private var error: String?

		private var trimmedMessage: String { message.trimmingCharacters(in: .whitespacesAndNewlines) }

		var body: some View {
			NavigationStack {
				Group {
					if let sentIssue {
						ContentUnavailableView(
							"Thanks — sent", systemImage: "checkmark.circle",
							description: Text("Filed as issue #\(sentIssue)."))
					} else {
						form
					}
				}
				.navigationTitle(kind.title)
				.navigationBarTitleDisplayMode(.inline)
				.toolbar {
					ToolbarItem(placement: .cancellationAction) {
						Button(sentIssue == nil ? "Cancel" : "Done") { dismiss() }
					}
					if sentIssue == nil {
						ToolbarItem(placement: .confirmationAction) {
							Button("Send", action: send).disabled(trimmedMessage.isEmpty || sending)
						}
					}
				}
				.interactiveDismissDisabled(sending)
			}
		}

		private var form: some View {
			Form {
				Section {
					Picker("Type", selection: $kind) {
						ForEach(FeedbackKind.allCases) { Text($0.title).tag($0) }
					}
				}
				Section {
					TextField("Summary (optional)", text: $title)
					TextField("What happened, or what would help?", text: $message, axis: .vertical)
						.lineLimit(6...14)
				} footer: {
					Text("This becomes a public GitHub issue. Never include passwords, item contents or tokens.")
				}
				Section {
					Toggle("Include app and device details", isOn: $includeDetails)
				} footer: {
					Text("Version, iOS version, device model and language. Nothing that identifies you.")
				}
				if let error {
					Section { Text(error).foregroundStyle(.red) }
				}
			}
		}

		private func send() {
			sending = true
			error = nil
			let submission = FeedbackSubmission(
				kind: kind, title: title.trimmingCharacters(in: .whitespacesAndNewlines), message: trimmedMessage,
				email: nil, context: includeDetails ? FeedbackContext.current() : nil)
			Task {
				do {
					sentIssue = try await FeedbackClient.vault.send(submission)
				} catch {
					self.error = error.localizedDescription
				}
				sending = false
			}
		}
	}
#endif
