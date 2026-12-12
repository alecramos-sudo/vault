import SwiftUI
import VaultCore

struct ItemDetailView: View {
	@Environment(AppState.self) private var state
	@Environment(\.dismiss) private var dismiss
	let title: String

	@State private var detail: ItemDetail?
	@State private var loadFailed = false
	@State private var revealPassword = false
	@State private var showEdit = false
	@State private var confirmDelete = false
	@State private var copyCount = 0
	@State private var copiedLabel: String?

	var body: some View {
		Group {
			if let detail {
				loaded(detail)
			} else if loadFailed {
				ContentUnavailableView("Item unavailable", systemImage: "key.slash", description: Text(state.errorMessage ?? ""))
			} else {
				ProgressView()
			}
		}
		.navigationTitle(title)
		.navigationBarTitleDisplayMode(.inline)
		.task { await load() }
		.overlay(alignment: .bottom) {
			if let copiedLabel {
				CopiedBanner(label: copiedLabel)
					.padding(.bottom, 24)
			}
		}
		.sensoryFeedback(.success, trigger: copyCount)
		.task(id: copyCount) {
			guard copyCount > 0 else { return }
			try? await Task.sleep(for: .seconds(2))
			copiedLabel = nil
		}
	}

	private func load() async {
		detail = await state.detail(for: title)
		loadFailed = detail == nil
	}

	@ViewBuilder
	private func loaded(_ detail: ItemDetail) -> some View {
		Form {
			Section {
				LabeledContent("Type") {
					HStack(spacing: 6) {
						Image(systemName: detail.kind.symbol).foregroundStyle(.tint)
						Text(detail.kind.label)
					}
				}
			}
			if let secret = detail.totpSecret {
				Section("One-time code") {
					OneTimeCodeRow(secret: secret) { copy($0, label: "One-time code") }
				}
			}
			if !detail.passwords.isEmpty {
				passwordSection(detail.passwords)
			}
			if !detail.plainFields.isEmpty {
				Section("Fields") {
					ForEach(detail.plainFields, id: \.key) { field in
						Button {
							copy(field.value, label: field.key)
						} label: {
							LabeledContent(field.key, value: field.value)
								.contentShape(Rectangle())
						}
						.tint(.primary)
						.accessibilityHint("Copies the value")
					}
				}
			}
			Section {
				Button("Delete item", systemImage: "trash", role: .destructive) { confirmDelete = true }
			}
		}
		.toolbar {
			Button("Edit") { showEdit = true }
		}
		.sheet(isPresented: $showEdit) {
			ItemEditorView(mode: .edit(detail)) { await load() }
		}
		.confirmationDialog("Delete \(detail.title)?", isPresented: $confirmDelete, titleVisibility: .visible) {
			Button("Delete", role: .destructive) {
				Task {
					if await state.remove(title: detail.title) { dismiss() }
				}
			}
		} message: {
			Text("This removes the item from every device on its next sync.")
		}
	}

	private func passwordSection(_ passwords: [String]) -> some View {
		Section(passwords.count > 1 ? "Password (conflicting!)" : "Password") {
			ForEach(Array(passwords.enumerated()), id: \.offset) { _, password in
				HStack {
					// Fixed-width mask: never encode the true length.
					Text(revealPassword ? password : "••••••••••")
						.font(.body.monospaced())
						.privacySensitive()
						.textSelection(.disabled)
					Spacer()
					Button(revealPassword ? "Hide" : "Reveal") { revealPassword.toggle() }
						.buttonStyle(.borderless)
					Button("Copy password", systemImage: "doc.on.doc") { copy(password, label: "Password") }
						.labelStyle(.iconOnly)
						.buttonStyle(.borderless)
				}
			}
		}
	}

	private func copy(_ value: String, label: String) {
		Clipboard.copySecret(value)
		copiedLabel = label
		copyCount += 1
	}
}

private struct CopiedBanner: View {
	let label: String

	var body: some View {
		Label("\(label) copied · clears in \(Int(Clipboard.secretLifetime)) s", systemImage: "checkmark.circle.fill")
			.font(.subheadline.weight(.medium))
			.padding(.horizontal, 16)
			.padding(.vertical, 10)
			.glassEffect(.regular, in: .capsule)
			.accessibilityAddTraits(.isStaticText)
	}
}

// The current RFC 6238 code from the item's `totp` field, recomputed each second on
// this phone; the countdown ring turns red in the last five seconds.
struct OneTimeCodeRow: View {
	let secret: String
	let onCopy: (String) -> Void

	var body: some View {
		TimelineView(.periodic(from: .now, by: 1)) { context in
			if let otp = try? TOTP.generate(secret, atMs: Int64(context.date.timeIntervalSince1970 * 1000)) {
				HStack(spacing: 16) {
					Text(Self.grouped(otp.code))
						.font(.system(.title, design: .monospaced).weight(.semibold))
						.monospacedDigit()
						.privacySensitive()
					Spacer()
					Countdown(remaining: otp.expiresInSec, period: otp.period)
					Button("Copy code", systemImage: "doc.on.doc") { onCopy(otp.code) }
						.labelStyle(.iconOnly)
						.buttonStyle(.borderless)
				}
				.accessibilityElement(children: .combine)
				.accessibilityLabel("One-time code \(otp.code), expires in \(otp.expiresInSec) seconds")
			} else {
				Text("This item's one-time code secret is not valid base32 or an otpauth:// URI.")
					.foregroundStyle(.secondary)
			}
		}
	}

	static func grouped(_ code: String) -> String {
		guard code.count == 6 || code.count == 8 else { return code }
		let mid = code.index(code.startIndex, offsetBy: code.count / 2)
		return "\(code[..<mid]) \(code[mid...])"
	}
}

private struct Countdown: View {
	let remaining: Int
	let period: Int

	var body: some View {
		ZStack {
			Circle().stroke(.quaternary, lineWidth: 3)
			Circle()
				.trim(from: 0, to: CGFloat(remaining) / CGFloat(max(period, 1)))
				.stroke(remaining <= 5 ? Color.red : Color.accentColor, style: StrokeStyle(lineWidth: 3, lineCap: .round))
				.rotationEffect(.degrees(-90))
			Text("\(remaining)")
				.font(.caption.monospacedDigit())
				.foregroundStyle(remaining <= 5 ? Color.red : Color.secondary)
		}
		.frame(width: 34, height: 34)
	}
}
