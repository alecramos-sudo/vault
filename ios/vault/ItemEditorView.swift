import SwiftUI

// Add a new item, or edit one. An edit sends only what changed, so a field left alone
// keeps its history. A new password in an edit supersedes every live value, which is
// also how a conflicting password is resolved.
struct ItemEditorView: View {
	enum Mode {
		case add
		case edit(ItemDetail)
	}

	@Environment(AppState.self) private var state
	@Environment(\.dismiss) private var dismiss

	let mode: Mode
	var onSaved: () async -> Void = {}

	@State private var title = ""
	@State private var kind: ItemKind = .login
	@State private var username = ""
	@State private var password = ""
	@State private var totp = ""
	@State private var extra: [EditableField] = []
	@State private var newKey = ""
	@State private var newValue = ""
	@State private var saving = false

	private let original: ItemDetail?

	init(mode: Mode, onSaved: @escaping () async -> Void = {}) {
		self.mode = mode
		self.onSaved = onSaved
		if case .edit(let detail) = mode {
			original = detail
			_title = State(initialValue: detail.title)
			_kind = State(initialValue: detail.kind)
			_username = State(initialValue: detail.fields["username"] ?? "")
			_totp = State(initialValue: detail.fields[ItemDetail.totpField] ?? "")
			_extra = State(
				initialValue: detail.plainFields.filter { $0.key != "username" }.map { EditableField(key: $0.key, value: $0.value) })
		} else {
			original = nil
		}
	}

	private var isAdd: Bool { original == nil }
	private var trimmedTitle: String { title.trimmingCharacters(in: .whitespacesAndNewlines) }
	private var canSave: Bool { !trimmedTitle.isEmpty && !saving && (isAdd || !changes.isEmpty || kindChanged) }
	private var kindChanged: Bool { original.map { $0.kind != kind } ?? false }

	var body: some View {
		NavigationStack {
			Form {
				Section {
					if isAdd {
						TextField("Title", text: $title)
					}
					Picker("Type", selection: $kind) {
						ForEach(ItemKind.allCases) { Label($0.label, systemImage: $0.symbol).tag($0) }
					}
				}
				Section {
					TextField("Username", text: $username)
						.textInputAutocapitalization(.never)
						.autocorrectionDisabled()
					SecureField(isAdd ? "Password" : "New password (leave empty to keep)", text: $password)
					TextField("One-time code secret (base32 or otpauth://)", text: $totp)
						.textInputAutocapitalization(.never)
						.autocorrectionDisabled()
						.font(.body.monospaced())
				}
				Section("Other fields") {
					ForEach($extra) { $field in
						LabeledContent(field.key) {
							TextField("value", text: $field.value)
								.multilineTextAlignment(.trailing)
						}
					}
					HStack {
						TextField("New field", text: $newKey)
							.textInputAutocapitalization(.never)
							.autocorrectionDisabled()
						TextField("value", text: $newValue)
						Button("Add field", systemImage: "plus.circle.fill", action: addField)
							.labelStyle(.iconOnly)
							.disabled(!canAddField)
					}
				}
				if let error = state.errorMessage {
					Section { Text(error).foregroundStyle(.red) }
				}
			}
			.navigationTitle(isAdd ? "New item" : "Edit \(trimmedTitle)")
			.navigationBarTitleDisplayMode(.inline)
			.toolbar {
				ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
				ToolbarItem(placement: .confirmationAction) {
					Button(isAdd ? "Add" : "Save", action: save).disabled(!canSave)
				}
			}
			.interactiveDismissDisabled(saving)
			.onAppear { state.clearError() }
		}
	}

	private var reservedKeys: Set<String> { ["username", "password", "title", ItemDetail.totpField] }

	private var canAddField: Bool {
		let k = newKey.trimmingCharacters(in: .whitespacesAndNewlines)
		return !k.isEmpty && !k.contains("=") && !reservedKeys.contains(k) && !extra.contains { $0.key == k }
	}

	private func addField() {
		extra.append(EditableField(key: newKey.trimmingCharacters(in: .whitespacesAndNewlines), value: newValue))
		newKey = ""
		newValue = ""
	}

	private var current: [String: String] {
		var fields: [String: String] = [:]
		if !username.isEmpty || original?.fields["username"] != nil { fields["username"] = username }
		let secret = totp.trimmingCharacters(in: .whitespacesAndNewlines)
		if !secret.isEmpty || original?.fields[ItemDetail.totpField] != nil { fields[ItemDetail.totpField] = secret }
		for field in extra { fields[field.key] = field.value }
		return fields
	}

	private var changes: [String: String] {
		var diff = current.filter { original?.fields[$0.key] != $0.value }
		if !password.isEmpty { diff["password"] = password }
		return diff
	}

	private func save() {
		saving = true
		let name = trimmedTitle
		Task {
			let ok: Bool
			if isAdd {
				ok = await state.add(title: name, kind: kind, fields: current.filter { !$0.value.isEmpty }, password: password)
			} else {
				ok = await state.edit(title: name, kind: kindChanged ? kind : nil, fields: changes)
			}
			saving = false
			guard ok else { return }
			await onSaved()
			dismiss()
		}
	}
}

struct EditableField: Identifiable {
	let id = UUID()
	let key: String
	var value: String
}
