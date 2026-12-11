import SwiftUI

struct ItemListView: View {
	@Environment(AppState.self) private var state
	@State private var search = ""
	@State private var sheet: Sheet?
	@State private var pendingDelete: ItemSummary?
	@State private var keystoreNote: String?

	private enum Sheet: String, Identifiable {
		case add, authorize, relay
		var id: String { rawValue }
	}

	private var filtered: [ItemSummary] {
		let sorted = state.items.sorted { $0.displayTitle.localizedStandardCompare($1.displayTitle) == .orderedAscending }
		let query = search.trimmingCharacters(in: .whitespaces)
		guard !query.isEmpty else { return sorted }
		return sorted.filter { $0.displayTitle.localizedStandardContains(query) }
	}

	var body: some View {
		NavigationStack {
			List {
				if let error = state.errorMessage {
					Section {
						Label(error, systemImage: "exclamationmark.triangle")
							.foregroundStyle(.red)
					}
				}
				ForEach(filtered) { item in
					NavigationLink(value: item) {
						Label(item.displayTitle, systemImage: item.kind.symbol)
					}
					.swipeActions {
						Button("Delete", systemImage: "trash", role: .destructive) { pendingDelete = item }
					}
				}
			}
			.overlay {
				if state.items.isEmpty {
					ContentUnavailableView(
						"No items yet", systemImage: "key",
						description: Text("Tap + to add a login, note, card or identity."))
				} else if filtered.isEmpty {
					ContentUnavailableView.search(text: search)
				}
			}
			.searchable(text: $search, prompt: "Search items")
			.navigationTitle(state.selectedVault ?? "Vault")
			.navigationSubtitle(keystoreNote ?? state.syncStatus)
			.navigationDestination(for: ItemSummary.self) { item in
				ItemDetailView(title: item.displayTitle)
			}
			.refreshable { await state.sync() }
			.toolbar { toolbar }
			.sheet(item: $sheet) { which in
				switch which {
				case .add: ItemEditorView(mode: .add)
				case .authorize: EnrollmentView(role: .authorize)
				case .relay: RelaySettingsView(settings: state.relay)
				}
			}
			.confirmationDialog(
				"Delete \(pendingDelete?.displayTitle ?? "item")?", isPresented: deleteBinding, titleVisibility: .visible,
				presenting: pendingDelete
			) { item in
				Button("Delete", role: .destructive) {
					Task { await state.remove(title: item.displayTitle) }
				}
			} message: { _ in
				Text("This removes the item from every device on its next sync.")
			}
		}
	}

	@ToolbarContentBuilder
	private var toolbar: some ToolbarContent {
		ToolbarItem(placement: .topBarLeading) {
			Button("Lock", systemImage: "lock") { state.lock() }
		}
		ToolbarItem(placement: .topBarTrailing) {
			Menu {
				Button("Sync", systemImage: "arrow.triangle.2.circlepath") { Task { await state.sync() } }
					.disabled(state.isSyncing)
				Button("Authorize a new device…", systemImage: "qrcode.viewfinder") { sheet = .authorize }
				Divider()
				Button("Enable \(Biometry.name) / keychain", systemImage: "faceid") {
					Task {
						if let provider = await state.enableKeystore() { keystoreNote = "Keystore enabled → \(provider)" }
					}
				}
				Button("Relay settings…", systemImage: "antenna.radiowaves.left.and.right") { sheet = .relay }
				Divider()
				Button("Switch vault / lock", systemImage: "lock.rotation") { state.lock() }
			} label: {
				Label("More", systemImage: "ellipsis.circle")
			}
		}
		ToolbarItem(placement: .topBarTrailing) {
			Button("Add item", systemImage: "plus") { sheet = .add }
		}
	}

	private var deleteBinding: Binding<Bool> {
		Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } })
	}
}
