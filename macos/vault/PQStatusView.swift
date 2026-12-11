import Combine
import SwiftUI

@MainActor
final class PQUpgradeFlow: ObservableObject {
	enum Phase: Equatable {
		case idle
		case confirming
		case upgrading
		case succeeded(String)
		case failed(String)
	}

	@Published var phase: Phase = .idle

	var isConfirming: Bool { phase == .confirming }
	var isUpgrading: Bool { phase == .upgrading }

	func requestUpgrade() { phase = .confirming }

	func cancel() {
		if phase == .confirming { phase = .idle }
	}

	// Sets `.upgrading` before the task starts so the dialog's dismissal can't race it
	// back to `.idle`.
	func start(using state: AppState) {
		phase = .upgrading
		Task {
			do {
				phase = .succeeded(try await state.upgradePQKey().message)
			} catch {
				phase = .failed(PQText.upgradeError((error as? CLIError)?.message ?? error.localizedDescription))
			}
		}
	}
}

extension PQStatusResponse {
	var localState: PQLocalState { PQLocalState(self) }

	// The member log still lists a lost key as published, so this Mac's row follows the
	// local state rather than `hasPqKey`.
	func isReady(_ device: PQDevice) -> Bool {
		device.isCurrentDevice ? localState == .ready : device.hasPqKey
	}

	var activeReadyCount: Int { activeDevices.filter(isReady).count }

	var activeSummary: String {
		if allActivePqReady { return "All ready" }
		return "\(activeReadyCount) of \(activeDevices.count) ready"
	}
}

struct PQStatusView: View {
	@EnvironmentObject private var state: AppState
	@Environment(\.dismiss) private var dismiss
	@StateObject private var flow: PQUpgradeFlow

	init(flow: PQUpgradeFlow = PQUpgradeFlow()) {
		_flow = StateObject(wrappedValue: flow)
	}

	var body: some View {
		VStack(alignment: .leading, spacing: 12) {
			Text("Post-quantum keys").font(.headline)
			Text("Each device gets a post-quantum (X-Wing) key so pairing and sharing stay private even against future quantum computers.")
				.font(.caption).foregroundStyle(.secondary)
				.fixedSize(horizontal: false, vertical: true)

			if let status = state.pqStatus {
				statusContent(status)
			} else if let error = state.pqStatusError {
				Text(error).foregroundStyle(.red).font(.caption)
			} else {
				ProgressView().controlSize(.small)
			}

			flowFeedback

			HStack {
				Button {
					Task { await state.loadPQStatus() }
				} label: {
					Image(systemName: "arrow.clockwise")
				}
				.help("Refresh status")
				.disabled(flow.isUpgrading)
				Spacer()
				if let status = state.pqStatus, status.localState.needsUpgrade {
					Button(status.localState.actionTitle) { flow.requestUpgrade() }
						.disabled(flow.isUpgrading)
				}
				Button("Done") { dismiss() }
					.keyboardShortcut(.defaultAction)
					.disabled(flow.isUpgrading)
			}
		}
		.padding(20)
		.frame(width: 440)
		.task { await state.loadPQStatus() }
		.confirmationDialog(
			"Upgrade this Mac's device key?",
			isPresented: Binding(get: { flow.isConfirming }, set: { if !$0 { flow.cancel() } }),
			titleVisibility: .visible
		) {
			Button("Upgrade") { flow.start(using: state) }
			Button("Cancel", role: .cancel) { flow.cancel() }
		} message: {
			Text(PQText.confirmMessage(for: state.pqStatus?.localState ?? .notUpgraded))
		}
	}

	@ViewBuilder
	private func statusContent(_ status: PQStatusResponse) -> some View {
		let local = status.localState
		LabeledContent("This Mac") {
			Label(local.title, systemImage: local == .ready ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
				.foregroundStyle(local == .ready ? .green : .orange)
		}
		Text(local.detail)
			.font(.caption).foregroundStyle(.secondary)
			.fixedSize(horizontal: false, vertical: true)
		LabeledContent("Active devices") {
			Text(status.activeSummary)
				.foregroundStyle(status.allActivePqReady ? Color.secondary : Color.orange)
		}
		GroupBox {
			VStack(alignment: .leading, spacing: 6) {
				ForEach(status.activeDevices) { device in
					deviceRow(device, ready: status.isReady(device))
				}
			}
			.frame(maxWidth: .infinity, alignment: .leading)
		}
		if !status.pendingDevices.isEmpty {
			let stale = status.stalePendingCount > 0 ? ", \(status.stalePendingCount) stale" : ""
			Text("\(status.pendingDevices.count) device(s) waiting to finish pairing\(stale).")
				.font(.caption).foregroundStyle(.secondary)
		}
	}

	private func deviceRow(_ device: PQDevice, ready: Bool) -> some View {
		HStack(spacing: 6) {
			Image(systemName: ready ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
				.foregroundStyle(ready ? .green : .orange)
				.accessibilityHidden(true)
			Text(device.shortId).font(.system(.body, design: .monospaced))
			if device.isCurrentDevice {
				Text("this Mac").font(.caption).foregroundStyle(.secondary)
			}
			Spacer()
			Text(device.role).font(.caption).foregroundStyle(.secondary)
			Text(ready ? "ready" : "not ready").font(.caption)
		}
		.accessibilityElement(children: .combine)
	}

	@ViewBuilder
	private var flowFeedback: some View {
		switch flow.phase {
		case .idle, .confirming:
			EmptyView()
		case .upgrading:
			HStack(spacing: 8) {
				ProgressView().controlSize(.small)
				Text("Upgrading… creating and publishing the new key.").font(.callout)
			}
		case .succeeded(let message):
			Label(message, systemImage: "checkmark.circle.fill")
				.font(.callout).foregroundStyle(.green)
				.fixedSize(horizontal: false, vertical: true)
		case .failed(let message):
			Label(message, systemImage: "xmark.octagon.fill")
				.font(.callout).foregroundStyle(.red)
				.fixedSize(horizontal: false, vertical: true)
		}
	}
}
