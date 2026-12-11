// Post-quantum device key status: decodable mirrors of `pq-status` / `pq-upgrade`
// --json payloads, plus the pure wording the PQ sheet shows for them. No engine
// calls live here; AppState runs the commands.

import Foundation

struct PQDevice: Decodable, Identifiable, Hashable {
	let deviceId: String
	let userId: String
	let role: String
	let isCurrentDevice: Bool
	let pending: Bool
	let hasPqKey: Bool
	let stale: Bool
	var id: String { deviceId }

	// Device IDs are long hashes; the first 8 characters are enough to tell rows apart.
	var shortId: String { String(deviceId.prefix(8)) }
}

struct PQStatusResponse: Decodable, Equatable {
	let deviceId: String
	let localHasPqKey: Bool
	let localPublishedPqKey: Bool
	let localPqKeyLost: Bool
	let allActivePqReady: Bool
	let stalePendingCount: Int
	let activeDevices: [PQDevice]
	let pendingDevices: [PQDevice]
}

struct PQUpgradeResponse: Decodable {
	let deviceId: String
	let alreadyUpgraded: Bool
	let replacedLostKey: Bool
	let synced: Bool
	let syncError: String?
}

// This device's key, as the user needs to act on it.
enum PQLocalState: Equatable {
	case ready  // key held here and published in the member log
	case unpublished  // key held here, not yet in the member log
	case notUpgraded  // no post-quantum key yet
	case lost  // published key whose private half is gone (older client dropped it)

	init(_ status: PQStatusResponse) {
		if status.localPqKeyLost {
			self = .lost
		} else if status.localHasPqKey {
			self = status.localPublishedPqKey ? .ready : .unpublished
		} else {
			self = .notUpgraded
		}
	}

	var needsUpgrade: Bool { self != .ready }

	var title: String {
		switch self {
		case .ready: "Ready"
		case .unpublished: "Not published"
		case .notUpgraded: "Not upgraded"
		case .lost: "Key lost"
		}
	}

	var detail: String {
		switch self {
		case .ready:
			"This Mac has a post-quantum key and the vault knows about it."
		case .unpublished:
			"This Mac has a post-quantum key, but it isn't in the vault's member list yet. Upgrade to publish it."
		case .notUpgraded:
			"This Mac doesn't have a post-quantum key yet. Upgrade to create one."
		case .lost:
			"This Mac's post-quantum key was lost, likely removed by an older version of Vault. Upgrade to replace it with a new one."
		}
	}

	var actionTitle: String { self == .lost ? "Replace Key…" : "Upgrade…" }
}

// Results of an upgrade the user ran; `relaySynced` is true when either the engine or
// the app's own follow-up sync published the new key.
struct PQUpgradeOutcome {
	let response: PQUpgradeResponse
	let relaySynced: Bool
	let relayError: String?

	var message: String {
		let r = response
		if r.alreadyUpgraded {
			return "This Mac already had a published post-quantum key. Nothing changed."
		}
		let done =
			r.replacedLostKey
			? "Replaced this Mac's lost post-quantum key with a new one."
			: "This Mac now has a post-quantum key."
		if relaySynced {
			return done + " Your other devices will see it on their next sync."
		}
		if let relayError {
			return done + " It couldn't reach the relay (\(relayError)), so press Sync when you're online."
		}
		return done + " Press Sync to share it with your other devices."
	}
}

enum PQText {
	static func confirmMessage(for state: PQLocalState) -> String {
		let base =
			"Vault will create a new post-quantum (X-Wing) key for this Mac and publish it to the vault's member list, signed by this Mac. Other devices pick it up when they sync. Your items and passphrase don't change."
		return state == .lost ? base + " The lost key can't be recovered; the new one replaces it." : base
	}

	// Engine errors, reworded for the person reading the sheet. Unknown errors keep the
	// engine's own text so nothing is hidden.
	static func upgradeError(_ message: String) -> String {
		let m = message.lowercased()
		if m.contains("incorrect passphrase") {
			return "The saved passphrase no longer unlocks this vault. Lock, unlock again, then retry."
		}
		if m.contains("not active in the auth log") {
			return "This Mac isn't an active device in this vault yet, so it can't publish a key. Finish pairing it first."
		}
		if m.contains("corrupt") && m.contains("devicepqpub") {
			return "This Mac's stored post-quantum key doesn't match its record, so Vault stopped without changing anything."
		}
		if m.contains("keystore did not return") {
			return "Touch ID or the keychain didn't release this Mac's unlock key. Try again and approve the prompt."
		}
		if m.contains("not initialized") {
			return "This vault isn't set up on this Mac."
		}
		return "The upgrade didn't finish: \(message)"
	}
}
