// Decodable mirrors of the engine's --json payloads. Only the fields the UI uses are
// modeled; "ok" is handled by VaultCLI.

import Foundation

enum ItemKind: String, CaseIterable, Identifiable {
	case login, note, card, identity

	var id: String { rawValue }

	var label: String {
		switch self {
		case .login: "Login"
		case .note: "Secure note"
		case .card: "Card"
		case .identity: "Identity"
		}
	}

	var symbol: String {
		switch self {
		case .login: "key"
		case .note: "note.text"
		case .card: "creditcard"
		case .identity: "person.text.rectangle"
		}
	}

	// Unknown types from a newer client read as the default rather than failing the list.
	init(engineValue: String?) { self = engineValue.flatMap(ItemKind.init(rawValue:)) ?? .login }
}

struct ItemSummary: Decodable, Identifiable, Hashable {
	let itemId: String
	let title: String?
	let itemType: String?
	var id: String { itemId }
	var displayTitle: String { title ?? itemId }
	var kind: ItemKind { ItemKind(engineValue: itemType) }
}

struct ListResponse: Decodable {
	let items: [ItemSummary]
}

// The TOTP secret is an ordinary field named `totp` (base32 or otpauth:// URI).
struct ItemDetail: Decodable {
	static let totpField = "totp"

	let title: String
	let itemId: String
	let itemType: String?
	let fields: [String: String]
	let passwords: [String]

	var kind: ItemKind { ItemKind(engineValue: itemType) }
	var totpSecret: String? { fields[Self.totpField].flatMap { $0.isEmpty ? nil : $0 } }
	// Everything shown as a plain row. The title is the screen's title and the TOTP
	// secret gets its own code row.
	var plainFields: [(key: String, value: String)] {
		fields.filter { $0.key != Self.totpField && $0.key != "title" }.sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
	}
}

struct SyncResponse: Decodable {
	let pulled: Int
	let pushed: Int
	let catchUpEpoch: Int?
}

struct VaultsResponse: Decodable {
	let vaults: [String]
}

struct InitResponse: Decodable {
	let vaultId: String
	let userId: String
	let deviceId: String
}

struct KeystoreStatus: Decodable {
	let provider: String?
}

struct KeystoreEnableResponse: Decodable {
	let provider: String
}

// `auth`: this device's Token A (base64), shown as a QR to an enrolled device.
struct AuthResponse: Decodable {
	let tokenA: String
	let deviceId: String
}

// `device-add`: the SAS to compare plus Token B to hand back.
struct AddDeviceResponse: Decodable {
	let sas: String
	let tokenB: String
}

// `device-confirm`: the short authentication string to compare.
struct ConfirmResponse: Decodable {
	let sas: String
}
