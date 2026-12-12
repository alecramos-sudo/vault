// Relay coordinates for sync and enrollment (spec §8), as in the Mac app. The URL and
// the Access client id are not secrets and live in UserDefaults; the app-layer token and
// the Cloudflare Access client secret are credentials, so they live in the Keychain
// (this device only, never synced). They reach the engine as a per-command environment
// overlay, never argv.

import Foundation
import Observation
import Security

struct RelayKeychain {
	let service: String

	@discardableResult
	func set(_ account: String, _ value: String) -> Bool {
		let base: [String: Any] = [
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: service,
			kSecAttrAccount as String: account,
		]
		guard !value.isEmpty else {
			let status = SecItemDelete(base as CFDictionary)
			return status == errSecSuccess || status == errSecItemNotFound
		}
		let attributes: [String: Any] = [
			kSecValueData as String: Data(value.utf8),
			kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
		]
		let updateStatus = SecItemUpdate(base as CFDictionary, attributes as CFDictionary)
		if updateStatus == errSecSuccess { return true }
		guard updateStatus == errSecItemNotFound else { return false }
		return SecItemAdd(base.merging(attributes) { $1 } as CFDictionary, nil) == errSecSuccess
	}

	func get(_ account: String) -> String {
		let query: [String: Any] = [
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: service,
			kSecAttrAccount as String: account,
			kSecReturnData as String: true,
			kSecMatchLimit as String: kSecMatchLimitOne,
		]
		var out: AnyObject?
		guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess,
			let data = out as? Data,
			let value = String(data: data, encoding: .utf8)
		else { return "" }
		return value
	}
}

@MainActor
@Observable
final class RelaySettings {
	var url: String { didSet { defaults.set(url, forKey: "relay.url") } }
	var token: String { didSet { keychain.set("relay.token", token) } }
	var accessId: String { didSet { defaults.set(accessId, forKey: "relay.accessId") } }
	var accessSecret: String { didSet { keychain.set("relay.accessSecret", accessSecret) } }

	@ObservationIgnored private let defaults: UserDefaults
	@ObservationIgnored private let keychain: RelayKeychain

	init(defaults: UserDefaults = .standard, keychainService: String = "media.peakperspective.vault.relay") {
		self.defaults = defaults
		keychain = RelayKeychain(service: keychainService)
		url = defaults.string(forKey: "relay.url") ?? ""
		accessId = defaults.string(forKey: "relay.accessId") ?? ""
		token = keychain.get("relay.token")
		accessSecret = keychain.get("relay.accessSecret")
	}

	private var trimmedURL: String { url.trimmingCharacters(in: .whitespacesAndNewlines) }

	var isConfigured: Bool { !trimmedURL.isEmpty }

	// argv portion: just the (non-secret) URL.
	var urlArgs: [String] { isConfigured ? ["--relay", trimmedURL] : [] }

	// Credentials, passed as an environment overlay so they never touch argv.
	var credentialEnv: [String: String] {
		var e: [String: String] = [:]
		if !token.isEmpty { e["VAULT_RELAY_TOKEN"] = token }
		if !accessId.isEmpty { e["CF_ACCESS_CLIENT_ID"] = accessId }
		if !accessSecret.isEmpty { e["CF_ACCESS_CLIENT_SECRET"] = accessSecret }
		return e
	}
}
