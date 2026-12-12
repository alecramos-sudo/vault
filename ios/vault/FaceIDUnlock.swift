import Foundation
import LocalAuthentication
import Security

// "Unlock with Face ID": this phone's passphrase for one vault, kept in the app's own keychain
// group and readable only after a Face ID (or Touch ID) match from the currently enrolled set.
// The device passcode alone cannot read it, enrolling a new face deletes it, and it never
// leaves this phone. Each device has its own passphrase, so this never holds another
// device's.
struct FaceIDUnlockStore {
	enum Failure: Error, Equatable {
		case cancelled
		case unavailable(String)
		case missing  // biometrics changed or the item was removed
	}

	let service: String
	let defaults: UserDefaults
	// Tests run without enrolled biometrics, so they store the item behind the device lock only.
	var requiresBiometry = true

	init(service: String = "media.peakperspective.vault.faceid-unlock", defaults: UserDefaults = .standard) {
		self.service = service
		self.defaults = defaults
	}

	static var biometryAvailable: Bool {
		LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
	}

	// A non-secret marker so the lock screen knows to offer Face ID without touching the item.
	func isEnabled(vault: String) -> Bool { defaults.bool(forKey: flagKey(vault)) }

	func save(_ passphrase: String, vault: String) throws {
		remove(vault: vault)
		var attributes = base(vault)
		attributes[kSecValueData as String] = Data(passphrase.utf8)
		if requiresBiometry {
			var error: Unmanaged<CFError>?
			guard
				let access = SecAccessControlCreateWithFlags(
					nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, &error)
			else { throw Failure.unavailable("Face ID needs a device passcode.") }
			attributes[kSecAttrAccessControl as String] = access
		} else {
			attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
		}
		let status = SecItemAdd(attributes as CFDictionary, nil)
		guard status == errSecSuccess else { throw Failure.unavailable("Could not save for Face ID (\(status)).") }
		defaults.set(true, forKey: flagKey(vault))
	}

	// `context` must already have passed biometrics, so this read shows no second prompt.
	func read(vault: String, context: LAContext) throws -> String {
		var query = base(vault)
		query[kSecReturnData as String] = true
		query[kSecMatchLimit as String] = kSecMatchLimitOne
		if requiresBiometry { query[kSecUseAuthenticationContext as String] = context }
		var out: CFTypeRef?
		let status = SecItemCopyMatching(query as CFDictionary, &out)
		switch status {
		case errSecSuccess:
			guard let data = out as? Data, let passphrase = String(data: data, encoding: .utf8) else {
				throw Failure.missing
			}
			return passphrase
		case errSecUserCanceled:
			throw Failure.cancelled
		default:
			// errSecItemNotFound after a biometry change, or an unreadable item: start over.
			remove(vault: vault)
			throw Failure.missing
		}
	}

	func remove(vault: String) {
		SecItemDelete(base(vault) as CFDictionary)
		defaults.removeObject(forKey: flagKey(vault))
	}

	private func base(_ vault: String) -> [String: Any] {
		[
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: service,
			kSecAttrAccount as String: vault,
			kSecAttrSynchronizable as String: false,
		]
	}

	private func flagKey(_ vault: String) -> String { "faceid-unlock.\(vault)" }
}
