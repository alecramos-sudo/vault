import Foundation
import LocalAuthentication
import Testing

@testable import vault

// The simulator test host has no enrolled biometrics, so these use the store with the
// biometry requirement off; the Face ID prompt itself is checked on a device.
@MainActor
@Suite(.serialized) struct FaceIDUnlockTests {
	private static func store() -> FaceIDUnlockStore {
		let suite = "faceid-tests-\(UUID().uuidString)"
		var store = FaceIDUnlockStore(service: suite, defaults: UserDefaults(suiteName: suite)!)
		store.requiresBiometry = false
		return store
	}

	@Test func savesReadsAndRemovesPerVault() throws {
		let store = Self.store()
		#expect(!store.isEnabled(vault: "personal"))
		try store.save("made-up-pass", vault: "personal")
		#expect(store.isEnabled(vault: "personal"))
		#expect(!store.isEnabled(vault: "other"))
		#expect(try store.read(vault: "personal", context: LAContext()) == "made-up-pass")

		try store.save("made-up-pass-2", vault: "personal")
		#expect(try store.read(vault: "personal", context: LAContext()) == "made-up-pass-2")

		store.remove(vault: "personal")
		#expect(!store.isEnabled(vault: "personal"))
		#expect(throws: FaceIDUnlockStore.Failure.missing) { try store.read(vault: "personal", context: LAContext()) }
	}

	@Test func appStateTurnsItOnOnlyWhileUnlockedAndArmsOnePromptPerLock() async throws {
		let home = FileManager.default.temporaryDirectory.appendingPathComponent("vault-faceid-\(UUID().uuidString)")
		try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
		defer { try? FileManager.default.removeItem(at: home) }
		let suite = "faceid-relay-\(UUID().uuidString)"
		let state = AppState(
			cli: VaultCLI(environment: ["VAULT_HOME": home.path]),
			relay: RelaySettings(defaults: UserDefaults(suiteName: suite)!, keychainService: suite),
			faceID: Self.store())

		state.setFaceIDUnlock(true)
		#expect(!state.faceIDEnabled)

		await state.createVault(name: "personal", passphrase: "made-up-pass", useKeychain: false)
		#expect(state.phase == .unlocked)
		state.setFaceIDUnlock(true)
		#expect(state.faceIDEnabled)

		state.lock()
		#expect(state.consumeFaceIDAutoAttempt())
		#expect(!state.consumeFaceIDAutoAttempt())
		state.lock()
		#expect(state.consumeFaceIDAutoAttempt())

		state.setFaceIDUnlock(false)
		#expect(!state.faceIDEnabled)
		#expect(!state.consumeFaceIDAutoAttempt())
	}
}
