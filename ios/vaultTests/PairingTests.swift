import Foundation
import Testing
import VaultNet

@testable import vault

// Two simulated phones, each with its own VAULT_HOME, driven through the app's own
// AppState: the same in-process commands the screens call. A Swift relay runs in this
// test process, so pairing and sync go over real HTTP on loopback. Passphrases and
// items are made up.
@MainActor
@Suite(.serialized) struct PairingTests {
	private static func device(_ name: String, relayURL: String? = nil) throws -> (AppState, URL) {
		let home = FileManager.default.temporaryDirectory.appendingPathComponent("vault-test-\(name)-\(UUID().uuidString)")
		try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
		let suite = "vault-tests-\(UUID().uuidString)"
		let relay = RelaySettings(defaults: UserDefaults(suiteName: suite)!, keychainService: suite)
		if let relayURL { relay.url = relayURL }
		return (AppState(cli: VaultCLI(environment: ["VAULT_HOME": home.path]), relay: relay), home)
	}

	@Test func pairsANewPhoneAndSyncsThroughTheRelay() async throws {
		let (server, _) = try await RelayServer.start(dbPath: ":memory:", host: "127.0.0.1", port: 0, access: AccessConfig())
		defer { Task { await server.stop() } }
		let relayURL = "http://127.0.0.1:\(server.port)"

		let (mac, macHome) = try Self.device("mac", relayURL: relayURL)
		let (phone, phoneHome) = try Self.device("phone")
		defer {
			try? FileManager.default.removeItem(at: macHome)
			try? FileManager.default.removeItem(at: phoneHome)
		}

		await mac.createVault(name: "personal", passphrase: "made-up-mac-pass", useKeychain: false)
		#expect(mac.phase == .unlocked)
		#expect(await mac.add(title: "Example login", kind: .login, fields: ["username": "demo"], password: "fake-pw"))
		await mac.sync()
		#expect(mac.errorMessage == nil)

		let tokenA = try #require(await phone.startNewDeviceEnrollment(vault: nil, passphrase: "made-up-phone-pass"))
		let (macSAS, tokenB) = try #require(await mac.authorizeDevice(tokenA: tokenA))
		let phoneSAS = try #require(await phone.confirmDevice(tokenB: tokenB, useKeychain: false))
		#expect(macSAS == phoneSAS)

		// Token B carried the relay, so the phone syncs without any relay settings.
		await phone.completeEnrollment()
		#expect(phone.phase == .unlocked)
		#expect(phone.errorMessage == nil)
		#expect(phone.items.map(\.displayTitle) == ["Example login"])
		let detail = try #require(await phone.detail(for: "Example login"))
		#expect(detail.passwords == ["fake-pw"])
		#expect(detail.fields["username"] == "demo")

		#expect(await phone.add(title: "Added on phone", kind: .note, fields: ["notes": "hello"], password: nil))
		await phone.sync()
		await mac.sync()
		#expect(Set(mac.items.map(\.displayTitle)) == ["Example login", "Added on phone"])
	}

	@Test func wrongPassphraseStaysLockedAndLockForgetsTheSession() async throws {
		let (state, home) = try Self.device("lock")
		defer { try? FileManager.default.removeItem(at: home) }
		await state.createVault(name: "personal", passphrase: "made-up-pass", useKeychain: false)
		#expect(await state.add(title: "Example", kind: .login, fields: [:], password: "fake"))

		state.lock()
		#expect(state.phase == .locked)
		#expect(state.items.isEmpty)
		#expect(await state.detail(for: "Example") == nil)  // the passphrase is gone

		await state.unlock(passphrase: "not-the-pass")
		#expect(state.phase == .locked)
		#expect(state.errorMessage != nil)

		await state.unlock(passphrase: "made-up-pass")
		#expect(state.phase == .unlocked)
		#expect(state.items.map(\.displayTitle) == ["Example"])
	}

	@Test func editChangesOnlyWhatWasSentAndRemoveDeletes() async throws {
		let (state, home) = try Self.device("edit")
		defer { try? FileManager.default.removeItem(at: home) }
		await state.createVault(name: "personal", passphrase: "made-up-pass", useKeychain: false)
		#expect(
			await state.add(
				title: "Example", kind: .login, fields: ["username": "a", "totp": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"], password: "old"))

		#expect(await state.edit(title: "Example", kind: .card, fields: ["username": "b", "password": "new"]))
		let edited = try #require(await state.detail(for: "Example"))
		#expect(edited.kind == .card)
		#expect(edited.fields["username"] == "b")
		#expect(edited.passwords == ["new"])
		#expect(edited.totpSecret == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")

		#expect(await state.remove(title: "Example"))
		#expect(state.items.isEmpty)
	}

	@Test func groupsOneTimeCodes() {
		#expect(OneTimeCodeRow.grouped("123456") == "123 456")
		#expect(OneTimeCodeRow.grouped("12345678") == "1234 5678")
		#expect(OneTimeCodeRow.grouped("1234567") == "1234567")
	}
}
