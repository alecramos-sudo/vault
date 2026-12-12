// The app's single source of truth, kept as thin as the Mac app's: every action is a
// command run in-process against the linked engine, and only what the UI shows is
// cached. The passphrase is held in memory while unlocked and handed to each
// (stateless) command as a value. Locking clears it, the item cache and the Face ID
// session; the app locks when it leaves the foreground and after a period of no touches.

import Foundation
import LocalAuthentication
import Observation
import VaultPlatformDarwin

@MainActor
@Observable
final class AppState {
	enum Phase: Equatable {
		case locked
		case unlocking
		case unlocked
	}

	var phase: Phase = .locked
	var items: [ItemSummary] = []
	var errorMessage: String?
	var syncStatus = "Not synced"
	var isSyncing = false
	private(set) var vaults: [String] = []
	private(set) var selectedVault: String?  // nil → the engine default ("personal")

	// Set after a passphrase unlock when Face ID unlock is available but not on yet.
	var offerFaceID = false
	private var faceIDRevision = 0

	let relay: RelaySettings
	@ObservationIgnored private let faceID: FaceIDUnlockStore
	@ObservationIgnored private var faceIDAutoArmed = true
	@ObservationIgnored private let cli: VaultCLI
	@ObservationIgnored private var passphrase = ""  // session only; cleared on lock
	@ObservationIgnored private var lastActivity = Date.now
	@ObservationIgnored private var idleTask: Task<Void, Never>?

	init(cli: VaultCLI = VaultCLI(), relay: RelaySettings? = nil, faceID: FaceIDUnlockStore = FaceIDUnlockStore()) {
		self.cli = cli
		self.relay = relay ?? RelaySettings()
		self.faceID = faceID
	}

	// nil selects the engine default.
	var currentVault: String { selectedVault ?? "personal" }

	var faceIDEnabled: Bool {
		_ = faceIDRevision
		return faceID.isEnabled(vault: currentVault)
	}

	// Lock after this long without a touch while unlocked.
	static var idleTimeout: TimeInterval {
		#if DEBUG
			// `-VaultIdleTimeout <seconds>` shortens it for Simulator checks.
			let override = UserDefaults.standard.double(forKey: "VaultIdleTimeout")
			if override > 0 { return override }
		#endif
		return 5 * 60
	}

	func select(vault name: String?) {
		selectedVault = name
		cli.vaultName = name
	}

	func loadVaults() async {
		do {
			vaults = try await cli.run(["vaults"], as: VaultsResponse.self).vaults
			if selectedVault == nil || !vaults.contains(selectedVault ?? "") { select(vault: vaults.first) }
		} catch {
			vaults = []
			report(error)
		}
	}

	// Verify the passphrase by listing items; keep it only on success. A vault sealed to
	// the Secure Enclave asks for Face ID once here, and that verified context covers
	// every command until the app locks.
	func unlock(passphrase candidate: String, verified context: LAContext? = nil) async {
		phase = .unlocking
		errorMessage = nil
		do {
			try await beginBiometricSessionIfNeeded(using: context)
			let list = try await cli.run(["list"], secrets: [candidate], as: ListResponse.self)
			passphrase = candidate
			items = list.items
			enterUnlocked()
			if context == nil, FaceIDUnlockStore.biometryAvailable, !faceIDEnabled,
				!UserDefaults.standard.bool(forKey: declinedKey)
			{
				offerFaceID = true
			}
		} catch {
			lock()
			report(error)
		}
	}

	// The lock screen calls this once per lock; a cancelled prompt leaves the passphrase field.
	func consumeFaceIDAutoAttempt() -> Bool {
		guard faceIDAutoArmed, phase == .locked, faceIDEnabled else { return false }
		faceIDAutoArmed = false
		return true
	}

	func unlockWithFaceID() async {
		guard phase == .locked, faceIDEnabled else { return }
		faceIDAutoArmed = false
		errorMessage = nil
		let vault = currentVault
		let context = LAContext()
		do {
			try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Unlock \(vault)")
		} catch let error as LAError where [.userCancel, .appCancel, .systemCancel, .userFallback].contains(error.code) {
			return
		} catch {
			errorMessage = "\(Biometry.name) isn't available right now. Enter your passphrase."
			return
		}
		let saved: String
		do {
			saved = try faceID.read(vault: vault, context: context)
		} catch FaceIDUnlockStore.Failure.cancelled {
			return
		} catch {
			faceIDRevision += 1
			errorMessage = "\(Biometry.name) changed on this iPhone. Enter your passphrase, then turn \(Biometry.name) unlock back on in Settings."
			return
		}
		await unlock(passphrase: saved, verified: context)
	}

	func setFaceIDUnlock(_ on: Bool) {
		defer { faceIDRevision += 1 }
		offerFaceID = false
		guard on else {
			faceID.remove(vault: currentVault)
			return
		}
		guard phase == .unlocked, !passphrase.isEmpty else { return }
		do {
			try faceID.save(passphrase, vault: currentVault)
		} catch {
			report(error)
		}
	}

	func declineFaceIDOffer() {
		offerFaceID = false
		UserDefaults.standard.set(true, forKey: declinedKey)
	}

	private var declinedKey: String { "faceid-unlock.declined.\(currentVault)" }

	func lock() {
		idleTask?.cancel()
		idleTask = nil
		passphrase = ""
		items = []
		SecureEnclaveSession.end()
		offerFaceID = false
		faceIDAutoArmed = true
		phase = .locked
	}

	func noteActivity() { lastActivity = .now }

	private func enterUnlocked() {
		phase = .unlocked
		noteActivity()
		idleTask?.cancel()
		idleTask = Task { [weak self] in
			while !Task.isCancelled {
				try? await Task.sleep(for: .seconds(5))
				guard let self, self.phase == .unlocked else { return }
				if Date.now.timeIntervalSince(self.lastActivity) >= Self.idleTimeout {
					self.lock()
					return
				}
			}
		}
	}

	// A context that already passed Face ID (Face ID unlock) covers the enclave unseal too, so
	// the user sees one prompt.
	private func beginBiometricSessionIfNeeded(using verified: LAContext? = nil) async throws {
		let status = try await cli.run(["keystore", "status"], as: KeystoreStatus.self)
		guard status.provider == SecureEnclaveKeyStore.providerName else { return }
		if let verified {
			SecureEnclaveSession.begin(verified)
			return
		}
		let context = LAContext()
		context.localizedReason = "Unlock your vault"
		do {
			try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Unlock your vault")
		} catch {
			throw CLIError(message: "Face ID was cancelled, so the vault stays locked.")
		}
		SecureEnclaveSession.begin(context)
	}

	// Create a new vault (a personal team-of-one) under a local name, with the optional
	// Secure Enclave second factor (Keychain where the enclave can't mint a key).
	func createVault(name: String, passphrase pass: String, useKeychain: Bool) async {
		phase = .unlocking
		errorMessage = nil
		let previous = selectedVault
		select(vault: name)
		do {
			_ = try await cli.run(["init"] + (useKeychain ? ["--keychain"] : []), secrets: [pass], as: InitResponse.self)
			passphrase = pass
			try await beginBiometricSessionIfNeeded()
			await loadVaults()
			select(vault: name)
			await refresh()
			enterUnlocked()
		} catch {
			// The vault may not exist: never leave the picker pointing at it.
			select(vault: previous)
			lock()
			report(error)
		}
	}

	func refresh() async {
		do {
			items = try await cli.run(["list"], secrets: [passphrase], as: ListResponse.self).items
		} catch {
			report(error)
		}
	}

	func detail(for title: String) async -> ItemDetail? {
		do {
			// `--` ends option parsing, so a title like "--json" stays a positional.
			return try await cli.run(["get", "--", title], secrets: [passphrase], as: ItemDetail.self)
		} catch {
			report(error)
			return nil
		}
	}

	// Field values can hold secrets, so they travel as --field-stdin lines, never argv.
	@discardableResult
	func add(title: String, kind: ItemKind, fields: [String: String], password: String?) async -> Bool {
		var args = ["add", "--type", kind.rawValue]
		var secrets = [passphrase]
		let lines = fields.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }
		if !lines.isEmpty {
			args += ["--field-stdin", String(lines.count)]
			secrets += lines
		}
		if let password, !password.isEmpty {
			args.append("--password")
			secrets.append(password)
		}
		args += ["--", title]
		do {
			try await cli.run(args, secrets: secrets)
			await refresh()
			return true
		} catch {
			report(error)
			return false
		}
	}

	// Setting `password` here supersedes every live value, which also resolves a conflict.
	@discardableResult
	func edit(title: String, kind: ItemKind?, fields: [String: String]) async -> Bool {
		var args = ["edit"]
		var secrets = [passphrase]
		if let kind { args += ["--type", kind.rawValue] }
		let lines = fields.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }
		if !lines.isEmpty {
			args += ["--field-stdin", String(lines.count)]
			secrets += lines
		}
		args += ["--", title]
		do {
			try await cli.run(args, secrets: secrets)
			await refresh()
			return true
		} catch {
			report(error)
			return false
		}
	}

	@discardableResult
	func remove(title: String) async -> Bool {
		do {
			try await cli.run(["rm", "--", title], secrets: [passphrase])
			await refresh()
			return true
		} catch {
			report(error)
			return false
		}
	}

	// Without a relay set here the engine uses the one saved at enrollment (Token B).
	func sync() async {
		isSyncing = true
		defer { isSyncing = false }
		syncStatus = "Syncing…"
		do {
			let r = try await cli.run(
				["sync"] + relay.urlArgs, secrets: [passphrase], extraEnv: relay.credentialEnv, as: SyncResponse.self)
			var msg = "Pulled \(r.pulled), pushed \(r.pushed)"
			if let epoch = r.catchUpEpoch { msg += " · catch-up rotation → epoch \(epoch)" }
			syncStatus = msg
			await refresh()
		} catch {
			syncStatus = "Sync failed"
			report(error)
		}
	}

	// Turn on the OS keystore second factor for the unlocked vault.
	func enableKeystore() async -> String? {
		do {
			let r = try await cli.run(["keystore", "enable"], secrets: [passphrase], as: KeystoreEnableResponse.self)
			return r.provider
		} catch {
			report(error)
			return nil
		}
	}

	// This phone announces itself into a (possibly new) local vault: returns Token A to
	// show as a QR. The passphrase is kept for the confirm step.
	func startNewDeviceEnrollment(vault name: String?, passphrase candidate: String) async -> String? {
		errorMessage = nil
		let previous = selectedVault
		select(vault: name)
		do {
			let r = try await cli.run(["auth"], secrets: [candidate], as: AuthResponse.self)
			passphrase = candidate
			return r.tokenA
		} catch {
			select(vault: previous)
			report(error)
			return nil
		}
	}

	// An enrolled device authorizes a scanned Token A, yielding Token B and the SAS.
	// Relay coordinates are stamped into Token B so the new device can sync.
	func authorizeDevice(tokenA: String) async -> (sas: String, tokenB: String)? {
		errorMessage = nil
		do {
			let r = try await cli.run(
				["device-add", "--token", tokenA] + relay.urlArgs, secrets: [passphrase], extraEnv: relay.credentialEnv,
				as: AddDeviceResponse.self)
			return (r.sas, r.tokenB)
		} catch {
			report(error)
			return nil
		}
	}

	// The new device confirms Token B and builds its replica. Returns the SAS; the view
	// opens the vault with completeEnrollment() once the user has compared it.
	func confirmDevice(tokenB: String, useKeychain: Bool) async -> String? {
		errorMessage = nil
		do {
			let r = try await cli.run(
				["device-confirm", "--token", tokenB] + (useKeychain ? ["--keychain"] : []), secrets: [passphrase],
				as: ConfirmResponse.self)
			return r.sas
		} catch {
			report(error)
			return nil
		}
	}

	func completeEnrollment() async {
		do {
			try await beginBiometricSessionIfNeeded()
		} catch {
			lock()
			report(error)
			return
		}
		await loadVaults()
		enterUnlocked()
		await refresh()
		// Pull the history right away when Token B carried a relay.
		await sync()
	}

	func clearError() { errorMessage = nil }

	private func report(_ error: Error) {
		errorMessage = (error as? CLIError)?.message ?? error.localizedDescription
	}
}
