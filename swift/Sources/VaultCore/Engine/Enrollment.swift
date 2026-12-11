import Foundation

// Device enrollment, cross-user sharing, recovery escrow and keystore management
//. The token handshakes run before a session exists, so those
// entry points are static and work directly on the store.

extension VaultEngine {
	// MARK: - SAS

	public static let sasV2Domain = Data("credvault/sas/v2".utf8)

	// 6-digit short authentication string over (enroller signing key, new device
	// signing key). Legacy v1 pairing code.
	static func sas(_ a: Data, _ b: Data) -> String {
		let h = VaultCrypto.sha256(a + b)
		let n = (UInt32(h[0]) << 24 | UInt32(h[1]) << 16 | UInt32(h[2]) << 8 | UInt32(h[3])) % 1_000_000
		let s = String(n)
		return String(repeating: "0", count: 6 - s.count) + s
	}

	// v2 pairing code binding all three new-device public keys (sign, enc, pq)
	// plus the enroller's signing key so stripping or swapping encPub/pqPub breaks the match.
	public static func sasV2(
		enrollerSignPub: Data, newDeviceSignPub: Data, newDeviceEncPub: Data, newDevicePqPub: Data?
	) -> String {
		let pq = newDevicePqPub ?? Data()
		var input = Data()
		input.reserveCapacity(
			sasV2Domain.count + 4 + enrollerSignPub.count + 4 + newDeviceSignPub.count
				+ 4 + newDeviceEncPub.count + 4 + pq.count)
		input.append(sasV2Domain)
		input.appendLengthPrefixed(enrollerSignPub)
		input.appendLengthPrefixed(newDeviceSignPub)
		input.appendLengthPrefixed(newDeviceEncPub)
		input.appendLengthPrefixed(pq)
		let h = VaultCrypto.sha256(input)
		let n = (UInt32(h[0]) << 24 | UInt32(h[1]) << 16 | UInt32(h[2]) << 8 | UInt32(h[3])) % 1_000_000
		let s = String(n)
		return String(repeating: "0", count: 6 - s.count) + s
	}

	public func enrollmentSas(newDeviceSignPub: String) -> String {
		Self.sas(pub.deviceSign, Data(base64: newDeviceSignPub))
	}

	public func enrollmentSas(for token: TokenA) -> String {
		if let pqPub = token.pqPub {
			return Self.sasV2(
				enrollerSignPub: pub.deviceSign, newDeviceSignPub: Data(base64: token.signPub),
				newDeviceEncPub: Data(base64: token.encPub), newDevicePqPub: Data(base64: pqPub))
		}
		return Self.sas(pub.deviceSign, Data(base64: token.signPub))
	}

	public func enrollmentSas(for invite: InviteToken) -> String {
		if let pqPub = invite.devicePqPub {
			return Self.sasV2(
				enrollerSignPub: pub.deviceSign, newDeviceSignPub: Data(base64: invite.deviceSignPub),
				newDeviceEncPub: Data(base64: invite.deviceEncPub), newDevicePqPub: Data(base64: pqPub))
		}
		return Self.sas(pub.deviceSign, Data(base64: invite.deviceSignPub))
	}

	static func validateIncomingTokenA(_ a: TokenA) throws {
		if a.pqPub != nil || a.sig != nil {
			guard a.pqPub != nil else { throw VaultError.notAuthorized("TokenA carries a signature without a PQ public key") }
			guard a.sig != nil else { throw VaultError.notAuthorized("v2 TokenA is missing its self-signature") }
			guard a.verifySelfSignature() else { throw VaultError.notAuthorized("TokenA self-signature verification failed") }
		}
	}

	static func validateIncomingInvite(_ invite: InviteToken) throws {
		if invite.devicePqPub != nil || invite.sig != nil {
			guard invite.devicePqPub != nil else { throw VaultError.notAuthorized("InviteToken carries a signature without a PQ public key") }
			guard invite.sig != nil else { throw VaultError.notAuthorized("v2 InviteToken is missing its self-signature") }
			guard invite.verifySelfSignature() else { throw VaultError.notAuthorized("InviteToken self-signature verification failed") }
		}
	}

	static func persistRelay(_ store: Store, _ relay: RelayInfo?) throws {
		guard let relay else { return }
		// The meta table is plaintext: never persist bearer secrets.
		try store.setMeta("relayInfo", RelayInfo(url: relay.url, accessId: relay.accessId).json.stringify())
	}

	public static func savedRelay(_ store: Store) throws -> RelayInfo? {
		try store.meta("relayInfo").flatMap { try? JSONValue.parse($0) }.flatMap { RelayInfo(json: $0) }
	}

	private static func proveDevice(_ chain: [LogEntry], userId: String, deviceId: String, signPriv: SecureBytes) throws -> LogEntry {
		try signedEntry(chain, .proveDevice(userId: userId, deviceId: deviceId), signerId: deviceId, kind: .device, priv: signPriv)
	}

	private static func privJSON(_ pairs: [(String, Data)]) -> Data {
		JSONValue.object(pairs.map { JSONMember($0.0, .string($0.1.base64)) }).serialized()
	}

	// MARK: - device enrollment

	// `auth` on the new device: create device keys sealed under the account key and
	// emit Token A. The user identity keys arrive later in Token B.
	public static func authNewDevice(store: Store, password: Data, kdf: KdfParams? = nil) throws -> TokenA {
		guard try !isInitialized(store) else { throw VaultError.invalidArgument("vault already initialized on this device") }
		let params = kdf ?? .defaultParams()
		let derived = try PasswordKDF.deriveKeys(password: password, params: params)
		let sign = VaultCrypto.generateEd25519()
		let enc = VaultCrypto.generateX25519()
		let pq = try VaultCrypto.generateXWing()
		var pqPriv = pq.privateKey
		defer { SecureBytes.wipe(&pqPriv) }
		let deviceId = AuthLog.deviceId(ofSignPub: sign.publicKey.base64)
		var pendingPlain = privJSON([
			("deviceSign", sign.privateKey), ("deviceEnc", enc.privateKey), ("devicePq", pqPriv),
		])
		defer { SecureBytes.wipe(&pendingPlain) }
		let blob = try derived.accountKey.withData {
			try VaultCrypto.aeadEncrypt(key: $0, plaintext: pendingPlain)
		}
		try store.transaction {
			try store.setMeta("pending", "1")
			try store.setMeta("deviceId", deviceId)
			try store.setMeta("kdfParams", params.json.stringify())
			try store.setMeta("deviceSignPub", sign.publicKey.base64)
			try store.setMeta("deviceEncPub", enc.publicKey.base64)
			try store.setMeta("devicePqPub", pq.publicKey.base64)
			try store.setMeta("pendingPriv", VaultCrypto.encodeBox(blob).json.stringify())
		}
		return try TokenA.signed(
			signPub: sign.publicKey, encPub: enc.publicKey, pqPub: pq.publicKey, signPriv: sign.privateKey)
	}

	// `device-add` on an authorized device: sign add-device, seal every vault key and
	// the user identity keys to the new device, build Token B.
	public func deviceAdd(_ a: TokenA, relay: RelayInfo? = nil) throws -> TokenB {
		try Self.validateIncomingTokenA(a)
		let newEncPub = Data(base64: a.encPub)
		let m = try AuthLog.replay(try store.authLog(), expectedVaultId: vaultId)
		guard let me = AuthLog.activeDeviceMember(m, deviceId), me.userId == userId else {
			throw VaultError.notAuthorized("this device is not authorized to enroll another")
		}
		let chain = try store.authLog()
		try store.appendAuthEntry(
			try Self.signedEntry(
				chain,
				.addDevice(
					userId: userId, deviceId: a.deviceId, deviceSignPub: a.signPub,
					deviceEncPub: a.encPub, devicePqPub: a.pqPub, createdAtMs: AuthLog.validCreatedAtMs(clock.currentMillis())),
				signerId: deviceId, kind: .device, priv: priv.deviceSign))

		var grants = OrderedMap<String, SealedGrant>()
		for (commit, key) in keys.sorted(by: { jsLess($0.key, $1.key) }) {
			grants[commit] = SealedGrant(try key.withData { try SealedBoxes.seal($0, to: newEncPub) })
		}
		var userPrivJSON = Self.privJSONData([("userSign", priv.userSign), ("userEnc", priv.userEnc)])
		defer { SecureBytes.wipe(&userPrivJSON) }
		let userPriv = SealedGrant(try SealedBoxes.seal(userPrivJSON, to: newEncPub))
		return TokenB(
			vaultId: vaultId, userId: userId, authLog: try store.authLog(), rotations: try loadRotations(),
			epochGrants: grants, userPriv: userPriv, relay: relay)
	}

	static func privJSONData(_ p: [(String, SecureBytes)]) -> Data {
		JSONValue.object(p.map { JSONMember($0.0, .string($0.1.data.base64)) }).serialized()
	}

	// `device-confirm` on the new device. Returns the SAS for mutual verification.
	// Note: enrolling a PQ device requires an upgraded (v2) authorizing device running `device-add`;
	// a legacy authorizer strips `pqPub` from `add-device` and will be rejected here.
	public static func deviceConfirm(store: Store, password: Data, token: TokenB, keystore: PlatformKeyStore? = nil) async throws -> String {
		guard try store.meta("pending") == "1" else { throw VaultError.invalidArgument("run `vault auth` first on this device") }
		guard let kj = try? JSONValue.parse(try requireMeta(store, "kdfParams")) else { throw VaultError.corrupt("kdfParams") }
		let derived = try PasswordKDF.deriveKeys(password: password, params: try KdfParams(json: kj))
		let deviceId = try requireMeta(store, "deviceId")
		let deviceEncPubB64 = try requireMeta(store, "deviceEncPub")
		let deviceEncPub = Data(base64: deviceEncPubB64)
		let deviceSignPubB64 = try requireMeta(store, "deviceSignPub")
		let localPqPubB64 = try store.meta("devicePqPub")

		var deviceSign = Data(), deviceEnc = Data(), devicePq = Data()
		defer {
			SecureBytes.wipe(&deviceSign)
			SecureBytes.wipe(&deviceEnc)
			SecureBytes.wipe(&devicePq)
		}
		do {
			guard let bj = try? JSONValue.parse(try requireMeta(store, "pendingPriv")), let box = EncodedBox(json: bj) else { throw VaultError.corrupt("pendingPriv") }
			var pt = try derived.accountKey.withData { try VaultCrypto.aeadDecrypt(key: $0, box: VaultCrypto.decodeBox(box)) }
			defer { SecureBytes.wipe(&pt) }
			let o = try JSONValue.parse(pt)
			deviceSign = Data(base64: o["deviceSign"]?.string ?? "")
			deviceEnc = Data(base64: o["deviceEnc"]?.string ?? "")
			if let pqField = o["devicePq"] {
				guard let pqB64 = pqField.string else { throw VaultError.corrupt("pendingPriv") }
				devicePq = Data(base64: pqB64)
				guard devicePq.count == VaultCrypto.xWingPrivateKeySize, devicePq.base64 == pqB64,
					let derivedPqPub = try? VaultCrypto.xWingPublicKey(fromIntegrityChecked: devicePq)
				else { throw VaultError.corrupt("pendingPriv") }
				guard let localPqPubB64 else {
					throw VaultError.corrupt("missing devicePqPub")
				}
				guard localPqPubB64 == derivedPqPub.base64 else {
					throw VaultError.corrupt("devicePqPub")
				}
			} else if localPqPubB64 != nil {
				throw VaultError.corrupt("missing devicePq in pendingPriv")
			}
		} catch let err as VaultError {
			throw err
		} catch { throw VaultError.incorrectPassphrase }

		let m = try AuthLog.replay(token.authLog, expectedVaultId: token.vaultId)
		guard m.vaultId == token.vaultId else { throw VaultError.corrupt("auth log vault does not match the enrollment token") }
		// Assert all three keys in the auth log match this device's local keys so a MITM
		// stripping pqPub or swapping encPub/pqPub on the pairing channel is hard-rejected.
		guard let owner = m.members[token.userId], owner.active, let enrolled = owner.pendingDevices[deviceId],
			enrolled.signPub == deviceSignPubB64, enrolled.encPub == deviceEncPubB64
		else {
			throw VaultError.notAuthorized("auth log does not authorize this device")
		}
		if enrolled.pqPub != localPqPubB64 {
			if localPqPubB64 != nil && enrolled.pqPub == nil {
				throw VaultError.notAuthorized(
					"auth log is missing this device's PQ public key; upgrade the authorizing device before running device-add (or check for a stripped pairing token)")
			}
			throw VaultError.notAuthorized("auth log device PQ public key does not match this device")
		}
		// Derive the SAS ourselves; echoing a token-supplied string would let a forged
		// Token B pick it and defeat the comparison.
		guard let enroller = enrolled.enrolledByDeviceId, let enrollerKey = m.deviceKeys[enroller] else {
			throw VaultError.notAuthorized("auth log does not name the enrolling device")
		}
		let sas: String
		if let localPqPubB64 {
			sas = Self.sasV2(
				enrollerSignPub: enrollerKey, newDeviceSignPub: Data(base64: deviceSignPubB64),
				newDeviceEncPub: deviceEncPub, newDevicePqPub: Data(base64: localPqPubB64))
		} else {
			sas = Self.sas(enrollerKey, Data(base64: deviceSignPubB64))
		}

		var userPrivPlain: Data
		switch token.userPriv {
		case .v1:
			guard let userPrivBox = token.userPriv.sealedBox else { throw VaultCryptoError.invalidEnvelope }
			userPrivPlain = try SealedBoxes.unseal(userPrivBox, priv: deviceEnc, pub: deviceEncPub)
		case .v2:
			guard let env = token.userPriv.v2Envelope, !devicePq.isEmpty else { throw VaultCryptoError.invalidEnvelope }
			let ctx = SealContext(purpose: .userPriv, vaultId: token.vaultId, recipientId: deviceId, epoch: 0)
			userPrivPlain = try SealedBoxes.unsealV2(env, priv: devicePq, context: ctx)
		}
		defer { SecureBytes.wipe(&userPrivPlain) }
		let up = try JSONValue.parse(userPrivPlain)
		var userSign = Data(base64: up["userSign"]?.string ?? ""), userEnc = Data(base64: up["userEnc"]?.string ?? "")
		defer {
			SecureBytes.wipe(&userSign)
			SecureBytes.wipe(&userEnc)
		}

		let proof = try proveDevice(token.authLog, userId: token.userId, deviceId: deviceId, signPriv: SecureBytes(deviceSign))
		guard AuthLog.activeDeviceMember(try AuthLog.replay(token.authLog + [proof], expectedVaultId: token.vaultId), deviceId) != nil else {
			throw VaultError.notAuthorized("auth log does not authorize this device")
		}

		let (wrap, wm) = try await createWrapKey(derived.accountKey, keystore: keystore)
		var pairs: [(String, Data)] = [
			("userSign", userSign), ("userEnc", userEnc), ("deviceSign", deviceSign), ("deviceEnc", deviceEnc),
		]
		if !devicePq.isEmpty { pairs.append(("devicePq", devicePq)) }
		let enc = try wrap.withData { try sealPriv(pairs, under: $0) }
		try store.transaction {
			try store.setMeta("vaultId", token.vaultId)
			try store.setMeta("userId", token.userId)
			try store.setMeta("userSignPub", owner.signPub)
			try store.setMeta("userEncPub", owner.encPub)
			try persistWrapMeta(store, wm)
			try store.setMeta("encPrivKeys", enc)
			for e in token.authLog { try store.appendAuthEntry(e) }
			try store.appendAuthEntry(proof)
			for r in token.rotations { try store.putRotation(epoch: r.epoch, deviceId: r.deviceId, record: r.serialized) }
			try store.setMeta("selfEpochGrants", JSONValue.object(token.epochGrants.map { JSONMember($0.key, $0.value.json) }).stringify())
			try persistRelay(store, token.relay)
			// The pre-enrollment private keys were sealed under the bare account key. Left
			// behind, a brute-forced passphrase would yield them and bypass the keystore
			// second factor that now wraps `encPrivKeys`.
			try store.deleteMeta("pendingPriv")
			try store.setMeta("pending", "0")
		}
		return sas
	}

	static func persistWrapMeta(_ store: Store, _ w: WrapMeta) throws {
		try store.setMeta("keystoreProvider", w.provider)
		try store.setMeta("keystoreId", w.id)
		try store.setMeta("keystoreKeyMode", w.keyMode)
	}

	struct KeystoreBinding: Equatable {
		var provider: String?
		var id: String?
	}

	// Which keystore item (if any) the at-rest private keys are wrapped under.
	static func keystoreBinding(_ store: Store) throws -> KeystoreBinding {
		KeystoreBinding(provider: try store.meta("keystoreProvider"), id: try store.meta("keystoreId"))
	}

	// MARK: - cross-user sharing

	// `invite` on the joining person's device: fresh user identity + first device.
	// Prerequisite: the vault admin running `share` must be upgraded to a PQ-capable (v2)
	// client before exchanging this invite, so both sides derive the v2 SAS over all three
	// device public keys (an unupgraded v1 admin computes a v1 SAS that will not match).
	public static func inviteInit(store: Store, password: Data, kdf: KdfParams? = nil) throws -> InviteToken {
		guard try !isInitialized(store) else { throw VaultError.invalidArgument("vault already initialized on this device") }
		let params = kdf ?? .defaultParams()
		let derived = try PasswordKDF.deriveKeys(password: password, params: params)
		let us = VaultCrypto.generateEd25519(), ue = VaultCrypto.generateX25519()
		let ds = VaultCrypto.generateEd25519(), de = VaultCrypto.generateX25519()
		let dpq = try VaultCrypto.generateXWing()
		var dpqPriv = dpq.privateKey
		defer { SecureBytes.wipe(&dpqPriv) }
		let userId = AuthLog.deviceId(ofSignPub: us.publicKey.base64)
		let deviceId = AuthLog.deviceId(ofSignPub: ds.publicKey.base64)
		let sealed = try derived.accountKey.withData {
			try sealPriv(
				[
					("userSign", us.privateKey), ("userEnc", ue.privateKey),
					("deviceSign", ds.privateKey), ("deviceEnc", de.privateKey),
					("devicePq", dpqPriv),
				], under: $0)
		}
		try store.transaction {
			try store.setMeta("pending", "invite")
			try store.setMeta("kdfParams", params.json.stringify())
			try store.setMeta("userId", userId)
			try store.setMeta("deviceId", deviceId)
			try store.setMeta("userSignPub", us.publicKey.base64)
			try store.setMeta("userEncPub", ue.publicKey.base64)
			try store.setMeta("deviceSignPub", ds.publicKey.base64)
			try store.setMeta("deviceEncPub", de.publicKey.base64)
			try store.setMeta("devicePqPub", dpq.publicKey.base64)
			try store.setMeta("pendingInvitePriv", sealed)
		}
		return try InviteToken.signed(
			userSignPub: us.publicKey, userEncPub: ue.publicKey,
			deviceSignPub: ds.publicKey, deviceEncPub: de.publicKey,
			devicePqPub: dpq.publicKey, deviceSignPriv: ds.privateKey)
	}

	// `share` on an admin device: append a signed add-user, seal every epoch key to
	// the joiner's device, build the Join Token.
	public func shareVault(_ invite: InviteToken, role: Role = .member, relay: RelayInfo? = nil) throws -> JoinToken {
		try Self.validateIncomingInvite(invite)
		let m = try AuthLog.replay(try store.authLog(), expectedVaultId: vaultId)
		guard Self.isAdminDevice(m, deviceId) else { throw VaultError.notAuthorized("only admins may share a vault") }
		guard role == .member || role == .admin else {
			throw VaultError.invalidArgument("invalid role: \(role.rawValue) (expected \"member\" or \"admin\")")
		}
		let chain = try store.authLog()
		try store.appendAuthEntry(
			try Self.signedEntry(
				chain, .addUser(userId: invite.userId, userSignPub: invite.userSignPub, userEncPub: invite.userEncPub, role: role),
				signerId: deviceId, kind: .device, priv: priv.deviceSign))
		let joinerPub = Data(base64: invite.deviceEncPub)
		var grants = OrderedMap<String, SealedGrant>()
		for (commit, key) in keys.sorted(by: { jsLess($0.key, $1.key) }) {
			grants[commit] = SealedGrant(try key.withData { try SealedBoxes.seal($0, to: joinerPub) })
		}
		return JoinToken(vaultId: vaultId, userId: invite.userId, authLog: try store.authLog(), rotations: try loadRotations(), epochGrants: grants, relay: relay)
	}

	// `join` on the joiner's device: validate, append the joiner's own add-device +
	// proof, persist identity. Returns (userId, SAS).
	// Prerequisite: for PQ invites (`devicePqPub` present), the admin must have run a v2
	// PQ-capable `share` so both sides compute `sasV2`. Never fall back to v1 SAS here.
	public static func joinConfirm(
		store: Store, password: Data, token: JoinToken, keystore: PlatformKeyStore? = nil,
		now: @escaping @Sendable () -> Int64 = { HLCCodec.nowMillis() }
	) async throws -> (userId: String, sas: String) {
		guard try store.meta("pending") == "invite" else { throw VaultError.invalidArgument("run `vault invite` first on this device") }
		guard let kj = try? JSONValue.parse(try requireMeta(store, "kdfParams")) else { throw VaultError.corrupt("kdfParams") }
		let derived = try PasswordKDF.deriveKeys(password: password, params: try KdfParams(json: kj))
		let userId = try requireMeta(store, "userId")
		let deviceId = try requireMeta(store, "deviceId")
		let deviceSignPub = try requireMeta(store, "deviceSignPub")
		let deviceEncPub = try requireMeta(store, "deviceEncPub")
		let localPqPubB64 = try store.meta("devicePqPub")

		let priv: PrivKeys
		do {
			priv = try derived.accountKey.withData { try openPriv(try requireMeta(store, "pendingInvitePriv"), key: $0) }
		} catch let err as VaultError {
			throw err
		} catch { throw VaultError.incorrectPassphrase }
		if let pqPriv = priv.devicePq {
			let derivedPub = try pqPriv.withData { try VaultCrypto.xWingPublicKey(fromIntegrityChecked: $0) }
			guard let localPqPubB64 else { throw VaultError.corrupt("missing devicePqPub") }
			guard localPqPubB64 == derivedPub.base64 else { throw VaultError.corrupt("devicePqPub") }
		} else if localPqPubB64 != nil {
			throw VaultError.corrupt("missing devicePq in pendingInvitePriv")
		}

		let m = try AuthLog.replay(token.authLog, expectedVaultId: token.vaultId)
		guard m.vaultId == token.vaultId else { throw VaultError.corrupt("auth log vault does not match the join token") }
		guard let me = m.members[userId], me.active, me.signPub == (try requireMeta(store, "userSignPub")) else {
			throw VaultError.notAuthorized("join token does not grant this user membership")
		}
		guard let adder = me.addedByDeviceId, let adderKey = m.deviceKeys[adder] else {
			throw VaultError.notAuthorized("auth log does not name the admin device that added you")
		}
		let sas: String
		if let localPqPubB64 {
			sas = Self.sasV2(
				enrollerSignPub: adderKey, newDeviceSignPub: Data(base64: deviceSignPub),
				newDeviceEncPub: Data(base64: deviceEncPub), newDevicePqPub: Data(base64: localPqPubB64))
		} else {
			sas = Self.sas(adderKey, Data(base64: deviceSignPub))
		}

		let addDevice = try signedEntry(
			token.authLog,
			.addDevice(
				userId: userId, deviceId: deviceId, deviceSignPub: deviceSignPub,
				deviceEncPub: deviceEncPub, devicePqPub: localPqPubB64, createdAtMs: AuthLog.validCreatedAtMs(now())),
			signerId: userId, kind: .user, priv: priv.userSign)
		let proof = try proveDevice(token.authLog + [addDevice], userId: userId, deviceId: deviceId, signPriv: priv.deviceSign)
		// replay skips rather than throws on a rejected entry: check the outcome.
		let extended = try AuthLog.replay(token.authLog + [addDevice, proof], expectedVaultId: token.vaultId)
		guard extended.members[userId]?.active == true, extended.members[userId]?.devices[deviceId]?.signPub == deviceSignPub else {
			throw VaultError.notAuthorized("join token does not let this device join (was it already used?)")
		}

		let (wrap, wm) = try await createWrapKey(derived.accountKey, keystore: keystore)
		let enc = try wrap.withData { try sealPriv(priv, under: $0) }
		try store.transaction {
			for e in token.authLog { try store.appendAuthEntry(e) }
			try store.appendAuthEntry(addDevice)
			try store.appendAuthEntry(proof)
			for r in token.rotations { try store.putRotation(epoch: r.epoch, deviceId: r.deviceId, record: r.serialized) }
			try store.setMeta("vaultId", token.vaultId)
			try persistWrapMeta(store, wm)
			try store.setMeta("encPrivKeys", enc)
			try store.setMeta("selfEpochGrants", JSONValue.object(token.epochGrants.map { JSONMember($0.key, $0.value.json) }).stringify())
			try persistRelay(store, token.relay)
			try store.deleteMeta("pendingInvitePriv")  // see deviceConfirm
			try store.setMeta("pending", "0")
		}
		return (userId, sas)
	}

	// MARK: - recovery escrow

	static let orgPrincipal = "orgPublicKey"
	static func recoveryPrincipal(_ userId: String) -> String { "recovery:\(userId)" }

	private func signedGrant(_ principal: String, _ wrapped: String) throws -> GrantRow {
		let sig = try priv.deviceSign.withData {
			try VaultCrypto.sign(WireProtocol.grantBytes(teamId: vaultId, principal: principal, keyVersion: 0, wrapped: wrapped, signerId: deviceId), $0)
		}
		return GrantRow(principal: principal, keyVersion: 0, wrapped: wrapped, signerId: deviceId, sig: sig.base64)
	}

	// Read-back: a grant published by a since-removed device is still valid.
	private func verifiedLocalGrant(_ principal: String, _ m: Membership) throws -> GrantRow? {
		guard let g = try store.getGrant(teamId: vaultId, principal: principal, keyVersion: 0) else { return nil }
		return WireProtocol.grantVerifiable(teamId: vaultId, g, m) ? g : nil
	}

	// Mint the org keypair, announce its public half, contribute our own grant.
	// Returns the org PRIVATE key (base64) for offline custody; never persisted.
	public func recoveryEnable() throws -> String {
		let m = try membership()
		guard AuthLog.activeDeviceMember(m, deviceId)?.role == .owner else { throw VaultError.notAuthorized("only the owner may enable recovery escrow") }
		guard try verifiedLocalGrant(Self.orgPrincipal, m) == nil else { throw VaultError.invalidArgument("recovery escrow already enabled") }
		let org = VaultCrypto.generateX25519()
		try store.putGrant(teamId: vaultId, try signedGrant(Self.orgPrincipal, org.publicKey.base64))
		try contributeRecovery()
		return org.privateKey.base64
	}

	// Idempotent: seal our identity to the org key once escrow is enabled.
	public func contributeRecovery(membership known: Membership? = nil) throws {
		let m = try known ?? membership()
		guard let me = AuthLog.activeDeviceMember(m, deviceId), me.userId == userId else { return }
		guard let org = try verifiedLocalGrant(Self.orgPrincipal, m) else { return }
		if try verifiedLocalGrant(Self.recoveryPrincipal(userId), m) != nil { return }
		var material = Self.privJSONData([("userSign", priv.userSign), ("userEnc", priv.userEnc)])
		defer { SecureBytes.wipe(&material) }
		let sealed = SealedGrant(try SealedBoxes.seal(material, to: Data(base64: org.wrapped)))
		try store.putGrant(teamId: vaultId, try signedGrant(Self.recoveryPrincipal(userId), sealed.json.stringify()))
	}

	// Reconstruct a member's identity keys with the org private key.
	public func recoverUser(_ target: String, orgPrivate: String) throws -> String {
		let m = try membership()
		guard AuthLog.activeDeviceMember(m, deviceId)?.role == .owner else { throw VaultError.notAuthorized("only the owner may run recovery") }
		guard let org = try verifiedLocalGrant(Self.orgPrincipal, m) else { throw VaultError.invalidArgument("recovery escrow is not enabled") }
		guard let g = try verifiedLocalGrant(Self.recoveryPrincipal(target), m) else {
			throw VaultError.notFound("no recovery grant for \(target) (have they synced since escrow was enabled?)")
		}
		guard let sj = try? JSONValue.parse(g.wrapped), let sg = SealedGrant(json: sj), let box = sg.sealedBox,
			let pt = try? SealedBoxes.unseal(box, priv: Data(base64: orgPrivate), pub: Data(base64: org.wrapped))
		else { throw VaultError.notAuthorized("recovery failed: org key does not match, or the grant is corrupt") }
		return String(decoding: pt, as: UTF8.self)
	}

	// Owner-assisted recovery: enroll a fresh device (the member's Token A) for a
	// locked-out member. This owner device signs the add-device (the auth log admits
	// an owner device enrolling for another member), seals every epoch key it holds
	// and the member's escrowed identity keys to the new device, and returns a
	// Token B for `device-confirm`. The recovered keys never leave this process.
	public func recoverDevice(_ target: String, orgPrivate: String, token a: TokenA, relay: RelayInfo? = nil) throws -> TokenB {
		try Self.validateIncomingTokenA(a)
		let m = try membership()
		guard AuthLog.activeDeviceMember(m, deviceId)?.role == .owner else { throw VaultError.notAuthorized("only the owner may run recovery") }
		guard let member = m.members[target], member.active else { throw VaultError.notFound("\(target) is not an active member") }
		var material = Data(try recoverUser(target, orgPrivate: orgPrivate).utf8)
		defer { SecureBytes.wipe(&material) }
		guard let o = try? JSONValue.parse(material),
			let signPub = try? VaultCrypto.ed25519PublicKey(fromSeed: Data(base64: o["userSign"]?.string ?? "")),
			let encPub = try? VaultCrypto.x25519PublicKey(fromSeed: Data(base64: o["userEnc"]?.string ?? "")),
			signPub.base64 == member.signPub, encPub.base64 == member.encPub
		else { throw VaultError.corrupt("recovered identity keys do not match \(target)'s public keys in the auth log") }

		let newEncPub = Data(base64: a.encPub)
		try store.appendAuthEntry(
			try Self.signedEntry(
				try store.authLog(),
				.addDevice(
					userId: target, deviceId: a.deviceId, deviceSignPub: a.signPub,
					deviceEncPub: a.encPub, devicePqPub: a.pqPub, createdAtMs: AuthLog.validCreatedAtMs(clock.currentMillis())),
				signerId: deviceId, kind: .device, priv: priv.deviceSign))
		var grants = OrderedMap<String, SealedGrant>()
		for (commit, key) in keys.sorted(by: { jsLess($0.key, $1.key) }) {
			grants[commit] = SealedGrant(try key.withData { try SealedBoxes.seal($0, to: newEncPub) })
		}
		return TokenB(
			vaultId: vaultId, userId: target, authLog: try store.authLog(), rotations: try loadRotations(),
			epochGrants: grants, userPriv: SealedGrant(try SealedBoxes.seal(material, to: newEncPub)), relay: relay)
	}

	// MARK: - keystore second factor

	public struct KeystoreStatus: Sendable, Equatable {
		public var provider: String?
		public var isProtected: Bool
		public var keyMode: String?
	}

	public static func keystoreStatus(_ store: Store) throws -> KeystoreStatus {
		let p = try store.meta("keystoreProvider").flatMap { $0.isEmpty ? nil : $0 }
		return KeystoreStatus(provider: p, isProtected: p != nil, keyMode: try store.meta("keystoreKeyMode").flatMap { $0.isEmpty ? nil : $0 })
	}

	// Re-wrap the at-rest private keys with (enable) or without (disable) the OS
	// keystore. Old DUK is deleted only after the new state commits.
	public static func setKeystore(store: Store, password: Data, enable: Bool, keystore: PlatformKeyStore?) async throws -> String {
		guard try isInitialized(store) else { throw VaultError.notInitialized }
		if enable, keystore == nil { throw VaultError.invalidArgument("no OS keystore is available on this platform") }
		if enable, let k = keystore, !(await k.available()) { throw VaultError.keystoreUnavailable(k.name) }
		guard let kj = try? JSONValue.parse(try requireMeta(store, "kdfParams")) else { throw VaultError.corrupt("kdfParams") }
		let derived = try PasswordKDF.deriveKeys(password: password, params: try KdfParams(json: kj))

		return try await store.withKeyWrapLock {
			guard try isInitialized(store) else { throw VaultError.notInitialized }
			let binding = try keystoreBinding(store)
			let oldProvider = binding.provider, oldId = binding.id
			let sealedBefore = try requireMeta(store, "encPrivKeys")
			let current = try await openWrapKey(store, derived.accountKey, keystore: keystore)
			let priv: PrivKeys
			do { priv = try current.withData { try openPriv(sealedBefore, key: $0) } }
			catch let err as VaultError { throw err }
			catch { throw VaultError.incorrectPassphrase }
			let (wrap, meta) = enable ? try await createWrapKey(derived.accountKey, keystore: keystore) : (derived.accountKey, WrapMeta())
			do {
				let resealed = try wrap.withData { try sealPriv(priv, under: $0) }
				try store.transaction(immediate: true) {
					// Compare-and-swap: the keys were read before the awaits above. If a writer the
					// lock could not see (a pq-upgrade through another path to this file) changed
					// them since, writing this snapshot back would drop its update.
					guard try store.meta("encPrivKeys") == sealedBefore, try keystoreBinding(store) == binding else {
						throw VaultError.concurrentUpdate("the device's private keys")
					}
					try persistWrapMeta(store, meta)
					try store.setMeta("encPrivKeys", resealed)
				}
			} catch {
				// Nothing references the key just created: remove it rather than leak it.
				if enable, !meta.id.isEmpty, meta.id != oldId, let ks = keystore { try? await ks.delete(id: meta.id) }
				throw error
			}
			if let op = oldProvider, !op.isEmpty, let oid = oldId, let ks = keystore, ks.name == op, oid != meta.id { try await ks.delete(id: oid) }
			let now = try store.meta("keystoreProvider") ?? ""
			return now.isEmpty ? "none" : now
		}
	}
}
