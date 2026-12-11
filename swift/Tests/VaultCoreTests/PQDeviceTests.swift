import Foundation
import Testing

@testable import VaultCommands
@testable import VaultCore

#if !os(Windows)
	@testable import VaultNet
#endif

#if canImport(CoreImage)
	import CoreImage
	import CoreImage.CIFilterBuiltins
#endif

#if canImport(Darwin)
	import Darwin
#elseif canImport(Glibc)
	import Glibc
#elseif canImport(Musl)
	import Musl
#endif

private let fastKdf = KdfParams.scrypt(salt: Data(repeating: 11, count: 16), n: 1024, r: 8, p: 1, length: 32)
private let pw = Data("pq-test-pw".utf8)

private func memStore() throws -> Store { try Store(path: ":memory:") }

private final class MemKeyStore: PlatformKeyStore, @unchecked Sendable {
	let name = "mem-pq"
	let bindingMode = "test"
	private let lock = NSLock()
	private var storage: [String: Data] = [:]
	var getDelayNs: UInt64 = 0
	var putDelayNs: UInt64 = 0
	// Run once, mid-call, to stand in for a writer the key-wrap lock cannot see.
	var onPut: (@Sendable () async throws -> Void)?
	var onGet: (@Sendable () async throws -> Void)?
	var items: [String: Data] { lock.withLock { storage } }
	func available() async -> Bool { true }
	func put(id: String, secret: Data) async throws {
		if putDelayNs > 0 { try await Task.sleep(nanoseconds: putDelayNs) }
		lock.withLock { storage[id] = secret }
		if let hook = lock.withLock({ () -> (@Sendable () async throws -> Void)? in defer { onPut = nil }; return onPut }) {
			try await hook()
		}
	}
	func get(id: String) async throws -> Data? {
		if getDelayNs > 0 { try await Task.sleep(nanoseconds: getDelayNs) }
		if let hook = lock.withLock({ () -> (@Sendable () async throws -> Void)? in defer { onGet = nil }; return onGet }) {
			try await hook()
		}
		return lock.withLock { storage[id] }
	}
	func delete(id: String) async throws { lock.withLock { storage[id] = nil } }
}

private actor Gate {
	private var isOpen = false
	private var waiters: [CheckedContinuation<Void, Never>] = []
	func open() {
		isOpen = true
		for w in waiters { w.resume() }
		waiters = []
	}
	func wait() async {
		if isOpen { return }
		await withCheckedContinuation { waiters.append($0) }
	}
}

private final class Flag: @unchecked Sendable {
	private let lock = NSLock()
	private var _done = false
	var done: Bool { lock.withLock { _done } }
	func mark() { lock.withLock { _done = true } }
}

private final class PubBox: @unchecked Sendable {
	private let lock = NSLock()
	private var _value: String?
	var value: String? { lock.withLock { _value } }
	func set(_ v: String) { lock.withLock { _value = v } }
}

// Build a legacy v1-style initialized store (no devicePq in encPrivKeys, no devicePqPub,
// no createdAtMs on add-device) to test upgrades and backward compatibility.
private func makeLegacyV1Store(
	path: String = ":memory:", password: Data = pw, keystore: PlatformKeyStore? = nil
) async throws -> (store: Store, vaultId: String, userId: String, deviceId: String, deviceSignPriv: Data, deviceEncPub: Data) {
	let store = try Store(path: path)
	let derived = try PasswordKDF.deriveKeys(password: password, params: fastKdf)
	let us = VaultCrypto.generateEd25519(), ue = VaultCrypto.generateX25519()
	let ds = VaultCrypto.generateEd25519(), de = VaultCrypto.generateX25519()
	let userId = AuthLog.deviceId(ofSignPub: us.publicKey.base64)
	let deviceId = AuthLog.deviceId(ofSignPub: ds.publicKey.base64)
	let vaultId = VaultCrypto.randomBytes(16).hex

	var chain: [LogEntry] = []
	chain.append(
		try AuthLog.makeEntry(
			parents: [],
			body: .genesis(vaultId: vaultId, userId: userId, userSignPub: us.publicKey.base64, userEncPub: ue.publicKey.base64),
			signerId: userId, signerKind: .user, signerPriv: us.privateKey))
	chain.append(
		try AuthLog.makeEntry(
			parents: AuthLog.heads(chain),
			body: .addDevice(userId: userId, deviceId: deviceId, deviceSignPub: ds.publicKey.base64, deviceEncPub: de.publicKey.base64),
			signerId: userId, signerKind: .user, signerPriv: us.privateKey))
	chain.append(
		try AuthLog.makeEntry(
			parents: AuthLog.heads(chain),
			body: .proveDevice(userId: userId, deviceId: deviceId),
			signerId: deviceId, signerKind: .device, signerPriv: ds.privateKey))

	let k1 = VaultCrypto.randomBytes(32)
	var clock = Clock(deviceId: deviceId)
	var grants = OrderedMap<String, SealedGrant>()
	grants[de.publicKey.base64] = SealedGrant(try SealedBoxes.seal(k1, to: de.publicKey))
	let rec = try Rotation.sign(
		RotationRecord(
			epoch: 1, baseEpoch: 0, hlc: try HLCCodec.encode(clock.tick()), deviceId: deviceId,
			keyCommit: Rotation.keyCommit(k1), grants: grants, observed: chain.map(\.hash), signerId: deviceId),
		deviceSignPriv: ds.privateKey)

	let (wrap, wm) = try await VaultEngine.createWrapKey(derived.accountKey, keystore: keystore)
	let encPriv = try wrap.withData {
		try VaultEngine.sealPriv(
			[
				("userSign", us.privateKey), ("userEnc", ue.privateKey),
				("deviceSign", ds.privateKey), ("deviceEnc", de.privateKey),
			], under: $0)
	}
	try store.transaction {
		try store.setMeta("vaultId", vaultId)
		try store.setMeta("userId", userId)
		try store.setMeta("deviceId", deviceId)
		try store.setMeta("kdfParams", fastKdf.json.stringify())
		try store.setMeta("userSignPub", us.publicKey.base64)
		try store.setMeta("userEncPub", ue.publicKey.base64)
		try store.setMeta("deviceSignPub", ds.publicKey.base64)
		try store.setMeta("deviceEncPub", de.publicKey.base64)
		try VaultEngine.persistWrapMeta(store, wm)
		try store.setMeta("encPrivKeys", encPriv)
		for e in chain { try store.appendAuthEntry(e) }
		try store.putRotation(epoch: rec.epoch, deviceId: rec.deviceId, record: rec.serialized)
	}
	return (store, vaultId, userId, deviceId, ds.privateKey, de.publicKey)
}

@Suite struct PQAuthLogTests {
	@Test func addDevicePqPubCreatedAtAndSetDevicePqReplayAndAuthority() throws {
		let ownerSign = VaultCrypto.generateEd25519(), ownerEnc = VaultCrypto.generateX25519()
		let dev1Sign = VaultCrypto.generateEd25519(), dev1Enc = VaultCrypto.generateX25519()
		let dev2Sign = VaultCrypto.generateEd25519(), dev2Enc = VaultCrypto.generateX25519()
		let bobSign = VaultCrypto.generateEd25519(), bobEnc = VaultCrypto.generateX25519()
		let bobDevSign = VaultCrypto.generateEd25519(), bobDevEnc = VaultCrypto.generateX25519()
		let pq1 = try VaultCrypto.generateXWing()
		let pq2 = try VaultCrypto.generateXWing()
		let pqRotated = try VaultCrypto.generateXWing()

		let vaultId = "0123456789abcdef0123456789abcdef"
		let ownerId = AuthLog.deviceId(ofSignPub: ownerSign.publicKey.base64)
		let dev1Id = AuthLog.deviceId(ofSignPub: dev1Sign.publicKey.base64)
		let dev2Id = AuthLog.deviceId(ofSignPub: dev2Sign.publicKey.base64)
		let bobId = AuthLog.deviceId(ofSignPub: bobSign.publicKey.base64)
		let bobDevId = AuthLog.deviceId(ofSignPub: bobDevSign.publicKey.base64)

		var chain: [LogEntry] = []
		func append(_ body: EntryBody, signerId: String, kind: SignerKind, priv: Data) throws -> LogEntry {
			let e = try AuthLog.makeEntry(
				parents: AuthLog.heads(chain), body: body, signerId: signerId, signerKind: kind, signerPriv: priv)
			chain.append(e)
			return e
		}

		_ = try append(
			.genesis(vaultId: vaultId, userId: ownerId, userSignPub: ownerSign.publicKey.base64, userEncPub: ownerEnc.publicKey.base64),
			signerId: ownerId, kind: .user, priv: ownerSign.privateKey)
		// dev1 enrolled with pqPub + createdAtMs
		_ = try append(
			.addDevice(
				userId: ownerId, deviceId: dev1Id, deviceSignPub: dev1Sign.publicKey.base64,
				deviceEncPub: dev1Enc.publicKey.base64, devicePqPub: pq1.publicKey.base64, createdAtMs: 1_700_000_000_000),
			signerId: ownerId, kind: .user, priv: ownerSign.privateKey)
		_ = try append(.proveDevice(userId: ownerId, deviceId: dev1Id), signerId: dev1Id, kind: .device, priv: dev1Sign.privateKey)

		// dev2 added WITHOUT pqPub (Stage A), still pending
		_ = try append(
			.addDevice(
				userId: ownerId, deviceId: dev2Id, deviceSignPub: dev2Sign.publicKey.base64,
				deviceEncPub: dev2Enc.publicKey.base64, createdAtMs: 1_700_000_005_000),
			signerId: dev1Id, kind: .device, priv: dev1Sign.privateKey)

		// Pending dev2 CANNOT set-device-pq before prove-device
		let pendingSet = try AuthLog.makeEntry(
			parents: AuthLog.heads(chain),
			body: .setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: pq2.publicKey.base64),
			signerId: dev2Id, signerKind: .device, signerPriv: dev2Sign.privateKey)
		#expect(AuthLog.admissible([pendingSet], existing: chain, expectedVaultId: vaultId).isEmpty)
		#expect(try AuthLog.replay(chain + [pendingSet], expectedVaultId: vaultId).members[ownerId]?.pendingDevices[dev2Id]?.pqPub == nil)

		// Prove dev2, then verify rejection rules before genuine set-device-pq
		_ = try append(.proveDevice(userId: ownerId, deviceId: dev2Id), signerId: dev2Id, kind: .device, priv: dev2Sign.privateKey)
		_ = try append(
			.addUser(userId: bobId, userSignPub: bobSign.publicKey.base64, userEncPub: bobEnc.publicKey.base64, role: .member),
			signerId: dev1Id, kind: .device, priv: dev1Sign.privateKey)
		_ = try append(
			.addDevice(userId: bobId, deviceId: bobDevId, deviceSignPub: bobDevSign.publicKey.base64, deviceEncPub: bobDevEnc.publicKey.base64),
			signerId: bobId, kind: .user, priv: bobSign.privateKey)
		_ = try append(.proveDevice(userId: bobId, deviceId: bobDevId), signerId: bobDevId, kind: .device, priv: bobDevSign.privateKey)

		let badPqDevSign = VaultCrypto.generateEd25519()
		let badCandidates: [LogEntry] = [
			// User key cannot sign set-device-pq
			try AuthLog.makeEntry(
				parents: AuthLog.heads(chain),
				body: .setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: pq2.publicKey.base64),
				signerId: ownerId, signerKind: .user, signerPriv: ownerSign.privateKey),
			// Sibling device of same user cannot sign set-device-pq for dev2
			try AuthLog.makeEntry(
				parents: AuthLog.heads(chain),
				body: .setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: pq2.publicKey.base64),
				signerId: dev1Id, signerKind: .device, signerPriv: dev1Sign.privateKey),
			// Owner device cannot sign set-device-pq for bob's device
			try AuthLog.makeEntry(
				parents: AuthLog.heads(chain),
				body: .setDevicePq(userId: bobId, deviceId: bobDevId, devicePqPub: pq2.publicKey.base64),
				signerId: dev1Id, signerKind: .device, signerPriv: dev1Sign.privateKey),
			// Wrong userId even when signed by dev2 itself
			try AuthLog.makeEntry(
				parents: AuthLog.heads(chain),
				body: .setDevicePq(userId: bobId, deviceId: dev2Id, devicePqPub: pq2.publicKey.base64),
				signerId: dev2Id, signerKind: .device, signerPriv: dev2Sign.privateKey),
			// Bad pqPub length (32 B, 1215 B, 1217 B, non-canonical base64)
			try AuthLog.makeEntry(
				parents: AuthLog.heads(chain),
				body: .setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: Data(repeating: 1, count: 32).base64),
				signerId: dev2Id, signerKind: .device, signerPriv: dev2Sign.privateKey),
			try AuthLog.makeEntry(
				parents: AuthLog.heads(chain),
				body: .setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: Data(repeating: 1, count: 1215).base64),
				signerId: dev2Id, signerKind: .device, signerPriv: dev2Sign.privateKey),
			try AuthLog.makeEntry(
				parents: AuthLog.heads(chain),
				body: .setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: Data(repeating: 1, count: 1217).base64),
				signerId: dev2Id, signerKind: .device, signerPriv: dev2Sign.privateKey),
			try AuthLog.makeEntry(
				parents: AuthLog.heads(chain),
				body: .setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: pq2.publicKey.base64 + "\n"),
				signerId: dev2Id, signerKind: .device, signerPriv: dev2Sign.privateKey),
			// Forged signature
			try AuthLog.makeEntry(
				parents: AuthLog.heads(chain),
				body: .setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: pq2.publicKey.base64),
				signerId: dev2Id, signerKind: .device, signerPriv: dev1Sign.privateKey),
			// add-device with bad pqPub length (same signing key in deviceId and deviceSignPub)
			try AuthLog.makeEntry(
				parents: AuthLog.heads(chain),
				body: .addDevice(
					userId: ownerId, deviceId: AuthLog.deviceId(ofSignPub: badPqDevSign.publicKey.base64),
					deviceSignPub: badPqDevSign.publicKey.base64,
					deviceEncPub: dev1Enc.publicKey.base64, devicePqPub: Data(repeating: 7, count: 64).base64),
				signerId: dev1Id, signerKind: .device, signerPriv: dev1Sign.privateKey),
		]
		for bad in badCandidates {
			#expect(AuthLog.admissible([bad], existing: chain, expectedVaultId: vaultId).isEmpty)
			let m = try AuthLog.replay(chain + [bad], expectedVaultId: vaultId)
			#expect(!m.appliedHashes.contains(AuthLog.entryHash(bad)))
		}

		// Genuine set-device-pq by dev2 succeeds and is admissible
		let goodSet = try AuthLog.makeEntry(
			parents: AuthLog.heads(chain),
			body: .setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: pq2.publicKey.base64),
			signerId: dev2Id, signerKind: .device, signerPriv: dev2Sign.privateKey)
		#expect(AuthLog.admissible([goodSet], existing: chain, expectedVaultId: vaultId) == [goodSet])
		chain.append(goodSet)

		// Subsequent set-device-pq rotates dev2's PQ key
		let rotatedSet = try append(
			.setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: pqRotated.publicKey.base64),
			signerId: dev2Id, kind: .device, priv: dev2Sign.privateKey)
		let m = try AuthLog.replay(chain, expectedVaultId: vaultId)
		#expect(m.members[ownerId]?.devices[dev1Id]?.pqPub == pq1.publicKey.base64)
		#expect(m.members[ownerId]?.devices[dev1Id]?.createdAtMs == 1_700_000_000_000)
		#expect(m.members[ownerId]?.devices[dev2Id]?.pqPub == pqRotated.publicKey.base64)
		#expect(m.members[ownerId]?.devices[dev2Id]?.createdAtMs == 1_700_000_005_000)
		#expect(m.appliedHashes.contains(rotatedSet.hash))

		// Concurrent set-device-pq forks converge deterministically regardless of arrival order
		let forkHead = AuthLog.heads(chain)
		let forkA = try AuthLog.makeEntry(
			parents: forkHead,
			body: .setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: try VaultCrypto.generateXWing().publicKey.base64),
			signerId: dev2Id, signerKind: .device, signerPriv: dev2Sign.privateKey)
		let forkB = try AuthLog.makeEntry(
			parents: forkHead,
			body: .setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: try VaultCrypto.generateXWing().publicKey.base64),
			signerId: dev2Id, signerKind: .device, signerPriv: dev2Sign.privateKey)
		let mAB = try AuthLog.replay(chain + [forkA, forkB], expectedVaultId: vaultId)
		let mBA = try AuthLog.replay(chain + [forkB, forkA], expectedVaultId: vaultId)
		#expect(mAB.members[ownerId]?.devices[dev2Id]?.pqPub == mBA.members[ownerId]?.devices[dev2Id]?.pqPub)

		// Removed device cannot publish set-device-pq even though its key remains in deviceKeys
		_ = try append(.removeDevice(userId: ownerId, deviceId: dev2Id), signerId: dev1Id, kind: .device, priv: dev1Sign.privateKey)
		let afterRemoval = try AuthLog.makeEntry(
			parents: AuthLog.heads(chain),
			body: .setDevicePq(userId: ownerId, deviceId: dev2Id, devicePqPub: pq1.publicKey.base64),
			signerId: dev2Id, signerKind: .device, signerPriv: dev2Sign.privateKey)
		#expect(AuthLog.admissible([afterRemoval], existing: chain, expectedVaultId: vaultId).isEmpty)

		// Malformed JSON shapes are rejected at parse
		let malformed: [String] = [
			#"{"parents":[],"body":{"type":"add-device","userId":"u","deviceId":"d","deviceSignPub":"s","deviceEncPub":"e","devicePqPub":123},"signerId":"u","signerKind":"user","sig":"x"}"#,
			#"{"parents":[],"body":{"type":"add-device","userId":"u","deviceId":"d","deviceSignPub":"s","deviceEncPub":"e","devicePqPub":null},"signerId":"u","signerKind":"user","sig":"x"}"#,
			#"{"parents":[],"body":{"type":"add-device","userId":"u","deviceId":"d","deviceSignPub":"s","deviceEncPub":"e","createdAtMs":-1},"signerId":"u","signerKind":"user","sig":"x"}"#,
			#"{"parents":[],"body":{"type":"add-device","userId":"u","deviceId":"d","deviceSignPub":"s","deviceEncPub":"e","createdAtMs":9007199254740992},"signerId":"u","signerKind":"user","sig":"x"}"#,
			#"{"parents":[],"body":{"type":"add-device","userId":"u","deviceId":"d","deviceSignPub":"s","deviceEncPub":"e","createdAtMs":"123"},"signerId":"u","signerKind":"user","sig":"x"}"#,
			#"{"parents":[],"body":{"type":"set-device-pq","userId":"u","deviceId":"d"},"signerId":"d","signerKind":"device","sig":"x"}"#,
		]
		for raw in malformed {
			#expect(LogEntry(json: try JSONValue.parse(raw)) == nil, "\(raw)")
		}
		// Boundary createdAtMs values (0 and 9_007_199_254_740_991) parse cleanly
		for ts in [Int64(0), AuthLog.maxCreatedAtMs] {
			let raw = #"{"parents":[],"body":{"type":"add-device","userId":"u","deviceId":"d","deviceSignPub":"s","deviceEncPub":"e","createdAtMs":\#(ts)},"signerId":"u","signerKind":"user","sig":"x"}"#
			#expect(LogEntry(json: try JSONValue.parse(raw)) != nil)
		}
	}

	@Test func typedImportRejectsMalformedPqAndOutOfRangeTimestamp() async throws {
		let store = try memStore()
		let initRes = try await VaultEngine.initialize(store: store, password: pw, kdf: fastKdf)
		let engine = try await VaultEngine.unlock(store: store, password: pw)
		let devSignPriv = await engine.priv.deviceSign.data

		let newDevSign = VaultCrypto.generateEd25519(), newDevEnc = VaultCrypto.generateX25519()
		let newDevId = AuthLog.deviceId(ofSignPub: newDevSign.publicKey.base64)
		let currentHeads = AuthLog.heads(try store.authLog())

		let nullPqBody = EntryBody(
			raw: .obj([
				"type": "add-device", "userId": .string(initRes.userId), "deviceId": .string(newDevId),
				"deviceSignPub": .string(newDevSign.publicKey.base64), "deviceEncPub": .string(newDevEnc.publicKey.base64),
				"devicePqPub": .null,
			]))
		let nullPqEntry = try AuthLog.makeEntry(
			parents: currentHeads, body: nullPqBody, signerId: initRes.deviceId, signerKind: .device, signerPriv: devSignPriv)

		let badTsEntry = try AuthLog.makeEntry(
			parents: currentHeads,
			body: .addDevice(
				userId: initRes.userId, deviceId: newDevId, deviceSignPub: newDevSign.publicKey.base64,
				deviceEncPub: newDevEnc.publicKey.base64, createdAtMs: AuthLog.maxCreatedAtMs + 1),
			signerId: initRes.deviceId, signerKind: .device, signerPriv: devSignPriv)

		let countBefore = try store.authCount()
		let importedBad = try await engine.importAuthAndRotations([nullPqEntry, badTsEntry], [])
		#expect(importedBad.auth == 0)
		#expect(try store.authCount() == countBefore)

		// Omitted devicePqPub remains valid on typed import
		let omittedPqEntry = try AuthLog.makeEntry(
			parents: currentHeads,
			body: .addDevice(
				userId: initRes.userId, deviceId: newDevId, deviceSignPub: newDevSign.publicKey.base64,
				deviceEncPub: newDevEnc.publicKey.base64),
			signerId: initRes.deviceId, signerKind: .device, signerPriv: devSignPriv)
		let importedGood = try await engine.importAuthAndRotations([omittedPqEntry], [])
		#expect(importedGood.auth == 1)
		#expect(try store.authCount() == countBefore + 1)
	}

	@Test func outOfRangeClockOmitsCreatedAtMsAcrossEnrollmentPaths() async throws {
		// initialize(now: { -1 }) succeeds (HLC clamps to 0), omits createdAtMs, and unlocks cleanly
		let sInit = try memStore()
		let rInit = try await VaultEngine.initialize(store: sInit, password: pw, kdf: fastKdf, now: { -1 })
		let unlockedInit = try await VaultEngine.unlock(store: sInit, password: pw, now: { -1 })
		let mInit = try await unlockedInit.membership()
		#expect(mInit.members[rInit.userId]?.devices[rInit.deviceId]?.createdAtMs == nil)
		try await unlockedInit.addItem(title: "ok", fields: [("k", "v")])

		for badNow in [Int64(-1), AuthLog.maxCreatedAtMs + 1] {
			let s1 = try memStore()
			let r1 = try await VaultEngine.initialize(store: s1, password: pw, kdf: fastKdf)
			let owner = try await VaultEngine.unlock(store: s1, password: pw, now: { badNow })

			// deviceAdd with out-of-range clock omits createdAtMs and persists cleanly
			let s2 = try memStore()
			let a2 = try VaultEngine.authNewDevice(store: s2, password: pw, kdf: fastKdf)
			let b2 = try await owner.deviceAdd(a2)
			#expect(try AuthLog.replay(b2.authLog, expectedVaultId: r1.vaultId).members[r1.userId]?.pendingDevices[a2.deviceId]?.createdAtMs == nil)
			_ = try await VaultEngine.deviceConfirm(store: s2, password: pw, token: b2)

			// joinConfirm with out-of-range clock omits createdAtMs and activates cleanly
			let sj = try memStore()
			let inv = try VaultEngine.inviteInit(store: sj, password: pw, kdf: fastKdf)
			let join = try await owner.shareVault(inv)
			_ = try await VaultEngine.joinConfirm(store: sj, password: pw, token: join, now: { badNow })
			let mj = try AuthLog.replay(try sj.authLog(), expectedVaultId: r1.vaultId)
			#expect(mj.members[inv.userId]?.devices[inv.deviceId]?.createdAtMs == nil)

			// recoverDevice with out-of-range clock omits createdAtMs and persists cleanly
			let orgKey = try await owner.recoveryEnable()
			for g in try s1.allGrants(teamId: r1.vaultId) { try sj.putGrant(teamId: r1.vaultId, g) }
			for e in try sj.authLog() where e.body.type != "genesis" { try s1.appendAuthEntry(e) }
			_ = try await VaultEngine.unlock(store: sj, password: pw)
			for g in try sj.allGrants(teamId: r1.vaultId) { try s1.putGrant(teamId: r1.vaultId, g) }
			let sr = try memStore()
			let ar = try VaultEngine.authNewDevice(store: sr, password: pw, kdf: fastKdf)
			let br = try await owner.recoverDevice(inv.userId, orgPrivate: orgKey, token: ar)
			#expect(try AuthLog.replay(br.authLog, expectedVaultId: r1.vaultId).members[inv.userId]?.pendingDevices[ar.deviceId]?.createdAtMs == nil)
		}
	}

	@Test func v1ClientForwardCompatReplayHandlesV2EntriesAndOpaqueDescendants() throws {
		// Build a log containing v2 add-device (with devicePqPub + createdAtMs),
		// an unknown future type signed by an active device (mirroring how a v1 client sees
		// set-device-pq), AND a descendant add-user referencing that entry as its parent.
		let owner = VaultCrypto.generateEd25519(), ownerEnc = VaultCrypto.generateX25519()
		let dev = VaultCrypto.generateEd25519(), devEnc = VaultCrypto.generateX25519()
		let bob = VaultCrypto.generateEd25519(), bobEnc = VaultCrypto.generateX25519()
		let pq = try VaultCrypto.generateXWing()
		let vaultId = "fedcba9876543210fedcba9876543210"
		let ownerId = AuthLog.deviceId(ofSignPub: owner.publicKey.base64)
		let devId = AuthLog.deviceId(ofSignPub: dev.publicKey.base64)
		let bobId = AuthLog.deviceId(ofSignPub: bob.publicKey.base64)

		var chain: [LogEntry] = []
		chain.append(
			try AuthLog.makeEntry(
				parents: [],
				body: .genesis(vaultId: vaultId, userId: ownerId, userSignPub: owner.publicKey.base64, userEncPub: ownerEnc.publicKey.base64),
				signerId: ownerId, signerKind: .user, signerPriv: owner.privateKey))
		// v2 add-device with trailing fields preserved in canonicalBytes
		let addDev = try AuthLog.makeEntry(
			parents: AuthLog.heads(chain),
			body: .addDevice(
				userId: ownerId, deviceId: devId, deviceSignPub: dev.publicKey.base64,
				deviceEncPub: devEnc.publicKey.base64, devicePqPub: pq.publicKey.base64, createdAtMs: 1_700_000_000_123),
			signerId: ownerId, signerKind: .user, signerPriv: owner.privateKey)
		// Parse round-trip must preserve trailing fields and hash byte-for-byte
		let parsedAdd = try #require(LogEntry(json: try JSONValue.parse(addDev.json.stringify())))
		#expect(parsedAdd.hash == addDev.hash)
		chain.append(parsedAdd)
		chain.append(
			try AuthLog.makeEntry(
				parents: AuthLog.heads(chain),
				body: .proveDevice(userId: ownerId, deviceId: devId),
				signerId: devId, signerKind: .device, signerPriv: dev.privateKey))
		// Simulate an unknown future entry type (exact forward-compat path v1 clients take for set-device-pq)
		let futureEntry = try AuthLog.makeEntry(
			parents: AuthLog.heads(chain),
			body: EntryBody(raw: .obj(["type": "future-pq-entry", "userId": .string(ownerId), "deviceId": .string(devId), "devicePqPub": .string(pq.publicKey.base64)])),
			signerId: devId, signerKind: .device, signerPriv: dev.privateKey)
		// Descendant add-user whose parent is the unknown entry
		let addBob = try AuthLog.makeEntry(
			parents: [futureEntry.hash],
			body: .addUser(userId: bobId, userSignPub: bob.publicKey.base64, userEncPub: bobEnc.publicKey.base64, role: .member),
			signerId: devId, signerKind: .device, signerPriv: dev.privateKey)

		// Admissible keeps both the signed unknown entry AND its add-user child
		let admitted = AuthLog.admissible([futureEntry, addBob], existing: chain, expectedVaultId: vaultId)
		#expect(admitted.map(\.hash) == [futureEntry.hash, addBob.hash])

		// Replay skips the unknown entry without breaking linearization of its child add-user
		let m = try AuthLog.replay(chain + [futureEntry, addBob], expectedVaultId: vaultId)
		#expect(m.members[ownerId]?.devices[devId]?.pqPub == pq.publicKey.base64)
		#expect(m.members[bobId]?.active == true)
		#expect(!m.appliedHashes.contains(futureEntry.hash))
		#expect(m.appliedHashes.contains(addBob.hash))
	}
}

@Suite struct PQTokensQRAndSasTests {
	@Test func sasV2MatchesSpecFormulaAndDetectsStripOrSwap() throws {
		let enrollerSign = VaultCrypto.generateEd25519().publicKey
		let devSign = VaultCrypto.generateEd25519().publicKey
		let devEnc = VaultCrypto.generateX25519().publicKey
		let devPq = try VaultCrypto.generateXWing().publicKey

		// Compute reference SAS directly from §3.3 formula
		var raw = Data("credvault/sas/v2".utf8)
		for part in [enrollerSign, devSign, devEnc, devPq] {
			var lenBE = UInt32(part.count).bigEndian
			withUnsafeBytes(of: &lenBE) { raw.append(contentsOf: $0) }
			raw.append(part)
		}
		let digest = VaultCrypto.sha256(raw)
		let expectedNum = (UInt32(digest[0]) << 24 | UInt32(digest[1]) << 16 | UInt32(digest[2]) << 8 | UInt32(digest[3])) % 1_000_000
		let expected = String(repeating: "0", count: 6 - String(expectedNum).count) + String(expectedNum)

		let actual = VaultEngine.sasV2(
			enrollerSignPub: enrollerSign, newDeviceSignPub: devSign,
			newDeviceEncPub: devEnc, newDevicePqPub: devPq)
		#expect(actual == expected)
		#expect(actual.count == 6)

		// Stripping pqPub (nil -> 0-byte lp), swapping encPub, or swapping pqPub all change sasV2
		// (Checked across multiple keys so even a 1e-6 single collision cannot flake.)
		var stripDiff = false, encSwapDiff = false, pqSwapDiff = false
		for _ in 0..<5 {
			let e = VaultCrypto.generateEd25519().publicKey
			let s = VaultCrypto.generateEd25519().publicKey
			let x1 = VaultCrypto.generateX25519().publicKey, x2 = VaultCrypto.generateX25519().publicKey
			let p1 = try VaultCrypto.generateXWing().publicKey, p2 = try VaultCrypto.generateXWing().publicKey
			let base = VaultEngine.sasV2(enrollerSignPub: e, newDeviceSignPub: s, newDeviceEncPub: x1, newDevicePqPub: p1)
			if VaultEngine.sasV2(enrollerSignPub: e, newDeviceSignPub: s, newDeviceEncPub: x1, newDevicePqPub: nil) != base { stripDiff = true }
			if VaultEngine.sasV2(enrollerSignPub: e, newDeviceSignPub: s, newDeviceEncPub: x2, newDevicePqPub: p1) != base { encSwapDiff = true }
			if VaultEngine.sasV2(enrollerSignPub: e, newDeviceSignPub: s, newDeviceEncPub: x1, newDevicePqPub: p2) != base { pqSwapDiff = true }
		}
		#expect(stripDiff && encSwapDiff && pqSwapDiff)
	}

	@Test func tokenAAndInviteSelfSignatureAndDeviceConfirmThreeKeyMatch() async throws {
		let s1 = try memStore(), s2 = try memStore()
		_ = try await VaultEngine.initialize(store: s1, password: pw, kdf: fastKdf)
		let owner = try await VaultEngine.unlock(store: s1, password: pw)

		let a = try VaultEngine.authNewDevice(store: s2, password: pw, kdf: fastKdf)
		#expect(a.pqPub != nil && a.sig != nil)
		#expect(a.verifySelfSignature())

		// Partial or tampered TokenA is rejected before enrollment
		var missingSig = a; missingSig.sig = nil
		await #expect(throws: VaultError.self) { try await owner.deviceAdd(missingSig) }
		var strippedPqKeepSig = a; strippedPqKeepSig.pqPub = nil
		await #expect(throws: VaultError.self) { try await owner.deviceAdd(strippedPqKeepSig) }
		var swappedEnc = a; swappedEnc.encPub = VaultCrypto.generateX25519().publicKey.base64
		await #expect(throws: VaultError.self) { try await owner.deviceAdd(swappedEnc) }
		var swappedPq = a; swappedPq.pqPub = try VaultCrypto.generateXWing().publicKey.base64
		await #expect(throws: VaultError.self) { try await owner.deviceAdd(swappedPq) }

		// MITM strips BOTH pqPub and sig from a v2 TokenA -> Stage A enroller treats it as
		// legacy v1 token, writing add-device with pqPub=nil. New v2 device MUST hard-reject
		// in deviceConfirm with a message identifying the missing PQ key / authorizer upgrade.
		let mitmStripped = TokenA(deviceId: a.deviceId, signPub: a.signPub, encPub: a.encPub)
		let strippedTokenB = try await owner.deviceAdd(mitmStripped)
		do {
			_ = try await VaultEngine.deviceConfirm(store: s2, password: pw, token: strippedTokenB)
			Issue.record("expected deviceConfirm to reject missing PQ key")
		} catch let err as VaultError {
			#expect(err.description.contains("PQ public key"))
			#expect(err.description.contains("upgrade the authorizing device"))
		}

		// MITM swaps encPub on a legacy-stripped TokenA -> deviceConfirm ALSO hard-rejects
		let s3 = try memStore()
		let a3 = try VaultEngine.authNewDevice(store: s3, password: pw, kdf: fastKdf)
		let mitmEncSwap = TokenA(deviceId: a3.deviceId, signPub: a3.signPub, encPub: VaultCrypto.generateX25519().publicKey.base64)
		let encSwapB = try await owner.deviceAdd(mitmEncSwap)
		await #expect(throws: VaultError.self) {
			try await VaultEngine.deviceConfirm(store: s3, password: pw, token: encSwapB)
		}

		// Incomplete PQ pending state (devicePq present in pendingPriv, devicePqPub missing)
		// MUST be rejected instead of silently falling back to legacy enrollment.
		let sIncomplete = try memStore()
		let aInc = try VaultEngine.authNewDevice(store: sIncomplete, password: pw, kdf: fastKdf)
		try sIncomplete.deleteMeta("devicePqPub")
		let legacyB = try await owner.deviceAdd(TokenA(deviceId: aInc.deviceId, signPub: aInc.signPub, encPub: aInc.encPub))
		await #expect(throws: VaultError.corrupt("missing devicePqPub")) {
			try await VaultEngine.deviceConfirm(store: sIncomplete, password: pw, token: legacyB)
		}

		// Pure legacy enrollment (both devicePq and devicePqPub absent) still succeeds.
		let sLegacyDev = try memStore()
		let legSign = VaultCrypto.generateEd25519(), legEnc = VaultCrypto.generateX25519()
		let legId = AuthLog.deviceId(ofSignPub: legSign.publicKey.base64)
		let legDerived = try PasswordKDF.deriveKeys(password: pw, params: fastKdf)
		let legPending = try legDerived.accountKey.withData {
			try VaultEngine.sealPriv([("deviceSign", legSign.privateKey), ("deviceEnc", legEnc.privateKey)], under: $0)
		}
		try sLegacyDev.transaction {
			try sLegacyDev.setMeta("pending", "1")
			try sLegacyDev.setMeta("deviceId", legId)
			try sLegacyDev.setMeta("kdfParams", fastKdf.json.stringify())
			try sLegacyDev.setMeta("deviceSignPub", legSign.publicKey.base64)
			try sLegacyDev.setMeta("deviceEncPub", legEnc.publicKey.base64)
			try sLegacyDev.setMeta("pendingPriv", legPending)
		}
		let legTokenA = TokenA(deviceId: legId, signPub: legSign.publicKey.base64, encPub: legEnc.publicKey.base64)
		let legTokenB = try await owner.deviceAdd(legTokenA)
		let legSas = try await VaultEngine.deviceConfirm(store: sLegacyDev, password: pw, token: legTokenB)
		#expect(legSas == (await owner.enrollmentSas(for: legTokenA)))

		// TokenA.signed and InviteToken.signed reject mismatched Ed25519 signing seeds.
		let k1 = VaultCrypto.generateEd25519(), k2 = VaultCrypto.generateEd25519()
		let e1 = VaultCrypto.generateX25519(), pq1 = try VaultCrypto.generateXWing()
		#expect(throws: VaultCryptoError.invalidKey) {
			try TokenA.signed(signPub: k1.publicKey, encPub: e1.publicKey, pqPub: pq1.publicKey, signPriv: k2.privateKey)
		}
		#expect(throws: VaultCryptoError.invalidKey) {
			try InviteToken.signed(
				userSignPub: k1.publicKey, userEncPub: e1.publicKey,
				deviceSignPub: k2.publicKey, deviceEncPub: e1.publicKey, devicePqPub: pq1.publicKey,
				deviceSignPriv: k1.privateKey)
		}

		// InviteToken self-signature tampering is rejected by shareVault
		let sj = try memStore()
		let inv = try VaultEngine.inviteInit(store: sj, password: pw, kdf: fastKdf)
		#expect(inv.devicePqPub != nil && inv.sig != nil)
		#expect(inv.verifySelfSignature())
		var invNoSig = inv; invNoSig.sig = nil
		await #expect(throws: VaultError.self) { try await owner.shareVault(invNoSig) }
		var invNoPq = inv; invNoPq.devicePqPub = nil
		await #expect(throws: VaultError.self) { try await owner.shareVault(invNoPq) }
		var invSwapPq = inv; invSwapPq.devicePqPub = try VaultCrypto.generateXWing().publicKey.base64
		await #expect(throws: VaultError.self) { try await owner.shareVault(invSwapPq) }

		// Incomplete PQ invite state (devicePq in pendingInvitePriv, devicePqPub missing) MUST reject
		let sjInc = try memStore()
		let invInc = try VaultEngine.inviteInit(store: sjInc, password: pw, kdf: fastKdf)
		let joinInc = try await owner.shareVault(invInc)
		try sjInc.deleteMeta("devicePqPub")
		await #expect(throws: VaultError.corrupt("missing devicePqPub")) {
			try await VaultEngine.joinConfirm(store: sjInc, password: pw, token: joinInc)
		}

		// Genuine v2 invite -> share -> join succeeds and publishes devicePqPub + createdAtMs
		let join = try await owner.shareVault(inv)
		let (_, joinSas) = try await VaultEngine.joinConfirm(store: sj, password: pw, token: join)
		#expect(joinSas == (await owner.enrollmentSas(for: inv)))
		let mJoin = try AuthLog.replay(try sj.authLog(), expectedVaultId: await owner.vaultId)
		#expect(mJoin.members[inv.userId]?.devices[inv.deviceId]?.pqPub == inv.devicePqPub)
		#expect(mJoin.members[inv.userId]?.devices[inv.deviceId]?.createdAtMs != nil)
	}

	@Test func binaryTokenAQRRoundTripsAndRejectsTamper() throws {
		let sign = VaultCrypto.generateEd25519()
		let enc = VaultCrypto.generateX25519()
		let pq = try VaultCrypto.generateXWing()
		let token = try TokenA.signed(signPub: sign.publicKey, encPub: enc.publicKey, pqPub: pq.publicKey, signPriv: sign.privateKey)

		let bin = try token.encodeQRBinary()
		#expect(bin.count == 1345)
		#expect(bin[0] == 0x02)

		// Direct binary decode round-trip
		let decoded = try TokenA.decodeQRBinary(bin)
		#expect(decoded == token)
		#expect(decoded.deviceId == AuthLog.deviceId(ofSignPub: sign.publicKey.base64))

		// TokenA.decode accepts both base64-JSON and base64-binary-QR
		#expect(try TokenA.decode(token.encoded) == token)
		#expect(try TokenA.decode(bin.base64) == token)
		#expect(TokenQR.encodeTokenA(token.encoded) == bin)
		#expect(TokenQR.decodeTokenA(bin) == token.encoded)

		// Legacy v1 TokenA cannot encode to binary QR
		let legacy = TokenA(deviceId: token.deviceId, signPub: token.signPub, encPub: token.encPub)
		#expect(throws: VaultError.self) { try legacy.encodeQRBinary() }
		#expect(TokenQR.encodeTokenA(legacy.encoded) == nil)

		// Wrong version, bad length, or 1-bit flip in any section is rejected
		var badVer = bin; badVer[0] = 0x01
		#expect(throws: VaultError.self) { try TokenA.decodeQRBinary(badVer) }
		#expect(throws: VaultError.self) { try TokenA.decodeQRBinary(bin.dropLast()) }
		#expect(throws: VaultError.self) { try TokenA.decodeQRBinary(bin + Data([0])) }
		for offset in [1, 33, 65, 1281] {
			var flipped = bin
			flipped[offset] ^= 0x01
			#expect(throws: VaultError.self) { try TokenA.decodeQRBinary(flipped) }
		}

		// QRByteMode.extractPayload handles v1..9 (8-bit count), v10..40 (16-bit count), and ECI prefix
		let payload = Data([0x02, 0xAB, 0xCD, 0xEF])
		// Version 2: 0100 (4b) || 00000100 (8b = 4) || payload(32b) || 0000 (pad)
		let v2Bits = Data([0x40, 0x40, 0x2A, 0xBC, 0xDE, 0xF0])
		#expect(QRByteMode.extractPayload(errorCorrectedPayload: v2Bits, symbolVersion: 2) == payload)
		// Version 30: 0100 (4b) || 0000000000000100 (16b = 4) || payload(32b) || 0000 (pad)
		let v30Bits = Data([0x40, 0x00, 0x40, 0x2A, 0xBC, 0xDE, 0xF0])
		#expect(QRByteMode.extractPayload(errorCorrectedPayload: v30Bits, symbolVersion: 30) == payload)
		// ECI (0111 + 00011010 = 26 UTF-8) + byte mode (0100) + 8-bit len 4 + payload
		let eciBits = Data([0x71, 0xA4, 0x04, 0x02, 0xAB, 0xCD, 0xEF])
		#expect(QRByteMode.extractPayload(errorCorrectedPayload: eciBits, symbolVersion: 2) == payload)

		#if canImport(CoreImage)
			// Verify real CoreImage QR level-M generation + detection round-trip on macOS:
			// base64-JSON v2 TokenA overflows QR-M (>2,331 B), whereas binary framing (1,345 B) succeeds.
			let jsonFilter = CIFilter.qrCodeGenerator()
			jsonFilter.message = Data(token.encoded.utf8)
			jsonFilter.correctionLevel = "M"
			#expect(jsonFilter.outputImage == nil)

			let binFilter = CIFilter.qrCodeGenerator()
			binFilter.message = bin
			binFilter.correctionLevel = "M"
			let qrCI = try #require(binFilter.outputImage)
			// Render scaled with a white quiet zone for CIDetector
			let scaled = qrCI.transformed(by: CGAffineTransform(scaleX: 4, y: 4))
			let padded = scaled.composited(
				over: CIImage(color: .white).cropped(to: scaled.extent.insetBy(dx: -32, dy: -32)))
			let ctx = CIContext()
			let detector = try #require(
				CIDetector(ofType: CIDetectorTypeQRCode, context: ctx, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]))
			let features = detector.features(in: padded).compactMap { $0 as? CIQRCodeFeature }
			let desc = try #require(features.first?.symbolDescriptor)
			let extracted = try #require(
				QRByteMode.extractPayload(errorCorrectedPayload: desc.errorCorrectedPayload, symbolVersion: desc.symbolVersion))
			#expect(extracted == bin)
			#expect(try TokenA.decodeQRBinary(extracted) == token)
		#endif
	}
}

@Suite struct PQKeystoreAndRecoveryTests {
	@Test func pqUpgradeAndSetKeystoreRewrapPreserveKeystoreAndDevicePq() async throws {
		let ks = MemKeyStore()
		let legacy = try await makeLegacyV1Store(keystore: ks)
		let originalDukId = try #require(ks.items.keys.first)
		let originalDuk = try #require(ks.items[originalDukId])

		// Before upgrade: no local or published PQ key
		let before = try VaultEngine.pqStatus(store: legacy.store)
		#expect(!before.localHasPqKey && !before.localPublishedPqKey && !before.allActivePqReady)

		// pqUpgrade generates devicePq, re-wraps encPrivKeys under the SAME DUK, publishes set-device-pq
		let up = try await VaultEngine.pqUpgrade(store: legacy.store, password: pw, keystore: ks)
		#expect(!up.alreadyUpgraded && up.entryHash != nil)
		#expect(ks.items.keys.count == 1 && ks.items[originalDukId] == originalDuk)
		#expect(try legacy.store.meta("keystoreId") == originalDukId)
		#expect(try legacy.store.meta("devicePqPub") == up.devicePqPub)

		// Unlock still requires keystore and loads devicePq matching meta
		await #expect(throws: VaultError.self) { try await VaultEngine.unlock(store: legacy.store, password: pw) }
		let unlocked = try await VaultEngine.unlock(store: legacy.store, password: pw, keystore: ks)
		#expect(await unlocked.publicKeys.devicePq?.base64 == up.devicePqPub)
		let after = try VaultEngine.pqStatus(store: legacy.store)
		#expect(after.localHasPqKey && after.localPublishedPqKey && after.allActivePqReady)

		// Idempotent second call does not append another entry or change key
		let countBefore = try legacy.store.authCount()
		let up2 = try await VaultEngine.pqUpgrade(store: legacy.store, password: pw, keystore: ks)
		#expect(up2.alreadyUpgraded && up2.entryHash == nil && up2.devicePqPub == up.devicePqPub)
		#expect(try legacy.store.authCount() == countBefore)

		// Disabling and re-enabling keystore re-wraps encPrivKeys while preserving devicePq
		#expect(try await VaultEngine.setKeystore(store: legacy.store, password: pw, enable: false, keystore: ks) == "none")
		let noKs = try await VaultEngine.unlock(store: legacy.store, password: pw)
		#expect(await noKs.publicKeys.devicePq?.base64 == up.devicePqPub)

		#expect(try await VaultEngine.setKeystore(store: legacy.store, password: pw, enable: true, keystore: ks) == "mem-pq")
		let reKs = try await VaultEngine.unlock(store: legacy.store, password: pw, keystore: ks)
		#expect(await reKs.publicKeys.devicePq?.base64 == up.devicePqPub)

		// Tampering meta["devicePqPub"] is caught as corruption on unlock
		try legacy.store.setMeta("devicePqPub", try VaultCrypto.generateXWing().publicKey.base64)
		await #expect(throws: VaultError.corrupt("devicePqPub")) {
			try await VaultEngine.unlock(store: legacy.store, password: pw, keystore: ks)
		}
	}

	@Test func concurrentPqUpgradeAndKeystoreRewrapSerializeCleanly() async throws {
		let dir = NSTemporaryDirectory() + "vault-keylock-\(UUID().uuidString)"
		try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
		defer { try? FileManager.default.removeItem(atPath: dir) }

		// 1. Concurrent first-time pqUpgrade across two Store handles on the same DB:
		// exactly one run generates and publishes set-device-pq; the second observes
		// alreadyUpgraded == true and both report the same key matching the auth log.
		let db1 = dir + "/dup-upgrade.db"
		let ks1 = MemKeyStore()
		let leg1 = try await makeLegacyV1Store(path: db1, keystore: ks1)
		let countBefore = try leg1.store.authCount()
		leg1.store.close()
		ks1.getDelayNs = 30_000_000

		let s1a = try Store(path: db1), s1b = try Store(path: db1)
		defer { s1a.close(); s1b.close() }
		async let upA = VaultEngine.pqUpgrade(store: s1a, password: pw, keystore: ks1)
		async let upB = VaultEngine.pqUpgrade(store: s1b, password: pw, keystore: ks1)
		let (rA, rB) = try await (upA, upB)
		#expect(rA.devicePqPub == rB.devicePqPub)
		#expect((rA.alreadyUpgraded && !rB.alreadyUpgraded) || (!rA.alreadyUpgraded && rB.alreadyUpgraded))
		#expect(try s1a.authCount() == countBefore + 1)
		let m1 = try AuthLog.replay(try s1a.authLog(), expectedVaultId: leg1.vaultId)
		#expect(m1.members[leg1.userId]?.devices[leg1.deviceId]?.pqPub == rA.devicePqPub)
		let u1 = try await VaultEngine.unlock(store: s1a, password: pw, keystore: ks1)
		#expect(await u1.publicKeys.devicePq?.base64 == rA.devicePqPub)

		// 2. Concurrent pqUpgrade + setKeystore(enable: false) and (enable: true):
		// neither loses devicePq nor leaves encPrivKeys wrapped under a deleted DUK.
		for disableKeystore in [true, false] {
			let db2 = dir + "/race-\(disableKeystore).db"
			let ks2 = MemKeyStore()
			let leg2 = try await makeLegacyV1Store(path: db2, keystore: ks2)
			leg2.store.close()
			ks2.getDelayNs = 30_000_000
			ks2.putDelayNs = 30_000_000

			let sa = try Store(path: db2), sb = try Store(path: db2)
			defer { sa.close(); sb.close() }
			async let up = VaultEngine.pqUpgrade(store: sa, password: pw, keystore: ks2)
			async let rw = VaultEngine.setKeystore(store: sb, password: pw, enable: !disableKeystore, keystore: ks2)
			let (upRes, rwRes) = try await (up, rw)
			#expect(rwRes == (disableKeystore ? "none" : ks2.name))
			let unlocked = try await VaultEngine.unlock(
				store: sa, password: pw, keystore: disableKeystore ? nil : ks2)
			#expect(await unlocked.publicKeys.devicePq?.base64 == upRes.devicePqPub)
			#expect(try sa.meta("devicePqPub") == upRes.devicePqPub)
			let m2 = try AuthLog.replay(try sa.authLog(), expectedVaultId: leg2.vaultId)
			#expect(m2.members[leg2.userId]?.devices[leg2.deviceId]?.pqPub == upRes.devicePqPub)
		}

		#if !os(Windows)
			// 3. Cross-process advisory lock verification: holding flock(LOCK_EX) on the
			// sidecar lockfile blocks pqUpgrade until released.
			let db3 = dir + "/flock.db"
			let leg3 = try await makeLegacyV1Store(path: db3)
			let lockPath = try #require(leg3.store.keyWrapLockPath)
			let fd = open(lockPath, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
			#expect(fd >= 0)
			#expect(flock(fd, LOCK_EX) == 0)

			final class DoneFlag: @unchecked Sendable {
				private let lock = NSLock()
				private var _done = false
				var done: Bool { lock.withLock { _done } }
				func mark() { lock.withLock { _done = true } }
			}
			let flag = DoneFlag()
			let task = Task {
				let r = try await VaultEngine.pqUpgrade(store: leg3.store, password: pw)
				flag.mark()
				return r
			}
			try await Task.sleep(nanoseconds: 80_000_000)
			#expect(!flag.done, "pqUpgrade must wait while an external process holds the advisory key lock")
			_ = flock(fd, LOCK_UN)
			close(fd)
			let res3 = try await task.value
			#expect(flag.done)
			#expect(!res3.alreadyUpgraded)
			leg3.store.close()
		#endif
	}

	@Test func symlinkedDatabaseSharesKeyWrapLockAndSerializes() async throws {
		#expect(try memStore().keyWrapLockPath == nil)

		#if !os(Windows)
			let dir = NSTemporaryDirectory() + "vault-keylock-symlink-\(UUID().uuidString)"
			try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
			defer { try? FileManager.default.removeItem(atPath: dir) }

			for disableKeystore in [true, false] {
				let realDb = dir + "/vault-\(disableKeystore).db"
				let aliasDb = dir + "/alias-\(disableKeystore).db"
				let ks = MemKeyStore()
				let leg = try await makeLegacyV1Store(path: realDb, keystore: ks)
				leg.store.close()
				try FileManager.default.createSymbolicLink(atPath: aliasDb, withDestinationPath: realDb)
				ks.getDelayNs = 30_000_000
				ks.putDelayNs = 30_000_000

				let realStore = try Store(path: realDb)
				let aliasStore = try Store(path: aliasDb)
				defer { realStore.close(); aliasStore.close() }

				let realLock = try #require(realStore.keyWrapLockPath)
				let aliasLock = try #require(aliasStore.keyWrapLockPath)
				#expect(realLock == aliasLock)
				#expect(realStore.keyWrapLockTarget?.identity == aliasStore.keyWrapLockTarget?.identity)
				#expect((realLock as NSString).lastPathComponent.hasPrefix(".vault-keylock-"))

				async let up = VaultEngine.pqUpgrade(store: aliasStore, password: pw, keystore: ks)
				async let rw = VaultEngine.setKeystore(store: realStore, password: pw, enable: !disableKeystore, keystore: ks)
				let (upRes, rwRes) = try await (up, rw)
				#expect(rwRes == (disableKeystore ? "none" : ks.name))
				let unlocked = try await VaultEngine.unlock(
					store: realStore, password: pw, keystore: disableKeystore ? nil : ks)
				#expect(await unlocked.publicKeys.devicePq?.base64 == upRes.devicePqPub)
				#expect(try realStore.meta("devicePqPub") == upRes.devicePqPub)
				let m = try AuthLog.replay(try realStore.authLog(), expectedVaultId: leg.vaultId)
				#expect(m.members[leg.userId]?.devices[leg.deviceId]?.pqPub == upRes.devicePqPub)
			}

			// The identity is captured at open, so a database unlinked afterwards keeps its lock.
			let goneDb = dir + "/gone.db"
			let goneStore = try Store(path: goneDb)
			let goneBefore = try #require(goneStore.keyWrapLockPath)
			try FileManager.default.removeItem(atPath: goneDb)
			#expect(goneStore.keyWrapLockPath == goneBefore)
			_ = try await goneStore.withKeyWrapLock { true }
			goneStore.close()
		#endif
	}

	@Test func hardLinkedDatabasePathsContendForOneKeyWrapLock() async throws {
		let dir = NSTemporaryDirectory() + "vault-keylock-hardlink-\(UUID().uuidString)"
		try FileManager.default.createDirectory(atPath: dir + "/other", withIntermediateDirectories: true)
		defer { try? FileManager.default.removeItem(atPath: dir) }
		let original = dir + "/vault.db"
		let sameDirLink = dir + "/alias.db"
		let otherDirLink = dir + "/other/vault.db"
		let leg = try await makeLegacyV1Store(path: original)
		leg.store.close()
		try FileManager.default.linkItem(atPath: original, toPath: sameDirLink)
		try FileManager.default.linkItem(atPath: original, toPath: otherDirLink)

		let a = try Store(path: original), b = try Store(path: sameDirLink), c = try Store(path: otherDirLink)
		defer { a.close(); b.close(); c.close() }
		let id = try #require(a.keyWrapLockTarget?.identity)
		#expect(b.keyWrapLockTarget?.identity == id)
		#expect(c.keyWrapLockTarget?.identity == id)
		// Same directory: one sidecar, so separate processes serialize too.
		#expect(a.keyWrapLockPath == b.keyWrapLockPath)

		// Each alias must wait while another holds the lock.
		for (holder, waiter) in [(a, b), (a, c), (c, b)] {
			let gate = Gate(), entered = Gate()
			let flag = Flag()
			let held = Task {
				try await holder.withKeyWrapLock {
					await entered.open()
					await gate.wait()
				}
			}
			await entered.wait()
			let contender = Task { try await waiter.withKeyWrapLock { flag.mark() } }
			try await Task.sleep(nanoseconds: 80_000_000)
			#expect(!flag.done, "a second path to the same file must not enter while the lock is held")
			await gate.open()
			try await held.value
			try await contender.value
			#expect(flag.done)
		}

		#if !os(Windows)
			// Another process holding the sidecar blocks a handle opened through the hard link.
			let fd = open(try #require(a.keyWrapLockPath), O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
			#expect(fd >= 0)
			#expect(flock(fd, LOCK_EX) == 0)
			let flag = Flag()
			let task = Task { try await b.withKeyWrapLock { flag.mark() } }
			try await Task.sleep(nanoseconds: 80_000_000)
			#expect(!flag.done, "the hard-linked handle must wait for the external lock holder")
			_ = flock(fd, LOCK_UN)
			close(fd)
			try await task.value
			#expect(flag.done)
		#endif
	}

	// A pq-upgrade lands between setKeystore's read and its commit, by a writer the lock
	// cannot see (another process through a hard link in another directory). setKeystore
	// must refuse rather than write back a snapshot without the new X-Wing key.
	@Test func setKeystoreRefusesToOverwriteAConcurrentPqUpgrade() async throws {
		let ks = MemKeyStore()
		let leg = try await makeLegacyV1Store(path: ":memory:")
		let target = leg.store
		let derived = try PasswordKDF.deriveKeys(password: pw, params: fastKdf)
		let pqPub = PubBox()
		ks.onPut = {
			let priv = try derived.accountKey.withData { try VaultEngine.openPriv(try target.meta("encPrivKeys")!, key: $0) }
			var pq = try VaultCrypto.generateXWing()
			defer { pq.wipe() }
			let upgraded = PrivKeys(
				userSign: priv.userSign, userEnc: priv.userEnc, deviceSign: priv.deviceSign, deviceEnc: priv.deviceEnc,
				devicePq: SecureBytes(pq.privateKey))
			let sealed = try derived.accountKey.withData { try VaultEngine.sealPriv(upgraded, under: $0) }
			try target.setMeta("encPrivKeys", sealed)
			try target.setMeta("devicePqPub", pq.publicKey.base64)
			pqPub.set(pq.publicKey.base64)
		}
		await #expect(throws: VaultError.concurrentUpdate("the device's private keys")) {
			try await VaultEngine.setKeystore(store: target, password: pw, enable: true, keystore: ks)
		}
		#expect(ks.items.isEmpty, "the keystore item created for the refused re-wrap is removed")
		#expect(try target.meta("keystoreProvider") ?? "" == "")
		let unlocked = try await VaultEngine.unlock(store: target, password: pw)
		#expect(await unlocked.publicKeys.devicePq?.base64 == pqPub.value)

		// Retried after the race, it re-wraps the upgraded keys and keeps the X-Wing key.
		#expect(try await VaultEngine.setKeystore(store: target, password: pw, enable: true, keystore: ks) == ks.name)
		let reKs = try await VaultEngine.unlock(store: target, password: pw, keystore: ks)
		#expect(await reKs.publicKeys.devicePq?.base64 == pqPub.value)
	}

	// The reverse: a keystore re-wrap lands while pq-upgrade holds a wrap key opened under
	// the old binding. pq-upgrade reports the race instead of "incorrect passphrase".
	@Test func pqUpgradeReportsAConcurrentKeystoreRewrap() async throws {
		let ks = MemKeyStore()
		let leg = try await makeLegacyV1Store(path: ":memory:", keystore: ks)
		let target = leg.store
		let derived = try PasswordKDF.deriveKeys(password: pw, params: fastKdf)
		let oldWrap = try await VaultEngine.openWrapKey(target, derived.accountKey, keystore: ks)
		ks.onGet = {
			let priv = try oldWrap.withData { try VaultEngine.openPriv(try target.meta("encPrivKeys")!, key: $0) }
			let sealed = try derived.accountKey.withData { try VaultEngine.sealPriv(priv, under: $0) }
			try target.transaction(immediate: true) {
				try VaultEngine.persistWrapMeta(target, WrapMeta())
				try target.setMeta("encPrivKeys", sealed)
			}
		}
		await #expect(throws: VaultError.concurrentUpdate("the keystore binding")) {
			try await VaultEngine.pqUpgrade(store: target, password: pw, keystore: ks)
		}
		#expect(try target.meta("devicePqPub") == nil)
		let up = try await VaultEngine.pqUpgrade(store: target, password: pw)
		let unlocked = try await VaultEngine.unlock(store: target, password: pw)
		#expect(await unlocked.publicKeys.devicePq?.base64 == up.devicePqPub)
	}

	@Test func v2EpochAndSelfGrantRecoveryRoundTripAndContextRejection() async throws {
		let store = try memStore()
		let initRes = try await VaultEngine.initialize(store: store, password: pw, kdf: fastKdf)
		let engine = try await VaultEngine.unlock(store: store, password: pw)
		let pqPub = try #require(await engine.publicKeys.devicePq)
		let devSignPriv = await engine.priv.deviceSign.data

		// PR 3 still writes ONLY v1 grants in initialize() and rotate()
		let firstRotRaw = try #require(try store.rotations().first)
		let initRec = try #require(RotationRecord.parse(firstRotRaw))
		#expect(initRec.grants.values.allSatisfy { $0.sealedBox != nil })
		#expect(try await engine.rotate() == 2)
		let rot2 = try #require(try store.rotations().compactMap { RotationRecord.parse($0) }.first { $0.epoch == 2 })
		#expect(rot2.grants.values.allSatisfy { $0.sealedBox != nil })

		// Craft an epoch-3 RotationRecord with a v2 X-Wing grant keyed by deviceId
		let k3 = VaultCrypto.randomBytes(32)
		let ctx3 = SealContext(purpose: .epoch, vaultId: initRes.vaultId, recipientId: initRes.deviceId, epoch: 3)
		let env3 = try SealedBoxes.sealV2(k3, to: pqPub, context: ctx3)
		var grants3 = OrderedMap<String, SealedGrant>()
		grants3[initRes.deviceId] = try SealedGrant(v2Envelope: env3)
		var clock = Clock(deviceId: initRes.deviceId)
		let rec3 = try Rotation.sign(
			RotationRecord(
				epoch: 3, baseEpoch: 2, hlc: try HLCCodec.encode(clock.tick()), deviceId: initRes.deviceId,
				keyCommit: Rotation.keyCommit(k3), grants: grants3, observed: try store.authHashes(), signerId: initRes.deviceId),
			deviceSignPriv: devSignPriv)
		try store.putRotation(epoch: rec3.epoch, deviceId: rec3.deviceId, record: rec3.serialized)

		// Unlock and rebuildSession recover k3 from the v2 grant and can write/read items at epoch 3
		try await engine.rebuildSession()
		#expect(await engine.currentEpoch == 3)
		#expect(await engine.currentKeyCommit == Rotation.keyCommit(k3))
		try await engine.addItem(title: "pq-epoch-3", fields: [("secret", "quantum-safe")])
		let reopened = try await VaultEngine.unlock(store: store, password: pw)
		#expect(await reopened.currentEpoch == 3)
		#expect(await reopened.item(title: "pq-epoch-3")?.fields["secret"] == "quantum-safe")

		// Wrong SealContext (purpose / vaultId / recipientId / epoch) MUST NOT recover the key
		let badContexts = [
			SealContext(purpose: .grant, vaultId: initRes.vaultId, recipientId: initRes.deviceId, epoch: 4),
			SealContext(purpose: .epoch, vaultId: "00000000000000000000000000000000", recipientId: initRes.deviceId, epoch: 4),
			SealContext(purpose: .epoch, vaultId: initRes.vaultId, recipientId: "0000000000000000", epoch: 4),
			SealContext(purpose: .epoch, vaultId: initRes.vaultId, recipientId: initRes.deviceId, epoch: 3),
		]
		for badCtx in badContexts {
			let kBad = VaultCrypto.randomBytes(32)
			let badEnv = try SealedBoxes.sealV2(kBad, to: pqPub, context: badCtx)
			var gBad = OrderedMap<String, SealedGrant>()
			gBad[initRes.deviceId] = try SealedGrant(v2Envelope: badEnv)
			let badRec = try Rotation.sign(
				RotationRecord(
					epoch: 4, baseEpoch: 3, hlc: try HLCCodec.encode(clock.tick()), deviceId: initRes.deviceId,
					keyCommit: Rotation.keyCommit(kBad), grants: gBad, observed: try store.authHashes(), signerId: initRes.deviceId),
				deviceSignPriv: devSignPriv)
			let recovered = VaultEngine.recoverEpochKeys(
				[badRec], vaultId: initRes.vaultId, deviceId: initRes.deviceId,
				pub: await engine.publicKeys.deviceEnc, priv: await engine.priv.deviceEnc, pqPriv: await engine.priv.devicePq)
			#expect(recovered[badRec.keyCommit] == nil)
		}

		// recoverSelfGrants opens v2 grants with SealContext(purpose: .grant, vaultId, deviceId, epoch: 0)
		// and rejects wrong purpose / epoch
		let kSelfGood = VaultCrypto.randomBytes(32)
		let kSelfBad = VaultCrypto.randomBytes(32)
		let goodSelfGrant = try SealedGrant(
			v2Envelope: try SealedBoxes.sealV2(
				kSelfGood, to: pqPub,
				context: SealContext(purpose: .grant, vaultId: initRes.vaultId, recipientId: initRes.deviceId, epoch: 0)))
		let badSelfGrant = try SealedGrant(
			v2Envelope: try SealedBoxes.sealV2(
				kSelfBad, to: pqPub,
				context: SealContext(purpose: .epoch, vaultId: initRes.vaultId, recipientId: initRes.deviceId, epoch: 0)))
		try store.setMeta(
			"selfEpochGrants",
			JSONValue.obj([
				Rotation.keyCommit(kSelfGood): goodSelfGrant.json,
				Rotation.keyCommit(kSelfBad): badSelfGrant.json,
			]).stringify())
		var selfKeys: [String: SecureBytes] = [:]
		try VaultEngine.recoverSelfGrants(
			store, vaultId: initRes.vaultId, deviceId: initRes.deviceId,
			pub: await engine.publicKeys.deviceEnc, priv: await engine.priv.deviceEnc, pqPriv: await engine.priv.devicePq,
			into: &selfKeys)
		#expect(selfKeys[Rotation.keyCommit(kSelfGood)]?.data == kSelfGood)
		#expect(selfKeys[Rotation.keyCommit(kSelfBad)] == nil)
	}
}

@Suite struct PQRelayAndCLITests {
	private func tempHome() -> String { NSTemporaryDirectory() + "vault-pq-cli-\(UUID().uuidString)" }

	@Test func pqStatusFlagsStalePendingAndRelayCapabilities() async throws {
		let h = tempHome()
		defer { try? FileManager.default.removeItem(atPath: h) }
		let db = h + "/vaults/test.db"
		try FileManager.default.createDirectory(atPath: h + "/vaults", withIntermediateDirectories: true)

		let now = HLCCodec.nowMillis()
		let store = try Store(path: db)
		_ = try await VaultEngine.initialize(store: store, password: pw, kdf: fastKdf, now: { now })
		let engine = try await VaultEngine.unlock(store: store, password: pw, now: { now })

		// Add three pending devices: (1) legacy v1 without createdAtMs (stale),
		// (2) non-PQ older than 7 days (stale), (3) fresh non-PQ <7 days (not stale),
		// (4) PQ pending older than 7 days (not stale because it already has pqPub).
		let uid = await engine.userId
		let did = await engine.deviceId
		let priv = await engine.priv.deviceSign
		func addPending(pqPub: String?, createdAtMs: Int64?) throws -> String {
			let s = VaultCrypto.generateEd25519(), e = VaultCrypto.generateX25519()
			let id = AuthLog.deviceId(ofSignPub: s.publicKey.base64)
			let entry = try VaultEngine.signedEntry(
				try store.authLog(),
				.addDevice(userId: uid, deviceId: id, deviceSignPub: s.publicKey.base64, deviceEncPub: e.publicKey.base64, devicePqPub: pqPub, createdAtMs: createdAtMs),
				signerId: did, kind: .device, priv: priv)
			try store.appendAuthEntry(entry)
			return id
		}
		let legacyId = try addPending(pqPub: nil, createdAtMs: nil)
		let oldNonPqId = try addPending(pqPub: nil, createdAtMs: now - PqStatus.pendingStaleTTLMs - 1000)
		let freshNonPqId = try addPending(pqPub: nil, createdAtMs: now - 3600_000)
		let oldPqId = try addPending(pqPub: try VaultCrypto.generateXWing().publicKey.base64, createdAtMs: now - PqStatus.pendingStaleTTLMs * 2)

		let st = try VaultEngine.pqStatus(store: store, nowMs: now)
		#expect(st.localHasPqKey && st.localPublishedPqKey && st.allActivePqReady)
		#expect(st.stalePendingCount == 2)
		#expect(st.pendingDevices.first { $0.deviceId == legacyId }?.stale == true)
		#expect(st.pendingDevices.first { $0.deviceId == oldNonPqId }?.stale == true)
		#expect(st.pendingDevices.first { $0.deviceId == freshNonPqId }?.stale == false)
		#expect(st.pendingDevices.first { $0.deviceId == oldPqId }?.stale == false)
		store.close()

		#if !os(Windows)
			// Start a live Swift relay and verify /health, /sync caching, pq-status, and pq-upgrade
			let (server, _) = try await RelayServer.start(
				dbPath: ":memory:", host: "127.0.0.1", port: 0, access: AccessConfig(serviceTokens: ["tok"]))
			defer { Task { await server.stop() } }
			let url = "http://127.0.0.1:\(server.port)"

			let health = try await RelayClient.health(url: url)
			#expect(health.protocolVersion == 2)
			#expect(health.capabilities == ["pq-v2"])

			// Sync through CLI, verify cached capabilities appear in pq-status
			let env = ["VAULT_HOME": h, "VAULT_RELAY_TOKEN": "tok"]
			let syncOut = await VaultCommands.execute(
				["--json", "--passphrase-stdin", "--vault", "test", "sync", "--relay", url],
				secrets: ["pq-test-pw"], environment: env)
			#expect(syncOut.exitCode == 0)

			let statusOut = await VaultCommands.execute(
				["--json", "--vault", "test", "pq-status"], environment: env)
			#expect(statusOut.exitCode == 0)
			let sj = try JSONValue.parse(statusOut.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
			#expect(sj["ok"] == .bool(true))
			#expect(sj["relayProtocolVersion"]?.int == 2)
			#expect(sj["relayCapabilities"]?.array?.compactMap(\.string) == ["pq-v2"])
			#expect(sj["stalePendingCount"]?.int == 2)

			// Legacy v1 vault upgraded via CLI `vault pq-upgrade` (including on a run-only box!)
			let legacyDb = h + "/vaults/legacy.db"
			let leg = try await makeLegacyV1Store(path: legacyDb)
			leg.store.close()

			// Enable run-only mode: pq-status and pq-upgrade MUST still work on run-only boxes
			#expect(await VaultCommands.execute(["--json", "run-only", "enable"], environment: env).exitCode == 0)

			let upOut = await VaultCommands.execute(
				["--json", "--passphrase-stdin", "--vault", "legacy", "pq-upgrade", "--relay", url],
				secrets: ["pq-test-pw"], environment: env)
			#expect(upOut.exitCode == 0, "\(upOut.stdout) \(upOut.stderr)")
			let uj = try JSONValue.parse(upOut.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
			#expect(uj["ok"] == .bool(true))
			#expect(uj["alreadyUpgraded"] == .bool(false))
			#expect(uj["synced"] == .bool(true))
			#expect(uj["entryHash"]?.string != nil)

			let stAfter = await VaultCommands.execute(["--json", "--vault", "legacy", "pq-status"], environment: env)
			#expect(stAfter.exitCode == 0)
			let saj = try JSONValue.parse(stAfter.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
			#expect(saj["localHasPqKey"] == .bool(true))
			#expect(saj["localPublishedPqKey"] == .bool(true))
			#expect(saj["allActivePqReady"] == .bool(true))
			#expect(saj["relayProtocolVersion"]?.int == 2)

			// Syncing against a legacy v1 relay (omitting relayProtocolVersion/relayCapabilities)
			// caches protocolVersion = 1 and capabilities = [].
			let v1Relay = try await HTTPServer.start(host: "127.0.0.1", port: 0) { req in
				if req.path == "/sync" {
					return .json(
						200,
						JSONValue.obj([
							"ops": .array([]), "vector": .obj([:]), "authLog": .array([]),
							"rotations": .array([]), "grants": .array([]),
							"lacksAuth": .array([]), "lacksRotations": .array([]),
						]).serialized())
				}
				return .json(200, JSONValue.obj(["accepted": .int(0)]).serialized())
			}
			defer { Task { await v1Relay.stop() } }
			let v1Sync = await VaultCommands.execute(
				["--json", "--passphrase-stdin", "--vault", "test", "sync", "--relay", "http://127.0.0.1:\(v1Relay.port)"],
				secrets: ["pq-test-pw"], environment: env)
			#expect(v1Sync.exitCode == 0)
			let v1St = await VaultCommands.execute(["--json", "--vault", "test", "pq-status"], environment: env)
			let v1j = try JSONValue.parse(v1St.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
			#expect(v1j["relayProtocolVersion"]?.int == 1)
			#expect(v1j["relayCapabilities"]?.array?.isEmpty == true)
		#endif
	}

	@Test func legacyV1TokenTriggersWarningAndStageAFallback() async throws {
		let h = tempHome()
		defer { try? FileManager.default.removeItem(atPath: h) }
		let env = ["VAULT_HOME": h]
		#expect(await VaultCommands.execute(["--json", "--passphrase-stdin", "--vault", "owner", "init"], secrets: ["pw"], environment: env).exitCode == 0)

		// Construct a legacy v1 TokenA (no pqPub, no sig)
		let devSign = VaultCrypto.generateEd25519(), devEnc = VaultCrypto.generateX25519()
		let legacyA = TokenA(
			deviceId: AuthLog.deviceId(ofSignPub: devSign.publicKey.base64),
			signPub: devSign.publicKey.base64, encPub: devEnc.publicKey.base64)
		let addOut = await VaultCommands.execute(
			["--json", "--passphrase-stdin", "--vault", "owner", "device-add", "--token", legacyA.encoded],
			secrets: ["pw"], environment: env)
		#expect(addOut.exitCode == 0)
		#expect(addOut.stderr.contains("LEGACY v1 TOKEN"))
	}

	@Test func pqUpgradeSavedRelayCredentialErrorReturnsLocalResultAndExplicitRelayFails() async throws {
		let h = tempHome()
		defer { try? FileManager.default.removeItem(atPath: h) }
		try FileManager.default.createDirectory(atPath: h + "/vaults", withIntermediateDirectories: true)
		let env = ["VAULT_HOME": h]
		let missingTokenFile = h + "/does-not-exist.token"

		// Saved-relay path: unreadable --relay-token-file still commits locally and returns
		// exit 0 with synced: false, syncError, and entryHash.
		let savedDb = h + "/vaults/saved.db"
		let savedLeg = try await makeLegacyV1Store(path: savedDb)
		try VaultEngine.persistRelay(savedLeg.store, RelayInfo(url: "http://127.0.0.1:1"))
		savedLeg.store.close()
		let savedOut = await VaultCommands.execute(
			["--json", "--passphrase-stdin", "--vault", "saved", "pq-upgrade", "--relay-token-file", missingTokenFile],
			secrets: ["pq-test-pw"], environment: env)
		#expect(savedOut.exitCode == 0, "\(savedOut.stdout) \(savedOut.stderr)")
		let sj = try JSONValue.parse(savedOut.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
		#expect(sj["ok"] == .bool(true))
		#expect(sj["alreadyUpgraded"] == .bool(false))
		#expect(sj["entryHash"]?.string != nil)
		#expect(sj["synced"] == .bool(false))
		#expect(sj["syncError"]?.string?.contains("cannot read") == true)

		// Explicit --relay path: unreadable --relay-token-file still fails nonzero.
		let explicitDb = h + "/vaults/explicit.db"
		let expLeg = try await makeLegacyV1Store(path: explicitDb)
		expLeg.store.close()
		let expOut = await VaultCommands.execute(
			["--json", "--passphrase-stdin", "--vault", "explicit", "pq-upgrade", "--relay", "http://127.0.0.1:1", "--relay-token-file", missingTokenFile],
			secrets: ["pq-test-pw"], environment: env)
		#expect(expOut.exitCode != 0)
	}
}

// A client that predates device PQ keys runs `keystore enable/disable` on an upgraded
// device: it re-seals only the four classical private keys, skips the key-wrap lock,
// and leaves `meta["devicePqPub"]` behind. This mirrors that re-seal exactly.
private func oldClientSetKeystore(_ store: Store, enable: Bool, keystore: MemKeyStore) async throws {
	let kj = try JSONValue.parse(try #require(try store.meta("kdfParams")))
	let derived = try PasswordKDF.deriveKeys(password: pw, params: try KdfParams(json: kj))
	let current = try await VaultEngine.openWrapKey(store, derived.accountKey, keystore: keystore)
	let priv = try current.withData { try VaultEngine.openPriv(try #require(try store.meta("encPrivKeys")), key: $0) }
	let (wrap, meta) = enable ? try await VaultEngine.createWrapKey(derived.accountKey, keystore: keystore) : (derived.accountKey, WrapMeta())
	var us = priv.userSign.data, ue = priv.userEnc.data, ds = priv.deviceSign.data, de = priv.deviceEnc.data
	defer {
		SecureBytes.wipe(&us)
		SecureBytes.wipe(&ue)
		SecureBytes.wipe(&ds)
		SecureBytes.wipe(&de)
	}
	let resealed = try wrap.withData {
		try VaultEngine.sealPriv([("userSign", us), ("userEnc", ue), ("deviceSign", ds), ("deviceEnc", de)], under: $0)
	}
	try store.transaction {
		try VaultEngine.persistWrapMeta(store, meta)
		try store.setMeta("encPrivKeys", resealed)
	}
}

@Suite struct PQLostKeyRecoveryTests {
	@Test func oldClientResealLosesDevicePqAndPqUpgradeRotatesIt() async throws {
		// (keystore toggled by the old client, unlock before pq-upgrade?)
		for (enable, unlockFirst) in [(false, true), (true, false)] {
			let store = try memStore()
			let ks = MemKeyStore()
			let initRes = try await VaultEngine.initialize(store: store, password: pw, keystore: enable ? nil : ks, kdf: fastKdf)
			let before = try await VaultEngine.unlock(store: store, password: pw, keystore: ks)
			let stalePub = try #require(await before.publicKeys.devicePq?.base64)
			#expect(try store.meta("devicePqPub") == stalePub)

			try await oldClientSetKeystore(store, enable: enable, keystore: ks)
			let unlockKs: PlatformKeyStore? = enable ? ks : nil
			#expect(try store.meta("devicePqPub") == stalePub)

			if unlockFirst {
				// Unlock succeeds as a not-yet-upgraded device and drops the stale public key.
				let lost = try await VaultEngine.unlock(store: store, password: pw, keystore: unlockKs)
				#expect(await lost.publicKeys.devicePq == nil)
				#expect(await lost.priv.devicePq == nil)
				#expect(try store.meta("devicePqPub") == nil)
				try await lost.addItem(title: "still-works", fields: [("k", "v")])

				let st = try VaultEngine.pqStatus(store: store)
				#expect(st.localPqKeyLost && !st.localHasPqKey && !st.localPublishedPqKey && !st.allActivePqReady)
				#expect(st.activeDevices.first { $0.isCurrentDevice }?.hasPqKey == true)

				// No pairing token can come from this initialized device, and the entries and
				// tokens it emits while enrolling others never carry the stale key.
				#expect(throws: VaultError.self) { try VaultEngine.authNewDevice(store: store, password: pw, kdf: fastKdf) }
				#expect(throws: VaultError.self) { try VaultEngine.inviteInit(store: store, password: pw, kdf: fastKdf) }
				let knownHashes = Set(try store.authLog().map(\.hash))
				let s2 = try memStore()
				let a = try VaultEngine.authNewDevice(store: s2, password: pw, kdf: fastKdf)
				let b = try await lost.deviceAdd(a)
				let enrollerSas = await lost.enrollmentSas(for: a)
				#expect(try await VaultEngine.deviceConfirm(store: s2, password: pw, token: b) == enrollerSas)
				let sj = try memStore()
				let inv = try VaultEngine.inviteInit(store: sj, password: pw, kdf: fastKdf)
				let join = try await lost.shareVault(inv)
				let joinSas = try await VaultEngine.joinConfirm(store: sj, password: pw, token: join).sas
				#expect(joinSas == (await lost.enrollmentSas(for: inv)))
				let emitted = try store.authLog().filter { !knownHashes.contains($0.hash) }
				#expect(emitted.count == 2)
				for e in emitted { #expect(!e.json.stringify().contains(stalePub)) }
				#expect(b.epochGrants.values.allSatisfy { !$0.json.stringify().contains(stalePub) })
				#expect(!b.userPriv.json.stringify().contains(stalePub))
				#expect(join.epochGrants.values.allSatisfy { !$0.json.stringify().contains(stalePub) })
			}

			// pq-upgrade mints a fresh key, re-seals the bundle and publishes a rotation.
			let res = try await VaultEngine.pqUpgrade(store: store, password: pw, keystore: unlockKs)
			#expect(!res.alreadyUpgraded && res.replacedLostKey)
			let entryHash = try #require(res.entryHash)
			#expect(res.devicePqPub != stalePub)
			#expect(try store.meta("devicePqPub") == res.devicePqPub)

			let chain = try store.authLog()
			let pqEntries = chain.filter {
				$0.body.str("deviceId") == initRes.deviceId && $0.body.str("devicePqPub") != nil
			}
			#expect(pqEntries.map { $0.body.str("devicePqPub") } == [stalePub, res.devicePqPub])
			let m = try AuthLog.replay(chain, expectedVaultId: initRes.vaultId)
			#expect(m.appliedHashes.contains(entryHash))
			#expect(m.members[initRes.userId]?.devices[initRes.deviceId]?.pqPub == res.devicePqPub)

			let healed = try await VaultEngine.unlock(store: store, password: pw, keystore: unlockKs)
			#expect(await healed.publicKeys.devicePq?.base64 == res.devicePqPub)
			let st = try VaultEngine.pqStatus(store: store)
			#expect(!st.localPqKeyLost && st.localHasPqKey && st.localPublishedPqKey)

			let again = try await VaultEngine.pqUpgrade(store: store, password: pw, keystore: unlockKs)
			#expect(again.alreadyUpgraded && !again.replacedLostKey && again.devicePqPub == res.devicePqPub)

			// A private key that is present but does not match the metadata is still corruption,
			// and is never silently treated as lost.
			let tampered = try VaultCrypto.generateXWing().publicKey.base64
			try store.setMeta("devicePqPub", tampered)
			await #expect(throws: VaultError.corrupt("devicePqPub")) {
				try await VaultEngine.unlock(store: store, password: pw, keystore: unlockKs)
			}
			await #expect(throws: VaultError.corrupt("devicePqPub")) {
				try await VaultEngine.pqUpgrade(store: store, password: pw, keystore: unlockKs)
			}
			#expect(try store.meta("devicePqPub") == tampered)
		}
	}

	@Test func pqStatusAndPqUpgradeCLIReportLostKey() async throws {
		let h = NSTemporaryDirectory() + "vault-pq-lost-\(UUID().uuidString)"
		defer { try? FileManager.default.removeItem(atPath: h) }
		try FileManager.default.createDirectory(atPath: h + "/vaults", withIntermediateDirectories: true)
		let env = ["VAULT_HOME": h]

		let store = try Store(path: h + "/vaults/lost.db")
		_ = try await VaultEngine.initialize(store: store, password: pw, kdf: fastKdf)
		let stalePub = try #require(try store.meta("devicePqPub"))
		try await oldClientSetKeystore(store, enable: false, keystore: MemKeyStore())
		_ = try await VaultEngine.unlock(store: store, password: pw)
		store.close()

		let text = await VaultCommands.execute(["--vault", "lost", "pq-status"], environment: env)
		#expect(text.exitCode == 0)
		#expect(text.stdout.contains("local PQ key: lost, run pq-upgrade"))
		#expect(!text.stdout.contains(stalePub))
		let lostJSON = await VaultCommands.execute(["--json", "--vault", "lost", "pq-status"], environment: env)
		let lj = try JSONValue.parse(lostJSON.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
		#expect(lj["localPqKeyLost"] == .bool(true))
		#expect(lj["localHasPqKey"] == .bool(false))
		#expect(lj["allActivePqReady"] == .bool(false))

		let up = await VaultCommands.execute(
			["--json", "--passphrase-stdin", "--vault", "lost", "pq-upgrade"], secrets: ["pq-test-pw"], environment: env)
		#expect(up.exitCode == 0, "\(up.stdout) \(up.stderr)")
		let uj = try JSONValue.parse(up.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
		#expect(uj["replacedLostKey"] == .bool(true))
		#expect(uj["alreadyUpgraded"] == .bool(false))
		#expect(uj["devicePqPub"]?.string != stalePub)

		let after = await VaultCommands.execute(["--json", "--vault", "lost", "pq-status"], environment: env)
		let aj = try JSONValue.parse(after.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
		#expect(aj["localPqKeyLost"] == .bool(false))
		#expect(aj["localHasPqKey"] == .bool(true))
		#expect(aj["localPublishedPqKey"] == .bool(true))
	}
}
