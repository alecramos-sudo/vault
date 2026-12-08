import Foundation
import Testing

@testable import VaultCore

private let livenessKdf = KdfParams.scrypt(salt: Data(repeating: 11, count: 16), n: 1024, r: 8, p: 1, length: 32)
private let livenessPass = Data("liveness-pw".utf8)

private func syncStores(_ from: Store, _ to: Store) throws {
	for e in try from.authLog() where e.body.type != "genesis" { try to.appendAuthEntry(e) }
	for r in try from.rotations() {
		if let p = RotationRecord.parse(r) {
			try to.putRotation(epoch: p.epoch, deviceId: p.deviceId, record: r)
		}
	}
	try to.putOps(try from.allOps())
}

private func opKeyCommit(_ op: OpEnvelope) throws -> String? {
	try JSONValue.parse(Data(base64: op.payload))["keyCommit"]?.string
}

@Suite struct RotationLivenessTests {
	private func setupTwoDeviceVault() async throws -> (Store, VaultEngine, Store, VaultEngine) {
		let sOwner = try Store(path: ":memory:")
		let sMember = try Store(path: ":memory:")
		_ = try await VaultEngine.initialize(store: sOwner, password: livenessPass, kdf: livenessKdf)
		let owner = try await VaultEngine.unlock(store: sOwner, password: livenessPass)
		try await owner.addItem(title: "initial", fields: [("username", "alice"), ("password", "pw1")])

		let invite = try VaultEngine.inviteInit(store: sMember, password: livenessPass, kdf: livenessKdf)
		let joinToken = try await owner.shareVault(invite, role: .member)
		_ = try await VaultEngine.joinConfirm(store: sMember, password: livenessPass, token: joinToken)

		try syncStores(sMember, sOwner)
		try syncStores(sOwner, sMember)
		try await owner.rebuildSession()
		let member = try await VaultEngine.unlock(store: sMember, password: livenessPass)
		#expect(await member.currentEpoch == 1)
		#expect(await member.item(title: "initial")?.passwords == ["pw1"])
		return (sOwner, owner, sMember, member)
	}

	private func assertWriteBlockedThenRecovers(
		sOwner: Store, owner: VaultEngine, sMember: Store, member: VaultEngine,
		epoch2: RotationRecord
	) async throws {
		let epoch1Commit = await member.currentKeyCommit

		// Import the authentic epoch-2 rotation into the member without a usable grant for it.
		let imported = try await member.importAuthAndRotations([], [epoch2.serialized])
		#expect(imported.rotations == 1)
		try await member.rebuildSession()

		#expect(await member.currentEpoch == 2)
		#expect(await member.currentKeyCommit == epoch2.keyCommit)
		// Historical epoch-1 items remain readable.
		#expect(await member.item(title: "initial")?.passwords == ["pw1"])

		let opsBefore = try sMember.allOps().count
		await #expect(throws: VaultError.noCurrentKey) {
			try await member.addItem(title: "blocked-add", fields: [("password", "nope")])
		}
		await #expect(throws: VaultError.noCurrentKey) {
			try await member.editItem(title: "initial", fields: [("username", "mutated")])
		}
		await #expect(throws: VaultError.noCurrentKey) {
			try await member.removeItem(title: "initial")
		}
		// Never writes under a stale key.
		#expect(try sMember.allOps().count == opsBefore)
		#expect(await member.item(title: "blocked-add") == nil)
		#expect(await member.item(title: "initial")?.fields["username"] == "alice")

		// A fresh unlock also enforces noCurrentKey rather than falling back to epoch 1.
		let reopened = try await VaultEngine.unlock(store: sMember, password: livenessPass)
		#expect(await reopened.currentEpoch == 2)
		await #expect(throws: VaultError.noCurrentKey) {
			try await reopened.addItem(title: "blocked-reopened", fields: [])
		}
		#expect(try sMember.allOps().count == opsBefore)

		// Owner adopts epoch 2 and issues epoch 3 with a v1 grant for every active device.
		_ = try await owner.importAuthAndRotations([], [epoch2.serialized])
		try await owner.rebuildSession()
		#expect(await owner.currentEpoch == 2)
		#expect(try await owner.rotate() == 3)
		let epoch3Commit = await owner.currentKeyCommit
		#expect(epoch3Commit != epoch1Commit && epoch3Commit != epoch2.keyCommit)

		// Member receives epoch 3 and recovers normal read/write liveness.
		_ = try await member.importAuthAndRotations([], try sOwner.rotations())
		try sMember.putOps(try sOwner.allOps())
		try await member.rebuildSession()
		#expect(await member.currentEpoch == 3)
		#expect(await member.currentKeyCommit == epoch3Commit)

		let opsBeforeRecoveryWrite = try sMember.allOps().count
		try await member.addItem(title: "recovered", fields: [("password", "pw3")])
		try await member.editItem(title: "initial", fields: [("username", "alice-v3")])
		let allOpsAfter = try sMember.allOps()
		#expect(allOpsAfter.count > opsBeforeRecoveryWrite)

		// Every newly written member op is encrypted under epoch 3, never stale epoch 1.
		let memberId = await member.deviceId
		let memberOps = allOpsAfter.filter { $0.deviceId == memberId }
		#expect(!memberOps.isEmpty)
		for op in memberOps {
			#expect(try opKeyCommit(op) == epoch3Commit)
		}

		// Owner syncs and decrypts the recovered member's writes.
		try syncStores(sMember, sOwner)
		try await owner.rebuildSession()
		#expect(await owner.item(title: "recovered")?.passwords == ["pw3"])
		#expect(await owner.item(title: "initial")?.fields["username"] == "alice-v3")

		// Fresh unlock on member preserves recovered state and epoch.
		let afterUnlock = try await VaultEngine.unlock(store: sMember, password: livenessPass)
		#expect(await afterUnlock.currentEpoch == 3)
		#expect(await afterUnlock.item(title: "recovered")?.passwords == ["pw3"])
		try await afterUnlock.removeItem(title: "recovered")
		#expect(await afterUnlock.item(title: "recovered") == nil)
	}

	private func signEpoch2(
		sOwner: Store, owner: VaultEngine, k2: Data, grants: OrderedMap<String, SealedGrant>
	) async throws -> RotationRecord {
		let ownerDevId = await owner.deviceId
		let hlc = try await owner.nextHlc()
		let observed = try sOwner.authHashes()
		let signPriv = await owner.priv.deviceSign
		return try signPriv.withData { privBytes in
			try Rotation.sign(
				RotationRecord(
					epoch: 2, baseEpoch: 1, hlc: hlc, deviceId: ownerDevId,
					keyCommit: Rotation.keyCommit(k2), grants: grants, observed: observed,
					signerId: ownerDevId),
				deviceSignPriv: privBytes)
		}
	}

	@Test func v1RotationOmittingDeviceFailsWritesWithNoCurrentKeyAndRecovers() async throws {
		let (sOwner, owner, sMember, member) = try await setupTwoDeviceVault()

		// Authentic epoch-2 v1 rotation containing a grant only for the owner (omitting member).
		let k2 = VaultCrypto.randomBytes(32)
		var grants = OrderedMap<String, SealedGrant>()
		let ownerEncPub = await owner.publicKeys.deviceEnc
		grants[ownerEncPub.base64] = SealedGrant(try SealedBoxes.seal(k2, to: ownerEncPub))

		let epoch2 = try await signEpoch2(sOwner: sOwner, owner: owner, k2: k2, grants: grants)
		try await assertWriteBlockedThenRecovers(
			sOwner: sOwner, owner: owner, sMember: sMember, member: member, epoch2: epoch2)
	}

	@Test func v2OnlyGrantKeyedByDeviceIdFailsWritesWithNoCurrentKeyAndRecovers() async throws {
		let (sOwner, owner, sMember, member) = try await setupTwoDeviceVault()

		// Authentic epoch-2 rotation with a v1 grant for owner and only a v2 grant for member
		// (keyed by member deviceId per v2 wire format).
		let k2 = VaultCrypto.randomBytes(32)
		let memberXWing = try VaultCrypto.generateXWing()
		let v2Ctx = SealContext(
			purpose: .epoch, vaultId: await owner.vaultId, recipientId: await member.deviceId, epoch: 2)
		let v2Env = try SealedBoxes.sealV2(k2, to: memberXWing.publicKey, context: v2Ctx)

		var grants = OrderedMap<String, SealedGrant>()
		let ownerEncPub = await owner.publicKeys.deviceEnc
		grants[ownerEncPub.base64] = SealedGrant(try SealedBoxes.seal(k2, to: ownerEncPub))
		grants[await member.deviceId] = try SealedGrant(v2Envelope: v2Env)

		let epoch2 = try await signEpoch2(sOwner: sOwner, owner: owner, k2: k2, grants: grants)
		try await assertWriteBlockedThenRecovers(
			sOwner: sOwner, owner: owner, sMember: sMember, member: member, epoch2: epoch2)
	}

	@Test func v2OnlyGrantKeyedByEncPubFailsWritesWithNoCurrentKeyAndRecovers() async throws {
		let (sOwner, owner, sMember, member) = try await setupTwoDeviceVault()

		// Authentic epoch-2 rotation where the member's X25519 encPub slot carries only a v2 grant
		// (recoverEpochKeys sees the key but g.sealedBox is nil).
		let k2 = VaultCrypto.randomBytes(32)
		let memberXWing = try VaultCrypto.generateXWing()
		let v2Ctx = SealContext(
			purpose: .epoch, vaultId: await owner.vaultId, recipientId: await member.deviceId, epoch: 2)
		let v2Env = try SealedBoxes.sealV2(k2, to: memberXWing.publicKey, context: v2Ctx)

		var grants = OrderedMap<String, SealedGrant>()
		let ownerEncPub = await owner.publicKeys.deviceEnc
		let memberEncPub = await member.publicKeys.deviceEnc
		grants[ownerEncPub.base64] = SealedGrant(try SealedBoxes.seal(k2, to: ownerEncPub))
		grants[memberEncPub.base64] = try SealedGrant(v2Envelope: v2Env)

		let epoch2 = try await signEpoch2(sOwner: sOwner, owner: owner, k2: k2, grants: grants)
		try await assertWriteBlockedThenRecovers(
			sOwner: sOwner, owner: owner, sMember: sMember, member: member, epoch2: epoch2)
	}
}
