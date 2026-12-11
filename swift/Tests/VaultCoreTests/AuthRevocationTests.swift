import Foundation
import Testing

@testable import VaultCore

// Causal revocation (mirrors worker/test/authlog.test.ts). A removed device can
// sign a new entry whose parents predate its removal and retry (here: a nonce
// field) until the entry's hash sorts ahead of the removal. Replay must reject
// it anyway: once a removal of X applies, X's entries count only if they are
// ancestors of that removal.

private struct Ident {
	let sign = VaultCrypto.generateEd25519()
	let enc = VaultCrypto.generateX25519()
	var signPub: String { sign.publicKey.base64 }
	var deviceId: String { AuthLog.deviceId(ofSignPub: signPub) }
}

private struct Signer {
	let deviceId: String
	let priv: Data
}

private let vault = "v1"

private func pqKey(_ fill: UInt8) -> String { Data(repeating: fill, count: VaultCrypto.xWingPublicKeySize).base64 }

private func add(_ chain: inout [LogEntry], _ body: EntryBody, _ signerId: String, _ kind: SignerKind, _ priv: Data) throws {
	chain.append(
		try AuthLog.makeEntry(parents: AuthLog.heads(chain), body: body, signerId: signerId, signerKind: kind, signerPriv: priv))
}

private func enroll(_ chain: inout [LogEntry], _ userId: String, _ dev: Ident, _ signerId: String, _ kind: SignerKind, _ priv: Data) throws
	-> Signer
{
	try add(
		&chain, .addDevice(userId: userId, deviceId: dev.deviceId, deviceSignPub: dev.signPub, deviceEncPub: dev.enc.publicKey.base64),
		signerId, kind, priv)
	try add(&chain, .proveDevice(userId: userId, deviceId: dev.deviceId), dev.deviceId, .device, dev.sign.privateKey)
	return Signer(deviceId: dev.deviceId, priv: dev.sign.privateKey)
}

private func userBody(_ uid: String, _ who: Ident, _ role: Role) -> EntryBody {
	.addUser(userId: uid, userSignPub: who.signPub, userEncPub: who.enc.publicKey.base64, role: role)
}

private func withField(_ body: EntryBody, _ key: String, _ value: JSONValue) -> EntryBody {
	guard case .object(var m) = body.raw else { return body }
	m.append(JSONMember(key, value))
	return EntryBody(raw: .object(m))
}

private func grindBefore(_ parents: [String], _ body: EntryBody, _ signerId: String, _ priv: Data, before: String) throws -> LogEntry {
	for n in 0..<10_000 {
		let e = try AuthLog.makeEntry(
			parents: parents, body: withField(body, "n", .int(Int64(n))), signerId: signerId, signerKind: .device, signerPriv: priv)
		if jsLess(e.hash, before) { return e }
	}
	throw AuthError(message: "grind failed")
}

private struct Fixture {
	var base: [LogEntry] = []
	let owner: Signer
	let alice: Signer
	let bob: Signer
	let removal: LogEntry
}

private func fixture() throws -> Fixture {
	var chain: [LogEntry] = []
	let o = Ident()
	try add(&chain, .genesis(vaultId: vault, userId: "owner", userSignPub: o.signPub, userEncPub: o.enc.publicKey.base64), "owner", .user, o.sign.privateKey)
	let owner = try enroll(&chain, "owner", Ident(), "owner", .user, o.sign.privateKey)
	func member(_ uid: String) throws -> Signer {
		let who = Ident()
		try add(&chain, userBody(uid, who, .admin), owner.deviceId, .device, owner.priv)
		return try enroll(&chain, uid, Ident(), uid, .user, who.sign.privateKey)
	}
	let alice = try member("alice")
	let bob = try member("bob")
	let removal = try AuthLog.makeEntry(
		parents: AuthLog.heads(chain), body: .removeDevice(userId: "alice", deviceId: alice.deviceId), signerId: owner.deviceId,
		signerKind: .device, signerPriv: owner.priv)
	return Fixture(base: chain, owner: owner, alice: alice, bob: bob, removal: removal)
}

private func orders(_ all: [LogEntry]) -> [[LogEntry]] { [all, all.reversed(), all.shuffled()] }

@Suite struct AuthRevocationTests {
	@Test func removedAdminCannotMintAnAdminBySortingAheadOfItsRemoval() throws {
		let f = try fixture()
		let mallory = Ident()
		let mint = try grindBefore(
			AuthLog.heads(f.base), userBody("mallory", mallory, .admin), f.alice.deviceId, f.alice.priv, before: f.removal.hash)
		#expect(jsLess(mint.hash, f.removal.hash), "the forged entry sorts ahead of the removal")
		var all = f.base + [f.removal, mint]
		let boot = try enroll(&all, "mallory", Ident(), "mallory", .user, mallory.sign.privateKey)
		for entries in orders(all) {
			let m = try AuthLog.replay(entries, expectedVaultId: vault)
			#expect(m.appliedHashes.contains(f.removal.hash))
			#expect(!m.appliedHashes.contains(mint.hash), "the concurrent add-user is rejected")
			#expect(m.members["mallory"]?.active != true, "no new admin account")
			#expect(AuthLog.deviceSignKey(m, boot.deviceId) == nil)
		}
		let fresh = Array(all[f.base.count...])
		#expect(AuthLog.admissible(fresh, existing: f.base, expectedVaultId: vault).map(\.hash) == [f.removal.hash])
	}

	@Test(arguments: ["set-device-pq", "add-device", "add-user", "remove-user", "remove-device"])
	func removedDevicesConcurrentEntryIsRejected(_ kind: String) throws {
		let f = try fixture()
		let newDev = Ident()
		let body: EntryBody
		let check: (Membership) -> Bool
		switch kind {
		case "set-device-pq":
			body = .setDevicePq(userId: "alice", deviceId: f.alice.deviceId, devicePqPub: pqKey(7))
			check = { _ in true }
		case "add-device":
			body = .addDevice(userId: "alice", deviceId: newDev.deviceId, deviceSignPub: newDev.signPub, deviceEncPub: newDev.enc.publicKey.base64)
			check = { m in
				m.members["alice"]?.devices.has(newDev.deviceId) == false && m.members["alice"]?.pendingDevices.has(newDev.deviceId) == false
			}
		case "add-user":
			body = userBody("eve", Ident(), .member)
			check = { m in m.members["eve"] == nil }
		case "remove-user":
			body = .removeUser(userId: "bob")
			check = { m in m.members["bob"]?.active == true }
		default:
			body = .removeDevice(userId: "bob", deviceId: f.bob.deviceId)
			check = { m in AuthLog.deviceSignKey(m, f.bob.deviceId) != nil }
		}
		let e = try grindBefore(AuthLog.heads(f.base), body, f.alice.deviceId, f.alice.priv, before: f.removal.hash)
		for entries in orders(f.base + [f.removal, e]) {
			let m = try AuthLog.replay(entries, expectedVaultId: vault)
			#expect(m.appliedHashes.contains(f.removal.hash), "\(kind)")
			#expect(!m.appliedHashes.contains(e.hash), "\(kind): concurrent entry rejected")
			#expect(check(m), "\(kind)")
		}
		#expect(AuthLog.admissible([f.removal, e], existing: f.base, expectedVaultId: vault).map(\.hash) == [f.removal.hash])
	}

	@Test func removedPendingDeviceCannotProveAheadOfItsRemoval() throws {
		let f = try fixture()
		let w = Ident()
		var base = f.base
		try add(
			&base, .addDevice(userId: "owner", deviceId: w.deviceId, deviceSignPub: w.signPub, deviceEncPub: w.enc.publicKey.base64),
			f.owner.deviceId, .device, f.owner.priv)
		let removal = try AuthLog.makeEntry(
			parents: AuthLog.heads(base), body: .removeDevice(userId: "owner", deviceId: w.deviceId), signerId: f.owner.deviceId,
			signerKind: .device, signerPriv: f.owner.priv)
		let prove = try grindBefore(
			AuthLog.heads(base), .proveDevice(userId: "owner", deviceId: w.deviceId), w.deviceId, w.sign.privateKey, before: removal.hash)
		let m = try AuthLog.replay(base + [removal, prove], expectedVaultId: vault)
		#expect(!m.appliedHashes.contains(prove.hash))
		#expect(m.deviceKeys[w.deviceId] == nil, "the key never became a proven device key")
	}

	@Test func removedDevicesEntriesBeforeItsRemovalStillCount() throws {
		let f = try fixture()
		var all = f.base
		try add(&all, userBody("carol", Ident(), .member), f.alice.deviceId, .device, f.alice.priv)
		let carolAdd = all.last!
		try add(&all, .removeDevice(userId: "alice", deviceId: f.alice.deviceId), f.owner.deviceId, .device, f.owner.priv)
		for entries in orders(all) {
			let m = try AuthLog.replay(entries, expectedVaultId: vault)
			#expect(m.appliedHashes.contains(carolAdd.hash))
			#expect(m.members["carol"]?.active == true)
			#expect(AuthLog.deviceSignKey(m, f.alice.deviceId) == nil)
		}
	}

	@Test func admissionKeepsARejectedParentThatAValidDescendantNeeds() throws {
		let f = try fixture()
		// alice publishes a PQ key concurrently with her removal; bob sees the PQ
		// entry (not the removal) and adds carol on top of it.
		var pq: LogEntry
		var n: UInt8 = 1
		repeat {
			pq = try AuthLog.makeEntry(
				parents: AuthLog.heads(f.base), body: .setDevicePq(userId: "alice", deviceId: f.alice.deviceId, devicePqPub: pqKey(n)),
				signerId: f.alice.deviceId, signerKind: .device, signerPriv: f.alice.priv)
			n &+= 1
		} while !jsLess(f.removal.hash, pq.hash)  // the order where the old replay drops it
		let carol = try AuthLog.makeEntry(
			parents: [pq.hash], body: userBody("carol", Ident(), .member), signerId: f.bob.deviceId, signerKind: .device, signerPriv: f.bob.priv)
		let existing = f.base + [f.removal]
		let admitted = AuthLog.admissible([pq, carol], existing: existing, expectedVaultId: vault)
		#expect(admitted.map(\.hash) == [pq.hash, carol.hash], "parent kept with its child")
		let m = try AuthLog.replay(existing + admitted, expectedVaultId: vault)
		#expect(!m.appliedHashes.contains(pq.hash), "kept, but it does nothing on its own")
		#expect(m.members["carol"]?.active == true, "carol survives the next replay")
		#expect(m.members["alice"]?.devices.has(f.alice.deviceId) == false)
	}

	@Test func admissionRetainsOnlyKnownKeySameRootWithinCaps() throws {
		let f = try fixture()
		let existing = f.base + [f.removal]
		func child(_ parents: [String]) throws -> LogEntry {
			try AuthLog.makeEntry(
				parents: parents, body: userBody("u\(parents.count)-\(parents[0].prefix(6))", Ident(), .member), signerId: f.bob.deviceId,
				signerKind: .device, signerPriv: f.bob.priv)
		}
		func pqBy(_ parents: [String], _ n: Int, _ s: Signer? = nil) throws -> LogEntry {
			let s = s ?? f.alice
			return try AuthLog.makeEntry(
				parents: parents, body: .setDevicePq(userId: "alice", deviceId: s.deviceId, devicePqPub: pqKey(UInt8(n % 256))),
				signerId: s.deviceId, signerKind: .device, signerPriv: s.priv)
		}
		func admit(_ c: [LogEntry]) -> [LogEntry] { AuthLog.admissible(c, existing: existing, expectedVaultId: vault) }

		// An unknown key: neither the parent nor its child is stored.
		let s = Ident()
		let junk = try pqBy(AuthLog.heads(f.base), 1, Signer(deviceId: s.deviceId, priv: s.sign.privateKey))
		#expect(admit([junk, try child([junk.hash])]).isEmpty)

		// A parent rooted in another vault's genesis is never retained.
		let r = Ident()
		let rival = try AuthLog.makeEntry(
			parents: [], body: .genesis(vaultId: "other", userId: "owner", userSignPub: r.signPub, userEncPub: r.enc.publicKey.base64),
			signerId: "owner", signerKind: .user, signerPriv: r.sign.privateKey)
		#expect(admit([rival, try child([rival.hash] + AuthLog.heads(f.base))]).isEmpty)

		// Oversized entries are not retained.
		let big = try AuthLog.makeEntry(
			parents: AuthLog.heads(f.base),
			body: withField(
				.setDevicePq(userId: "alice", deviceId: f.alice.deviceId, devicePqPub: pqKey(3)), "pad",
				.string(String(repeating: "x", count: AuthLog.maxRetainedEntryBytes))),
			signerId: f.alice.deviceId, signerKind: .device, signerPriv: f.alice.priv)
		#expect(admit([big, try child([big.hash])]).isEmpty)

		// Depth: a chain of maxRetainedDepth rejected entries is kept; one more is not.
		func chainOf(_ len: Int) throws -> [LogEntry] {
			var out: [LogEntry] = []
			var parents = AuthLog.heads(f.base)
			for i in 0..<len {
				let e = try pqBy(parents, 10 + i)
				out.append(e)
				parents = [e.hash]
			}
			return out
		}
		let deepOk = try chainOf(AuthLog.maxRetainedDepth)
		#expect(admit(deepOk + [try child([deepOk.last!.hash])]).count == AuthLog.maxRetainedDepth + 1)
		let tooDeep = try chainOf(AuthLog.maxRetainedDepth + 1)
		#expect(admit(tooDeep + [try child([tooDeep.last!.hash])]).isEmpty)

		// Count: at most maxRetainedAncestors rejected parents per admission.
		let wide = try (0...AuthLog.maxRetainedAncestors).map { try pqBy(AuthLog.heads(f.base), 100 + $0) }
		#expect(admit(wide + [try child(wide.map(\.hash))]).isEmpty)
		let fits = Array(wide.prefix(AuthLog.maxRetainedAncestors))
		#expect(admit(fits + [try child(fits.map(\.hash))]).count == AuthLog.maxRetainedAncestors + 1)
	}
}
