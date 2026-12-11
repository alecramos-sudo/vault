import Foundation

// Signed membership log (spec §5, §15.10): a signed Merkle DAG.
// Entries reference the heads they observed and are signed over content+parents,
// so concurrent membership edits reconcile deterministically at replay.

public enum Role: String, Sendable { case owner, admin, member }

public enum SignerKind: String, Sendable { case user, device }

// An entry body kept as ordered JSON: the canonical bytes are
// `JSON.stringify(body)` of whatever the author produced, so member order (and
// unknown future types) must survive a parse/serialize round trip.
public struct EntryBody: Sendable, Equatable {
	public var raw: JSONValue
	public init(raw: JSONValue) { self.raw = raw }

	public var type: String? { raw["type"]?.string }
	public func str(_ k: String) -> String? { raw[k]?.string }

	public static func genesis(
		vaultId: String, userId: String, userSignPub: String, userEncPub: String
	) -> EntryBody {
		EntryBody(
			raw: .obj([
				"type": "genesis", "vaultId": .string(vaultId), "userId": .string(userId),
				"userSignPub": .string(userSignPub), "userEncPub": .string(userEncPub),
				"role": "owner",
			]))
	}
	public static func addUser(userId: String, userSignPub: String, userEncPub: String, role: Role)
		-> EntryBody
	{
		EntryBody(
			raw: .obj([
				"type": "add-user", "userId": .string(userId), "userSignPub": .string(userSignPub),
				"userEncPub": .string(userEncPub), "role": .string(role.rawValue),
			]))
	}
	public static func addDevice(
		userId: String, deviceId: String, deviceSignPub: String, deviceEncPub: String,
		devicePqPub: String? = nil, createdAtMs: Int64? = nil
	) -> EntryBody {
		var m: [JSONMember] = [
			JSONMember("type", "add-device"), JSONMember("userId", .string(userId)),
			JSONMember("deviceId", .string(deviceId)), JSONMember("deviceSignPub", .string(deviceSignPub)),
			JSONMember("deviceEncPub", .string(deviceEncPub)),
		]
		if let devicePqPub { m.append(JSONMember("devicePqPub", .string(devicePqPub))) }
		if let createdAtMs { m.append(JSONMember("createdAtMs", .int(createdAtMs))) }
		return EntryBody(raw: .object(m))
	}
	public static func setDevicePq(userId: String, deviceId: String, devicePqPub: String) -> EntryBody {
		EntryBody(
			raw: .obj([
				"type": "set-device-pq", "userId": .string(userId), "deviceId": .string(deviceId),
				"devicePqPub": .string(devicePqPub),
			]))
	}
	public static func proveDevice(userId: String, deviceId: String) -> EntryBody {
		EntryBody(raw: .obj(["type": "prove-device", "userId": .string(userId), "deviceId": .string(deviceId)]))
	}
	public static func removeDevice(userId: String, deviceId: String) -> EntryBody {
		EntryBody(raw: .obj(["type": "remove-device", "userId": .string(userId), "deviceId": .string(deviceId)]))
	}
	public static func removeUser(userId: String) -> EntryBody {
		EntryBody(raw: .obj(["type": "remove-user", "userId": .string(userId)]))
	}

	// Structural check of an entry body.
	public var wellFormed: Bool {
		guard case .object = raw, let t = type else { return false }
		func s(_ k: String) -> Bool { str(k) != nil }
		switch t {
		case "genesis":
			return s("vaultId") && s("userId") && s("userSignPub") && s("userEncPub") && str("role") == "owner"
		case "add-user": return s("userId") && s("userSignPub") && s("userEncPub") && s("role")
		case "add-device":
			guard s("userId") && s("deviceId") && s("deviceSignPub") && s("deviceEncPub") else { return false }
			if let pq = raw["devicePqPub"], pq.string == nil { return false }
			if let ts = raw["createdAtMs"] {
				guard let n = ts.int, AuthLog.validCreatedAtMs(n) != nil else { return false }
			}
			return true
		case "set-device-pq": return s("userId") && s("deviceId") && s("devicePqPub")
		case "prove-device", "remove-device": return s("userId") && s("deviceId")
		case "remove-user": return s("userId")
		default: return true  // newer entry type: relayed opaquely, skipped at replay
		}
	}
}

// A signed DAG node. `hash` is derived (cached for keying), not signed.
public struct LogEntry: Sendable, Equatable {
	public var parents: [String]
	public var body: EntryBody
	public var signerId: String
	public var signerKind: SignerKind
	public var sig: String  // base64 Ed25519 over canonicalBytes
	public var hash: String

	public init(
		parents: [String], body: EntryBody, signerId: String, signerKind: SignerKind, sig: String,
		hash: String
	) {
		self.parents = parents
		self.body = body
		self.signerId = signerId
		self.signerKind = signerKind
		self.sig = sig
		self.hash = hash
	}

	public var json: JSONValue {
		.obj([
			"parents": .array(parents.map { .string($0) }), "body": body.raw,
			"signerId": .string(signerId), "signerKind": .string(signerKind.rawValue),
			"sig": .string(sig), "hash": .string(hash),
		])
	}

	// Parses and structurally validates (`wellFormedEntry`); nil if malformed.
	public init?(json: JSONValue) {
		guard case .object = json, let parentsJ = json["parents"]?.array,
			let body = json["body"], let signerId = json["signerId"]?.string,
			let kind = json["signerKind"]?.string.flatMap(SignerKind.init(rawValue:)),
			let sig = json["sig"]?.string
		else { return nil }
		var parents: [String] = []
		for p in parentsJ {
			guard let s = p.string else { return nil }
			parents.append(s)
		}
		let b = EntryBody(raw: body)
		guard b.wellFormed else { return nil }
		self.init(parents: parents, body: b, signerId: signerId, signerKind: kind, sig: sig, hash: "")
		self.hash = AuthLog.entryHash(self)
	}
}

public struct Device: Sendable {
	public var deviceId: String
	public var signPub: String
	public var encPub: String
	public var pqPub: String?
	public var createdAtMs: Int64?
	public var enrolledByDeviceId: String?
	public var enrolledAtHash: String
}

public struct Member: Sendable {
	public var userId: String
	public var signPub: String
	public var encPub: String
	public var role: Role
	public var active: Bool
	public var devices = OrderedMap<String, Device>()
	public var pendingDevices = OrderedMap<String, Device>()
	public var hasEverHadDevice = false
	public var addedByDeviceId: String?
}

public struct Membership: Sendable {
	public var vaultId: String
	public var members = OrderedMap<String, Member>()
	public var deviceKeys: [String: Data] = [:]
	public var deviceOwners: [String: String] = [:]
	public var appliedHashes: Set<String> = []
}

struct AuthError: Error { let message: String }

public enum AuthLog {
	// Upper bound matching JavaScript's Number.MAX_SAFE_INTEGER (2^53 - 1) so Swift
	// and the Cloudflare Worker accept the exact same `createdAtMs` range.
	public static let maxCreatedAtMs: Int64 = 9_007_199_254_740_991

	public static func validCreatedAtMs(_ ms: Int64) -> Int64? {
		(0...maxCreatedAtMs).contains(ms) ? ms : nil
	}

	// The bytes that are signed and hashed; parents sorted for canonical form.
	public static func canonicalBytes(
		parents: [String], body: EntryBody, signerId: String, signerKind: SignerKind
	) -> Data {
		JSONValue.obj([
			"parents": .array(parents.jsSorted().map { .string($0) }), "body": body.raw,
			"signerId": .string(signerId), "signerKind": .string(signerKind.rawValue),
		]).serialized()
	}

	public static func entryHash(_ e: LogEntry) -> String {
		VaultCrypto.sha256(
			canonicalBytes(parents: e.parents, body: e.body, signerId: e.signerId, signerKind: e.signerKind)
		).hex
	}

	public static func makeEntry(
		parents: [String], body: EntryBody, signerId: String, signerKind: SignerKind, signerPriv: Data
	) throws -> LogEntry {
		let p = parents.jsSorted()
		let bytes = canonicalBytes(parents: p, body: body, signerId: signerId, signerKind: signerKind)
		return LogEntry(
			parents: p, body: body, signerId: signerId, signerKind: signerKind,
			sig: try VaultCrypto.sign(bytes, signerPriv).base64, hash: VaultCrypto.sha256(bytes).hex)
	}

	// Entries not referenced as a parent by any other entry.
	public static func heads(_ all: [LogEntry]) -> [String] {
		let entries = all.filter { $0.body.wellFormed }
		var referenced = Set<String>()
		for e in entries { for p in e.parents { referenced.insert(p) } }
		return entries.map(entryHash).filter { !referenced.contains($0) }.jsSorted()
	}

	// Deterministic topological sort: smallest hash among ready entries first.
	public static func linearize(_ entries: [LogEntry]) -> [LogEntry] {
		var byHash: [String: LogEntry] = [:]
		for e in entries where e.body.wellFormed { byHash[entryHash(e)] = e }
		var placed = Set<String>()
		var order: [LogEntry] = []
		while true {
			var pick: (hash: String, entry: LogEntry)?
			for (h, e) in byHash where !placed.contains(h) {
				guard e.parents.allSatisfy({ placed.contains($0) }) else { continue }
				if pick == nil || jsLess(h, pick!.hash) { pick = (h, e) }
			}
			guard let p = pick else { break }
			placed.insert(p.hash)
			order.append(p.entry)
		}
		return order
	}

	public static func deviceId(ofSignPub b64: String) -> String {
		String(VaultCrypto.sha256(Data(base64: b64)).hex.prefix(16))
	}

	public static func isValidPqPub(_ b64: String) -> Bool {
		let raw = Data(base64: b64)
		return raw.count == VaultCrypto.xWingPublicKeySize && raw.base64 == b64
	}

	static func isAdmin(_ m: Member?) -> Bool {
		guard let m else { return false }
		return m.active && (m.role == .owner || m.role == .admin)
	}

	// Resolve an *active* device to its owning member.
	public static func activeDeviceMember(_ state: Membership, _ deviceId: String) -> Member? {
		for (_, m) in state.members where m.active && m.devices.has(deviceId) { return m }
		return nil
	}

	private static func resolveSigner(_ state: Membership, _ e: LogEntry) throws -> String {
		let b = e.body
		guard b.wellFormed else { throw AuthError(message: "malformed") }
		func need(_ k: String) throws -> String {
			guard let v = b.str(k) else { throw AuthError(message: "malformed") }
			return v
		}
		switch b.type ?? "" {
		case "genesis":
			guard e.signerKind == .user, e.signerId == (try need("userId")) else {
				throw AuthError(message: "genesis must be self-signed by creator")
			}
			return try need("userSignPub")
		case "add-user":
			let signer = e.signerKind == .device ? activeDeviceMember(state, e.signerId) : nil
			guard let signer, isAdmin(signer) else {
				throw AuthError(message: "add-user requires an active admin device")
			}
			let pub = signer.devices[e.signerId]!.signPub
			if state.members[try need("userId")]?.active == true {
				throw AuthError(message: "add-user cannot overwrite an existing member")
			}
			if b.str("role") == "owner" { throw AuthError(message: "add-user cannot grant the owner role") }
			return pub
		case "remove-user":
			let signer = e.signerKind == .device ? activeDeviceMember(state, e.signerId) : nil
			guard let signer, isAdmin(signer) else {
				throw AuthError(message: "remove-user requires an active admin device")
			}
			let userId = try need("userId")
			if let t = state.members[userId], t.role == .owner, signer.userId != userId {
				throw AuthError(message: "the owner cannot be removed")
			}
			return signer.devices[e.signerId]!.signPub
		case "add-device":
			let userId = try need("userId")
			guard let target = state.members[userId], target.active else {
				throw AuthError(message: "add-device requires an active member")
			}
			guard try need("deviceId") == deviceId(ofSignPub: try need("deviceSignPub")) else {
				throw AuthError(message: "add-device deviceId must be derived from its signing key")
			}
			if let pqPub = b.str("devicePqPub") {
				guard isValidPqPub(pqPub) else {
					throw AuthError(message: "add-device devicePqPub must be a 1216-byte base64 X-Wing public key")
				}
			}
			if e.signerKind == .user {
				if e.signerId != userId || target.hasEverHadDevice {
					throw AuthError(message: "add-device bootstrap must be the user's first device")
				}
				return target.signPub
			}
			// A member's own device enrolls its siblings; an active OWNER device may also
			// enroll a device for another member (owner-assisted recovery). The user
			// identity key is never enough past the first device: Token B copies it to
			// every device, so a removed device could otherwise re-enroll itself.
			guard let signer = activeDeviceMember(state, e.signerId), signer.userId == userId || signer.role == .owner else {
				throw AuthError(message: "add-device requires an active device of the owning user (or an owner device)")
			}
			return signer.devices[e.signerId]!.signPub
		case "set-device-pq":
			let userId = try need("userId")
			let deviceId = try need("deviceId")
			let pqPub = try need("devicePqPub")
			guard e.signerKind == .device, e.signerId == deviceId else {
				throw AuthError(message: "set-device-pq must be signed by the device itself")
			}
			guard let signer = activeDeviceMember(state, deviceId), signer.userId == userId,
				let dev = signer.devices[deviceId]
			else { throw AuthError(message: "set-device-pq requires an active device of that user") }
			guard isValidPqPub(pqPub) else {
				throw AuthError(message: "set-device-pq devicePqPub must be a 1216-byte base64 X-Wing public key")
			}
			return dev.signPub
		case "prove-device":
			let deviceId = try need("deviceId")
			let userId = try need("userId")
			guard e.signerKind == .device, e.signerId == deviceId else {
				throw AuthError(message: "prove-device must be signed by the device itself")
			}
			guard let target = state.members[userId], target.active,
				let pending = target.pendingDevices[deviceId]
			else { throw AuthError(message: "prove-device requires a pending device of that user") }
			if let owner = state.deviceOwners[deviceId], owner != userId {
				throw AuthError(message: "prove-device cannot claim another user's device key")
			}
			return pending.signPub
		case "remove-device":
			guard e.signerKind == .device else { throw AuthError(message: "remove-device requires a device signer") }
			guard let signer = activeDeviceMember(state, e.signerId) else { throw AuthError(message: "unknown signer") }
			let userId = try need("userId")
			if signer.userId != userId && !isAdmin(signer) {
				throw AuthError(message: "remove-device requires owner-of-device or admin")
			}
			if let t = state.members[userId], t.role == .owner, signer.userId != userId {
				throw AuthError(message: "only the owner may remove the owner's device")
			}
			return signer.devices[e.signerId]!.signPub
		default:
			throw AuthError(message: "unknown entry type")
		}
	}

	// The key a signer is revoked under: device and user ids are separate namespaces.
	static func signerKey(_ kind: SignerKind, _ id: String) -> String { "\(kind.rawValue):\(id)" }

	// Returns the signer keys a removal revoked (empty for every other type).
	private static func applyEntry(
		_ state: inout Membership, _ e: LogEntry, hash: String, ancestors: Set<String>
	) throws -> [String] {
		let b = e.body
		func need(_ k: String) throws -> String {
			guard let v = b.str(k) else { throw AuthError(message: "malformed") }
			return v
		}
		switch b.type ?? "" {
		case "genesis":
			state.members[try need("userId")] = Member(
				userId: try need("userId"), signPub: try need("userSignPub"),
				encPub: try need("userEncPub"), role: .owner, active: true)
		case "add-user":
			state.members[try need("userId")] = Member(
				userId: try need("userId"), signPub: try need("userSignPub"),
				encPub: try need("userEncPub"), role: Role(rawValue: try need("role")) ?? .member,
				active: true, addedByDeviceId: e.signerKind == .device ? e.signerId : nil)
		case "remove-user":
			let userId = try need("userId")
			guard let m = state.members[userId] else { return [] }
			let revoked =
				[signerKey(.user, userId)] + (m.devices.keys + m.pendingDevices.keys).map { signerKey(.device, $0) }
			state.members.update(userId) {
				$0.active = false
				$0.devices.removeAll()
				$0.pendingDevices.removeAll()
			}
			return revoked
		case "add-device":
			let userId = try need("userId")
			guard state.members.has(userId) else { throw AuthError(message: "add-device for unknown user") }
			let d = Device(
				deviceId: try need("deviceId"), signPub: try need("deviceSignPub"),
				encPub: try need("deviceEncPub"),
				pqPub: b.str("devicePqPub"),
				createdAtMs: b.raw["createdAtMs"]?.int,
				enrolledByDeviceId: e.signerKind == .device ? e.signerId : nil, enrolledAtHash: hash)
			state.members.update(userId) {
				$0.pendingDevices[d.deviceId] = d
				$0.hasEverHadDevice = true
			}
		case "set-device-pq":
			let userId = try need("userId")
			let deviceId = try need("deviceId")
			let pqPub = try need("devicePqPub")
			state.members.update(userId) {
				$0.devices.update(deviceId) { $0.pqPub = pqPub }
			}
		case "prove-device":
			let userId = try need("userId")
			let deviceId = try need("deviceId")
			guard let d = state.members[userId]?.pendingDevices[deviceId] else {
				throw AuthError(message: "prove-device requires a pending device")
			}
			state.members.update(userId) {
				$0.pendingDevices[deviceId] = nil
				$0.devices[deviceId] = d
			}
			state.deviceKeys[deviceId] = Data(base64: d.signPub)
			state.deviceOwners[deviceId] = userId
		case "remove-device":
			let userId = try need("userId")
			guard state.members.has(userId) else { return [] }
			var revoked = [b.str("deviceId") ?? ""]
			state.members.update(userId) { m in
				var i = 0
				while i < revoked.count {
					let id = revoked[i]
					m.devices[id] = nil
					m.pendingDevices[id] = nil
					for d in m.devices.values + m.pendingDevices.values
					where d.enrolledByDeviceId == id && !ancestors.contains(d.enrolledAtHash) {
						revoked.append(d.deviceId)
					}
					i += 1
				}
			}
			return revoked.map { signerKey(.device, $0) }
		default: break
		}
		return []
	}

	// The DAG in canonical order, with each entry's causal ancestry (parents
	// precede their children in `order`).
	struct CausalLog {
		var order: [LogEntry]
		var hashes: [String]
		var ancestors: [String: Set<String>]
		var genesis: Int  // index of the root genesis in `order`

		// Neither entry is an ancestor of the other.
		func concurrent(_ a: String, _ b: String) -> Bool {
			a != b && !(ancestors[a]?.contains(b) ?? false) && !(ancestors[b]?.contains(a) ?? false)
		}
	}

	static func causalLog(_ entries: [LogEntry], expectedVaultId: String?) throws -> CausalLog {
		let order = linearize(entries)
		let hashes = order.map(entryHash)
		var ancestors: [String: Set<String>] = [:]
		for (i, e) in order.enumerated() {
			var set = Set<String>()
			for p in e.parents {
				set.insert(p)
				if let a = ancestors[p] { set.formUnion(a) }
			}
			ancestors[hashes[i]] = set
		}
		guard
			let gi = order.firstIndex(where: {
				$0.body.type == "genesis" && $0.parents.isEmpty
					&& (expectedVaultId == nil || $0.body.str("vaultId") == expectedVaultId)
			}), order[gi].body.str("vaultId") != nil
		else { throw AuthError(message: "auth log has no genesis") }
		return CausalLog(order: order, hashes: hashes, ancestors: ancestors, genesis: gi)
	}

	// One fold of the canonical order. `cutoffs` maps a revoked signer key to the
	// removals that revoked it; an entry by that signer that is concurrent with one
	// of those removals is skipped, wherever the hash order happened to place it.
	// Returns the state and the cutoffs this fold's applied removals imply.
	private static func fold(
		_ c: CausalLog, cutoffs: [String: [String]], verified: inout [String: Bool]
	) -> (state: Membership, cutoffs: [String: [String]]) {
		var state = Membership(vaultId: c.order[c.genesis].body.str("vaultId") ?? "")
		var next: [String: [String]] = [:]
		for (i, e) in c.order.enumerated() {
			if e.body.type == "genesis" && i != c.genesis { continue }
			let hash = c.hashes[i]
			if let removals = cutoffs[signerKey(e.signerKind, e.signerId)],
				removals.contains(where: { c.concurrent(hash, $0) })
			{ continue }
			do {
				let signerPub = try resolveSigner(state, e)
				let vkey = "\(hash):\(signerPub)"
				let ok =
					verified[vkey]
					?? VaultCrypto.verify(
						canonicalBytes(parents: e.parents, body: e.body, signerId: e.signerId, signerKind: e.signerKind),
						pub: Data(base64: signerPub), sig: Data(base64: e.sig))
				verified[vkey] = ok
				if !ok { continue }
				for k in try applyEntry(&state, e, hash: hash, ancestors: c.ancestors[hash] ?? []) {
					next[k, default: []].append(hash)
				}
				state.appliedHashes.insert(hash)
			} catch {
				continue  // unauthorized / inapplicable — skip, keep folding
			}
		}
		return (state, next)
	}

	private static func cutoffsKey(_ m: [String: [String]]) -> String {
		Array(m.keys).jsSorted().map { k in k + "=" + m[k]!.jsSorted().joined(separator: ",") }.joined(separator: ";")
	}

	static func replayCausal(_ entries: [LogEntry], expectedVaultId: String?) throws -> (state: Membership, log: CausalLog) {
		let log = try causalLog(entries, expectedVaultId: expectedVaultId)
		// Causal revocation: once a removal of X applies, X's entries count only if
		// they are ancestors of that removal (or descend from it, where X must have
		// been re-enrolled). Which removals apply depends on what was revoked, so fold
		// until the set of cutoffs is stable: usually two folds, more when one removal
		// decides whether another applies. Concurrent removals that knock each other
		// out in a cycle (A removes B, B removes C, C removes A) never settle; the
		// bound (one fold per removal) ends them at the same fold on every replica.
		let removals = log.order.filter { $0.body.type == "remove-device" || $0.body.type == "remove-user" }.count
		var verified: [String: Bool] = [:]
		var cutoffs: [String: [String]] = [:]
		var key = cutoffsKey(cutoffs)
		var pass = 0
		while true {
			let r = fold(log, cutoffs: cutoffs, verified: &verified)
			let nextKey = cutoffsKey(r.cutoffs)
			if nextKey == key || pass > removals { return (r.state, log) }
			cutoffs = r.cutoffs
			key = nextKey
			pass += 1
		}
	}

	// Validate and fold the DAG into membership. Invalid/unauthorized entries are
	// skipped; only a missing genesis is fatal. `expectedVaultId` pins the root.
	public static func replay(_ entries: [LogEntry], expectedVaultId: String? = nil) throws -> Membership {
		try replayCausal(entries, expectedVaultId: expectedVaultId).state
	}

	public static func validRootGenesis(_ entry: LogEntry, expectedVaultId: String) -> Bool {
		guard entry.body.type == "genesis", entry.body.str("vaultId") == expectedVaultId,
			entry.parents.isEmpty, let m = try? replay([entry], expectedVaultId: expectedVaultId),
			let c = m.members[entry.body.str("userId") ?? ""]
		else { return false }
		return c.active && c.role == .owner && c.signPub == entry.body.str("userSignPub")
			&& c.encPub == entry.body.str("userEncPub")
	}

	static let knownTypes: Set<String> = ["genesis", "add-user", "add-device", "prove-device", "remove-device", "remove-user", "set-device-pq"]

	// Limits on entries admission keeps only because an admitted entry descends
	// from them (see admissible). They have no effect at replay, so the limits only
	// bound what a key the log has seen can make the store hold.
	// Rejected ancestors kept per admission call.
	public static let maxRetainedAncestors = 64
	// Parent hops from an admitted entry to a kept ancestor.
	public static let maxRetainedDepth = 8
	// Canonical (signed) bytes of one kept ancestor.
	public static let maxRetainedEntryBytes = 4096

	// Every signing key an applied entry introduced, by signer key: user keys
	// (genesis, add-user) and device keys (add-device, proven or not).
	private static func seenKeys(_ log: CausalLog, _ m: Membership) -> [String: Set<String>] {
		var keys: [String: Set<String>] = [:]
		for (i, e) in log.order.enumerated() where m.appliedHashes.contains(log.hashes[i]) {
			let b = e.body
			switch b.type {
			case "genesis", "add-user":
				if let u = b.str("userId"), let k = b.str("userSignPub") { keys[signerKey(.user, u), default: []].insert(k) }
			case "add-device":
				if let d = b.str("deviceId"), let k = b.str("deviceSignPub") { keys[signerKey(.device, d), default: []].insert(k) }
			default: break
			}
		}
		return keys
	}

	private static func verifies(_ e: LogEntry, _ pub: String) -> Bool {
		VaultCrypto.verify(
			canonicalBytes(parents: e.parents, body: e.body, signerId: e.signerId, signerKind: e.signerKind),
			pub: Data(base64: pub), sig: Data(base64: e.sig))
	}

	// Which of `candidates` are worth persisting. Only entries replay actually applied
	// (validly signed AND authorized), plus entries of a type this version does not know
	// that a known key signed (kept opaquely so upgraded clients can exchange them through
	// older ones). Anything else is unauthenticated junk: persisting it would let any relay
	// or tailnet peer grow the append-only log without bound, and replay cost grows
	// superlinearly with its size. An entry whose ancestors have not arrived yet is not
	// admitted now; it is listed as lacking and requested again next round.
	//
	// One exception keeps the DAG whole: an entry replay rejects (e.g. by a device whose
	// removal is concurrent with it) is kept when an admitted entry descends from it, so
	// that descendant still linearizes on the next replay. It is kept only if well-formed,
	// rooted in this vault's genesis, signed by a key the log has seen, and within the
	// maxRetained* limits; replay still decides that it has no effect.
	public static func admissible(_ candidates: [LogEntry], existing: [LogEntry], expectedVaultId: String?) -> [LogEntry] {
		guard !candidates.isEmpty, let r = try? replayCausal(existing + candidates, expectedVaultId: expectedVaultId) else {
			return []
		}
		let (m, log) = r
		var admitted = Set<String>()
		for e in candidates where e.body.wellFormed {
			let h = entryHash(e)
			if m.appliedHashes.contains(h) {
				admitted.insert(h)
				continue
			}
			guard let t = e.body.type, !knownTypes.contains(t) else { continue }
			let pub: String?
			switch e.signerKind {
			case .user: pub = m.members[e.signerId]?.signPub
			case .device: pub = m.deviceKeys[e.signerId].map { $0.base64 }
			}
			if let pub, verifies(e, pub) { admitted.insert(h) }
		}

		// Rejected ancestors of admitted entries, breadth-first by parent hops.
		let held = Set(existing.filter { $0.body.wellFormed }.map(entryHash))
		var byHash: [String: LogEntry] = [:]
		for e in candidates where e.body.wellFormed { byHash[entryHash(e)] = e }
		let placed = Set(log.hashes)
		let root = log.hashes[log.genesis]
		let keys = seenKeys(log, m)
		func retainable(_ h: String) -> Bool {
			let e = byHash[h]!
			guard placed.contains(h), log.ancestors[h]?.contains(root) == true else { return false }
			let size = canonicalBytes(parents: e.parents, body: e.body, signerId: e.signerId, signerKind: e.signerKind).count
			guard size <= maxRetainedEntryBytes else { return false }
			return (keys[signerKey(e.signerKind, e.signerId)] ?? []).contains { verifies(e, $0) }
		}
		var retained = Set<String>()
		var frontier = Array(admitted)
		var depth = 1
		while depth <= maxRetainedDepth && !frontier.isEmpty {
			var next = Set<String>()
			for h in frontier {
				for p in byHash[h]!.parents
				where byHash[p] != nil && !held.contains(p) && !admitted.contains(p) && !retained.contains(p) {
					next.insert(p)
				}
			}
			frontier = []
			for p in Array(next).jsSorted() {
				if retained.count >= maxRetainedAncestors { break }
				guard retainable(p) else { continue }
				retained.insert(p)
				frontier.append(p)
			}
			depth += 1
		}

		// Keep only entries whose every parent is stored or kept (topological order),
		// then drop kept ancestors no remaining admitted entry descends from.
		var present = held
		for h in log.hashes where admitted.contains(h) || retained.contains(h) {
			if byHash[h]!.parents.allSatisfy({ present.contains($0) }) {
				present.insert(h)
			} else {
				admitted.remove(h)
				retained.remove(h)
			}
		}
		// An admitted entry replay could not place (an ancestor never arrived).
		admitted.formIntersection(placed)
		var needed = Set<String>()
		var stack = Array(admitted)
		while let h = stack.popLast() {
			for p in byHash[h]!.parents where retained.contains(p) && !needed.contains(p) {
				needed.insert(p)
				stack.append(p)
			}
		}
		return candidates.filter { e in
			guard e.body.wellFormed else { return false }
			let h = entryHash(e)
			return admitted.contains(h) || needed.contains(h)
		}
	}

	public static func deviceSignKey(_ state: Membership, _ deviceId: String) -> Data? {
		activeDeviceMember(state, deviceId)?.devices[deviceId].map { Data(base64: $0.signPub) }
	}
}
