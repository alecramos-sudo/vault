import Foundation

// Post-quantum device readiness status and in-place device key upgrade (Stage A).

public struct PqDeviceStatus: Sendable, Equatable {
	public var userId: String
	public var role: Role
	public var deviceId: String
	public var isCurrentDevice: Bool
	public var pending: Bool
	public var hasPqKey: Bool
	public var createdAtMs: Int64?
	public var ageMs: Int64?
	public var stale: Bool

	public init(
		userId: String, role: Role, deviceId: String, isCurrentDevice: Bool,
		pending: Bool, hasPqKey: Bool, createdAtMs: Int64?, ageMs: Int64?, stale: Bool
	) {
		self.userId = userId
		self.role = role
		self.deviceId = deviceId
		self.isCurrentDevice = isCurrentDevice
		self.pending = pending
		self.hasPqKey = hasPqKey
		self.createdAtMs = createdAtMs
		self.ageMs = ageMs
		self.stale = stale
	}

	public var json: JSONValue {
		.obj([
			"userId": .string(userId),
			"role": .string(role.rawValue),
			"deviceId": .string(deviceId),
			"isCurrentDevice": .bool(isCurrentDevice),
			"pending": .bool(pending),
			"hasPqKey": .bool(hasPqKey),
			"createdAtMs": createdAtMs.map { .int($0) } ?? .null,
			"ageMs": ageMs.map { .int($0) } ?? .null,
			"stale": .bool(stale),
		])
	}
}

public struct PqStatus: Sendable, Equatable {
	// Default pending enrollment TTL (7 days): legacy v1 pending devices (no createdAtMs)
	// and non-PQ pending devices older than this threshold are flagged as stale.
	public static let pendingStaleTTLMs: Int64 = 7 * 24 * 60 * 60 * 1000

	public var vaultId: String
	public var deviceId: String
	public var localHasPqKey: Bool
	public var localPublishedPqKey: Bool
	// The auth log publishes a PQ key for this device but no local copy remains
	// (see `forgetLostDevicePq`); `pq-upgrade` replaces it.
	public var localPqKeyLost: Bool
	public var currentEpoch: Int
	public var activeDevices: [PqDeviceStatus]
	public var pendingDevices: [PqDeviceStatus]
	public var allActivePqReady: Bool
	public var stalePendingCount: Int
	public var relayUrl: String?
	public var relayProtocolVersion: Int?
	public var relayCapabilities: [String]?
	public var relayObservedAtMs: Int64?
}

public struct PqUpgradeResult: Sendable, Equatable {
	public var deviceId: String
	public var devicePqPub: String
	public var alreadyUpgraded: Bool
	public var replacedLostKey: Bool
	public var entryHash: String?
}

extension VaultEngine {
	// Read-only PQ readiness report across this device, active/pending devices in the
	// auth log, and the last observed relay protocol version & capabilities.
	public static func pqStatus(store: Store, nowMs: Int64 = HLCCodec.nowMillis()) throws -> PqStatus {
		guard try isInitialized(store) else { throw VaultError.notInitialized }
		let vaultId = try requireMeta(store, "vaultId")
		let deviceId = try requireMeta(store, "deviceId")
		let localPqPub = try store.meta("devicePqPub")
		let membership = try AuthLog.replay(try store.authLog(), expectedVaultId: vaultId)
		let rotations = try store.rotations().compactMap { RotationRecord.parse($0) }
		let win = Rotation.winner(rotations.filter { Rotation.authentic($0, membership) })

		var active: [PqDeviceStatus] = []
		var pending: [PqDeviceStatus] = []
		for (_, mem) in membership.members where mem.active {
			for d in mem.devices.values {
				active.append(
					PqDeviceStatus(
						userId: mem.userId, role: mem.role, deviceId: d.deviceId,
						isCurrentDevice: d.deviceId == deviceId, pending: false,
						hasPqKey: d.pqPub != nil, createdAtMs: d.createdAtMs,
						ageMs: d.createdAtMs.map { max(0, nowMs - $0) }, stale: false))
			}
			for d in mem.pendingDevices.values {
				let age = d.createdAtMs.map { max(0, nowMs - $0) }
				let stale = d.pqPub == nil && (d.createdAtMs == nil || (nowMs - d.createdAtMs!) >= PqStatus.pendingStaleTTLMs)
				pending.append(
					PqDeviceStatus(
						userId: mem.userId, role: mem.role, deviceId: d.deviceId,
						isCurrentDevice: d.deviceId == deviceId, pending: true,
						hasPqKey: d.pqPub != nil, createdAtMs: d.createdAtMs,
						ageMs: age, stale: stale))
			}
		}

		let publishedPq = AuthLog.activeDeviceMember(membership, deviceId)?.devices[deviceId]?.pqPub
		let localPqKeyLost = localPqPub == nil && publishedPq != nil
		let saved = try savedRelay(store)
		let cached = try cachedRelayCapabilities(store)
		return PqStatus(
			vaultId: vaultId,
			deviceId: deviceId,
			localHasPqKey: localPqPub != nil,
			localPublishedPqKey: localPqPub != nil && publishedPq == localPqPub,
			localPqKeyLost: localPqKeyLost,
			currentEpoch: win?.epoch ?? 1,
			activeDevices: active,
			pendingDevices: pending,
			allActivePqReady: !active.isEmpty && active.allSatisfy(\.hasPqKey) && !localPqKeyLost,
			stalePendingCount: pending.filter(\.stale).count,
			relayUrl: cached?.url ?? saved?.url,
			relayProtocolVersion: cached?.protocolVersion,
			relayCapabilities: cached?.capabilities,
			relayObservedAtMs: cached?.observedAtMs)
	}

	// Atomically generate an X-Wing keypair for an existing enrolled device, re-wrap
	// `encPrivKeys` under the existing wrap key (preserving any OS keystore binding),
	// store `meta["devicePqPub"]`, and append a self-signed `set-device-pq` entry.
	public static func pqUpgrade(
		store: Store, password: Data, keystore: PlatformKeyStore? = nil
	) async throws -> PqUpgradeResult {
		guard try isInitialized(store) else { throw VaultError.notInitialized }
		guard let kj = try? JSONValue.parse(try requireMeta(store, "kdfParams")) else {
			throw VaultError.corrupt("kdfParams")
		}
		let derived = try PasswordKDF.deriveKeys(password: password, params: try KdfParams(json: kj))

		return try await store.withKeyWrapLock {
			guard try isInitialized(store) else { throw VaultError.notInitialized }
			let binding = try keystoreBinding(store)
			let wrap = try await openWrapKey(store, derived.accountKey, keystore: keystore)

			// Keep all decision reads (encPrivKeys, devicePqPub, authLog heads) and writes
			// inside one immediate transaction under the cross-process key-wrap lock so
			// concurrent pq-upgrade or keystore re-wrap runs cannot race on stale snapshots.
			return try store.transaction(immediate: true) {
				// The wrap key was opened outside this transaction. A re-wrap the lock could
				// not see (another path to this file) must not be read as a wrong passphrase.
				guard try keystoreBinding(store) == binding else {
					throw VaultError.concurrentUpdate("the keystore binding")
				}
				let priv: PrivKeys
				do {
					priv = try wrap.withData { try openPriv(try requireMeta(store, "encPrivKeys"), key: $0) }
				} catch let err as VaultError {
					throw err
				} catch {
					throw VaultError.incorrectPassphrase
				}

				let vaultId = try requireMeta(store, "vaultId")
				let userId = try requireMeta(store, "userId")
				let deviceId = try requireMeta(store, "deviceId")
				let chain = try store.authLog()
				let membership = try AuthLog.replay(chain, expectedVaultId: vaultId)
				guard let me = AuthLog.activeDeviceMember(membership, deviceId), me.userId == userId else {
					throw VaultError.notAuthorized("this device is not active in the auth log")
				}

				// Already has a local X-Wing private key: verify integrity and publish `set-device-pq` if missing from auth log.
				if let existingPq = priv.devicePq {
					let derivedPub = try existingPq.withData { try VaultCrypto.xWingPublicKey(fromIntegrityChecked: $0) }.base64
					let metaPq = try store.meta("devicePqPub")
					if let metaPq, metaPq != derivedPub {
						throw VaultError.corrupt("devicePqPub")
					}
					if me.devices[deviceId]?.pqPub == derivedPub, metaPq == derivedPub {
						return PqUpgradeResult(
							deviceId: deviceId, devicePqPub: derivedPub, alreadyUpgraded: true, replacedLostKey: false, entryHash: nil)
					}
					let entry = try signedEntry(
						chain, .setDevicePq(userId: userId, deviceId: deviceId, devicePqPub: derivedPub),
						signerId: deviceId, kind: .device, priv: priv.deviceSign)
					try store.setMeta("devicePqPub", derivedPub)
					try store.appendAuthEntry(entry)
					return PqUpgradeResult(
						deviceId: deviceId, devicePqPub: derivedPub, alreadyUpgraded: false, replacedLostKey: false,
						entryHash: entry.hash)
				}

				// No local private key. If metadata or the auth log still names one, it was lost
				// (see `forgetLostDevicePq`): the fresh key overwrites the stale metadata and the
				// new set-device-pq supersedes the published key on replay.
				let replacedLostKey = try store.meta("devicePqPub") != nil || me.devices[deviceId]?.pqPub != nil

				// Generate a fresh X-Wing keypair, re-wrap encPrivKeys under the existing wrap key,
				// and append set-device-pq in one atomic transaction.
				// Wipe the pair itself (seed and private key) on every exit, including throws.
				var pq = try VaultCrypto.generateXWing()
				defer { pq.wipe() }
				let updatedPriv = PrivKeys(
					userSign: priv.userSign, userEnc: priv.userEnc,
					deviceSign: priv.deviceSign, deviceEnc: priv.deviceEnc,
					devicePq: SecureBytes(pq.privateKey))
				let resealed = try wrap.withData { try sealPriv(updatedPriv, under: $0) }
				let pqPubB64 = pq.publicKey.base64
				let entry = try signedEntry(
					chain, .setDevicePq(userId: userId, deviceId: deviceId, devicePqPub: pqPubB64),
					signerId: deviceId, kind: .device, priv: priv.deviceSign)

				try store.setMeta("devicePqPub", pqPubB64)
				try store.setMeta("encPrivKeys", resealed)
				try store.appendAuthEntry(entry)
				return PqUpgradeResult(
					deviceId: deviceId, devicePqPub: pqPubB64, alreadyUpgraded: false, replacedLostKey: replacedLostKey,
					entryHash: entry.hash)
			}
		}
	}
}
