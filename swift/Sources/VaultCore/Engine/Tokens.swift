import Foundation

// Enrollment / sharing tokens: base64(JSON) blobs carried
// out-of-band (paste or QR). Field order is part of the wire format, so tokens
// are interchangeable between clients.

// Relay coordinates handed to a new device. Only url + accessId are persisted;
// bearer secrets are never written to the plaintext meta table.
public struct RelayInfo: Sendable, Equatable {
	public var url: String
	public var token: String?
	public var accessId: String?
	public var accessSecret: String?

	public init(url: String, token: String? = nil, accessId: String? = nil, accessSecret: String? = nil) {
		self.url = url
		self.token = token
		self.accessId = accessId
		self.accessSecret = accessSecret
	}

	public var json: JSONValue {
		var m = [JSONMember("url", .string(url))]
		if let token { m.append(JSONMember("token", .string(token))) }
		if let accessId { m.append(JSONMember("accessId", .string(accessId))) }
		if let accessSecret { m.append(JSONMember("accessSecret", .string(accessSecret))) }
		return .object(m)
	}

	public init?(json: JSONValue) {
		guard let url = json["url"]?.string else { return nil }
		self.init(url: url, token: json["token"]?.string, accessId: json["accessId"]?.string, accessSecret: json["accessSecret"]?.string)
	}
}

public protocol WireToken: Sendable {
	var json: JSONValue { get }
	init?(json: JSONValue)
	static func decode(_ s: String) throws -> Self
}

extension WireToken {
	// `base64(JSON.stringify(token))`
	public var encoded: String { json.serialized().base64 }

	public static func decode(_ s: String) throws -> Self {
		guard let j = try? JSONValue.parse(Data(base64: s.trimmingCharacters(in: .whitespacesAndNewlines))),
			let t = Self(json: j)
		else { throw VaultError.invalidArgument("malformed token") }
		return t
	}
}

private func grantsJSON(_ m: OrderedMap<String, SealedGrant>) -> JSONValue {
	.object(m.map { JSONMember($0.key, $0.value.json) })
}

private func grantsParse(_ j: JSONValue?) -> OrderedMap<String, SealedGrant>? {
	guard let ms = j?.members else { return nil }
	var out = OrderedMap<String, SealedGrant>()
	for m in ms {
		guard let g = SealedGrant(json: m.value) else { return nil }
		out[m.key] = g
	}
	return out
}

private func logParse(_ j: JSONValue?) -> [LogEntry]? {
	guard let a = j?.array else { return nil }
	var out: [LogEntry] = []
	for v in a {
		guard let e = LogEntry(json: v) else { return nil }
		out.append(e)
	}
	return out
}

private func rotationsParse(_ j: JSONValue?) -> [RotationRecord]? {
	guard let a = j?.array else { return nil }
	var out: [RotationRecord] = []
	for v in a {
		guard let r = RotationRecord(json: v) else { return nil }
		out.append(r)
	}
	return out
}

private func canonicalRaw(_ b64: String, expectedCount: Int) -> Data? {
	let raw = Data(base64: b64)
	guard raw.count == expectedCount, raw.base64 == b64 else { return nil }
	return raw
}

// Pure-Swift QR byte-mode bitstream extractor (ISO/IEC 18004) for decoding
// raw binary QR payloads from CIQRCodeDescriptor.errorCorrectedPayload without
// relying on lossy UTF-8 string decoding.
public enum QRByteMode {
	public static func extractPayload(errorCorrectedPayload: Data, symbolVersion: Int) -> Data? {
		guard (1...40).contains(symbolVersion), !errorCorrectedPayload.isEmpty else { return nil }
		let bytes = Array(errorCorrectedPayload)
		var bitPos = 0
		func readBits(_ n: Int) -> Int? {
			guard bitPos + n <= bytes.count * 8 else { return nil }
			var v = 0
			for _ in 0..<n {
				let b = bytes[bitPos >> 3]
				let shift = 7 - (bitPos & 7)
				v = (v << 1) | Int((b >> shift) & 1)
				bitPos += 1
			}
			return v
		}
		// Skip an optional leading ECI segment (mode 0111) if the encoder emitted one.
		guard var mode = readBits(4) else { return nil }
		if mode == 0b0111 {
			guard let b0 = readBits(8) else { return nil }
			if (b0 & 0x80) == 0 {
				// 1-byte ECI assignment
			} else if (b0 & 0xC0) == 0x80 {
				guard readBits(8) != nil else { return nil }
			} else if (b0 & 0xE0) == 0xC0 {
				guard readBits(16) != nil else { return nil }
			} else {
				return nil
			}
			guard let next = readBits(4) else { return nil }
			mode = next
		}
		guard mode == 0b0100 else { return nil }  // byte mode
		let countBits = symbolVersion <= 9 ? 8 : 16
		guard let length = readBits(countBits), length >= 0 else { return nil }
		guard bitPos + length * 8 <= bytes.count * 8 else { return nil }
		var out = Data()
		out.reserveCapacity(length)
		for _ in 0..<length {
			guard let byte = readBits(8) else { return nil }
			out.append(UInt8(byte))
		}
		return out
	}
}

public struct TokenA: WireToken, Equatable {
	public static let signDomain = Data("credvault/tokenA/v2".utf8)
	public static let qrBinaryVersion: UInt8 = 0x02
	// 0x02 (1) || signPub (32) || encPub (32) || pqPub (1216) || sig (64)
	public static let qrBinarySize = 1 + 32 + 32 + VaultCrypto.xWingPublicKeySize + 64

	public var deviceId: String
	public var signPub: String
	public var encPub: String
	public var pqPub: String?
	public var sig: String?

	public var json: JSONValue {
		var m: [JSONMember] = [
			JSONMember("deviceId", .string(deviceId)),
			JSONMember("signPub", .string(signPub)),
			JSONMember("encPub", .string(encPub)),
		]
		if let pqPub { m.append(JSONMember("pqPub", .string(pqPub))) }
		if let sig { m.append(JSONMember("sig", .string(sig))) }
		return .object(m)
	}

	public init(deviceId: String, signPub: String, encPub: String, pqPub: String? = nil, sig: String? = nil) {
		self.deviceId = deviceId
		self.signPub = signPub
		self.encPub = encPub
		self.pqPub = pqPub
		self.sig = sig
	}

	public init?(json: JSONValue) {
		guard let d = json["deviceId"]?.string, let s = json["signPub"]?.string, let e = json["encPub"]?.string
		else { return nil }
		if let p = json["pqPub"], p.string == nil { return nil }
		if let sg = json["sig"], sg.string == nil { return nil }
		self.init(deviceId: d, signPub: s, encPub: e, pqPub: json["pqPub"]?.string, sig: json["sig"]?.string)
	}

	// "credvault/tokenA/v2" || lp(signPub) || lp(encPub) || lp(pqPub)
	public static func signBytes(signPub: Data, encPub: Data, pqPub: Data) -> Data {
		var out = Data()
		out.reserveCapacity(signDomain.count + 4 + signPub.count + 4 + encPub.count + 4 + pqPub.count)
		out.append(signDomain)
		out.appendLengthPrefixed(signPub)
		out.appendLengthPrefixed(encPub)
		out.appendLengthPrefixed(pqPub)
		return out
	}

	public static func signed(signPub: Data, encPub: Data, pqPub: Data, signPriv: Data) throws -> TokenA {
		guard signPub.count == 32, encPub.count == 32, pqPub.count == VaultCrypto.xWingPublicKeySize,
			try VaultCrypto.ed25519PublicKey(fromSeed: signPriv) == signPub
		else {
			throw VaultCryptoError.invalidKey
		}
		let sig = try VaultCrypto.sign(signBytes(signPub: signPub, encPub: encPub, pqPub: pqPub), signPriv)
		return TokenA(
			deviceId: AuthLog.deviceId(ofSignPub: signPub.base64),
			signPub: signPub.base64, encPub: encPub.base64, pqPub: pqPub.base64, sig: sig.base64)
	}

	public func verifySelfSignature() -> Bool {
		guard let pqPub, let sig,
			let rawSign = canonicalRaw(signPub, expectedCount: 32),
			let rawEnc = canonicalRaw(encPub, expectedCount: 32),
			let rawPq = canonicalRaw(pqPub, expectedCount: VaultCrypto.xWingPublicKeySize),
			let rawSig = canonicalRaw(sig, expectedCount: 64),
			deviceId == AuthLog.deviceId(ofSignPub: signPub)
		else { return false }
		return VaultCrypto.verify(Self.signBytes(signPub: rawSign, encPub: rawEnc, pqPub: rawPq), pub: rawSign, sig: rawSig)
	}

	// Compact binary QR framing (1,345 bytes): 0x02 || signPub(32) || encPub(32) || pqPub(1216) || sig(64).
	public func encodeQRBinary() throws -> Data {
		guard let pqPub, let sig,
			let rawSign = canonicalRaw(signPub, expectedCount: 32),
			let rawEnc = canonicalRaw(encPub, expectedCount: 32),
			let rawPq = canonicalRaw(pqPub, expectedCount: VaultCrypto.xWingPublicKeySize),
			let rawSig = canonicalRaw(sig, expectedCount: 64),
			verifySelfSignature()
		else { throw VaultError.invalidArgument("TokenA requires a valid v2 PQ key and self-signature for binary QR") }
		var out = Data()
		out.reserveCapacity(Self.qrBinarySize)
		out.append(Self.qrBinaryVersion)
		out.append(rawSign)
		out.append(rawEnc)
		out.append(rawPq)
		out.append(rawSig)
		return out
	}

	public static func decodeQRBinary(_ data: Data) throws -> TokenA {
		guard data.count == Self.qrBinarySize else {
			throw VaultError.invalidArgument("malformed TokenA binary QR")
		}
		let base = data.startIndex
		guard data[base] == Self.qrBinaryVersion else {
			throw VaultError.invalidArgument("unsupported TokenA binary QR version")
		}
		let signStart = base + 1
		let encStart = signStart + 32
		let pqStart = encStart + 32
		let sigStart = pqStart + VaultCrypto.xWingPublicKeySize

		let signPub = Data(data[signStart..<encStart])
		let encPub = Data(data[encStart..<pqStart])
		let pqPub = Data(data[pqStart..<sigStart])
		let sig = Data(data[sigStart..<data.endIndex])
		let token = TokenA(
			deviceId: AuthLog.deviceId(ofSignPub: signPub.base64),
			signPub: signPub.base64, encPub: encPub.base64, pqPub: pqPub.base64, sig: sig.base64)
		guard token.verifySelfSignature() else {
			throw VaultError.notAuthorized("TokenA binary QR failed self-signature verification")
		}
		return token
	}

	// Accept either base64(JSON) or base64(binary QR frame).
	public static func decode(_ s: String) throws -> TokenA {
		let raw = Data(base64: s.trimmingCharacters(in: .whitespacesAndNewlines))
		if raw.count == Self.qrBinarySize, raw.first == Self.qrBinaryVersion {
			return try decodeQRBinary(raw)
		}
		guard let j = try? JSONValue.parse(raw), let t = TokenA(json: j) else {
			throw VaultError.invalidArgument("malformed token")
		}
		return t
	}
}

public struct TokenB: WireToken {
	public var vaultId: String
	public var userId: String
	public var authLog: [LogEntry]
	public var rotations: [RotationRecord]
	public var epochGrants: OrderedMap<String, SealedGrant>
	public var userPriv: SealedGrant
	public var relay: RelayInfo?

	public var json: JSONValue {
		var m: [JSONMember] = [
			JSONMember("vaultId", .string(vaultId)), JSONMember("userId", .string(userId)),
			JSONMember("authLog", .array(authLog.map(\.json))), JSONMember("rotations", .array(rotations.map(\.json))),
			JSONMember("epochGrants", grantsJSON(epochGrants)), JSONMember("userPriv", userPriv.json),
		]
		if let relay { m.append(JSONMember("relay", relay.json)) }
		return .object(m)
	}

	public init(vaultId: String, userId: String, authLog: [LogEntry], rotations: [RotationRecord], epochGrants: OrderedMap<String, SealedGrant>, userPriv: SealedGrant, relay: RelayInfo?) {
		self.vaultId = vaultId
		self.userId = userId
		self.authLog = authLog
		self.rotations = rotations
		self.epochGrants = epochGrants
		self.userPriv = userPriv
		self.relay = relay
	}

	public init?(json: JSONValue) {
		guard let v = json["vaultId"]?.string, let u = json["userId"]?.string, let a = logParse(json["authLog"]),
			let r = rotationsParse(json["rotations"]), let g = grantsParse(json["epochGrants"]),
			let up = json["userPriv"].flatMap({ SealedGrant(json: $0) })
		else { return nil }
		self.init(vaultId: v, userId: u, authLog: a, rotations: r, epochGrants: g, userPriv: up, relay: json["relay"].flatMap { RelayInfo(json: $0) })
	}
}

public struct InviteToken: WireToken, Equatable {
	public static let signDomain = Data("credvault/invite/v2".utf8)

	public var userId: String
	public var userSignPub: String
	public var userEncPub: String
	public var deviceId: String
	public var deviceSignPub: String
	public var deviceEncPub: String
	public var devicePqPub: String?
	public var sig: String?

	public var json: JSONValue {
		var m: [JSONMember] = [
			JSONMember("userId", .string(userId)),
			JSONMember("userSignPub", .string(userSignPub)),
			JSONMember("userEncPub", .string(userEncPub)),
			JSONMember("deviceId", .string(deviceId)),
			JSONMember("deviceSignPub", .string(deviceSignPub)),
			JSONMember("deviceEncPub", .string(deviceEncPub)),
		]
		if let devicePqPub { m.append(JSONMember("devicePqPub", .string(devicePqPub))) }
		if let sig { m.append(JSONMember("sig", .string(sig))) }
		return .object(m)
	}

	public init(
		userId: String, userSignPub: String, userEncPub: String,
		deviceId: String, deviceSignPub: String, deviceEncPub: String,
		devicePqPub: String? = nil, sig: String? = nil
	) {
		self.userId = userId
		self.userSignPub = userSignPub
		self.userEncPub = userEncPub
		self.deviceId = deviceId
		self.deviceSignPub = deviceSignPub
		self.deviceEncPub = deviceEncPub
		self.devicePqPub = devicePqPub
		self.sig = sig
	}

	public init?(json: JSONValue) {
		guard let a = json["userId"]?.string, let b = json["userSignPub"]?.string, let c = json["userEncPub"]?.string,
			let d = json["deviceId"]?.string, let e = json["deviceSignPub"]?.string, let f = json["deviceEncPub"]?.string
		else { return nil }
		if let p = json["devicePqPub"], p.string == nil { return nil }
		if let sg = json["sig"], sg.string == nil { return nil }
		self.init(
			userId: a, userSignPub: b, userEncPub: c,
			deviceId: d, deviceSignPub: e, deviceEncPub: f,
			devicePqPub: json["devicePqPub"]?.string, sig: json["sig"]?.string)
	}

	// "credvault/invite/v2" || lp(userSignPub) || lp(userEncPub) || lp(deviceSignPub) || lp(deviceEncPub) || lp(devicePqPub)
	public static func signBytes(
		userSignPub: Data, userEncPub: Data, deviceSignPub: Data, deviceEncPub: Data, devicePqPub: Data
	) -> Data {
		var out = Data()
		out.reserveCapacity(
			signDomain.count + 4 + userSignPub.count + 4 + userEncPub.count + 4 + deviceSignPub.count
				+ 4 + deviceEncPub.count + 4 + devicePqPub.count)
		out.append(signDomain)
		out.appendLengthPrefixed(userSignPub)
		out.appendLengthPrefixed(userEncPub)
		out.appendLengthPrefixed(deviceSignPub)
		out.appendLengthPrefixed(deviceEncPub)
		out.appendLengthPrefixed(devicePqPub)
		return out
	}

	public static func signed(
		userSignPub: Data, userEncPub: Data, deviceSignPub: Data, deviceEncPub: Data, devicePqPub: Data,
		deviceSignPriv: Data
	) throws -> InviteToken {
		guard userSignPub.count == 32, userEncPub.count == 32,
			deviceSignPub.count == 32, deviceEncPub.count == 32,
			devicePqPub.count == VaultCrypto.xWingPublicKeySize,
			try VaultCrypto.ed25519PublicKey(fromSeed: deviceSignPriv) == deviceSignPub
		else { throw VaultCryptoError.invalidKey }
		let sig = try VaultCrypto.sign(
			signBytes(
				userSignPub: userSignPub, userEncPub: userEncPub,
				deviceSignPub: deviceSignPub, deviceEncPub: deviceEncPub, devicePqPub: devicePqPub),
			deviceSignPriv)
		return InviteToken(
			userId: AuthLog.deviceId(ofSignPub: userSignPub.base64),
			userSignPub: userSignPub.base64, userEncPub: userEncPub.base64,
			deviceId: AuthLog.deviceId(ofSignPub: deviceSignPub.base64),
			deviceSignPub: deviceSignPub.base64, deviceEncPub: deviceEncPub.base64,
			devicePqPub: devicePqPub.base64, sig: sig.base64)
	}

	public func verifySelfSignature() -> Bool {
		guard let devicePqPub, let sig,
			let rawUserSign = canonicalRaw(userSignPub, expectedCount: 32),
			let rawUserEnc = canonicalRaw(userEncPub, expectedCount: 32),
			let rawDevSign = canonicalRaw(deviceSignPub, expectedCount: 32),
			let rawDevEnc = canonicalRaw(deviceEncPub, expectedCount: 32),
			let rawDevPq = canonicalRaw(devicePqPub, expectedCount: VaultCrypto.xWingPublicKeySize),
			let rawSig = canonicalRaw(sig, expectedCount: 64),
			userId == AuthLog.deviceId(ofSignPub: userSignPub),
			deviceId == AuthLog.deviceId(ofSignPub: deviceSignPub)
		else { return false }
		return VaultCrypto.verify(
			Self.signBytes(
				userSignPub: rawUserSign, userEncPub: rawUserEnc,
				deviceSignPub: rawDevSign, deviceEncPub: rawDevEnc, devicePqPub: rawDevPq),
			pub: rawDevSign, sig: rawSig)
	}
}

public struct JoinToken: WireToken {
	public var vaultId: String
	public var userId: String
	public var authLog: [LogEntry]
	public var rotations: [RotationRecord]
	public var epochGrants: OrderedMap<String, SealedGrant>
	public var relay: RelayInfo?

	public var json: JSONValue {
		var m: [JSONMember] = [
			JSONMember("vaultId", .string(vaultId)), JSONMember("userId", .string(userId)),
			JSONMember("authLog", .array(authLog.map(\.json))), JSONMember("rotations", .array(rotations.map(\.json))),
			JSONMember("epochGrants", grantsJSON(epochGrants)),
		]
		if let relay { m.append(JSONMember("relay", relay.json)) }
		return .object(m)
	}

	public init(vaultId: String, userId: String, authLog: [LogEntry], rotations: [RotationRecord], epochGrants: OrderedMap<String, SealedGrant>, relay: RelayInfo?) {
		self.vaultId = vaultId
		self.userId = userId
		self.authLog = authLog
		self.rotations = rotations
		self.epochGrants = epochGrants
		self.relay = relay
	}

	public init?(json: JSONValue) {
		guard let v = json["vaultId"]?.string, let u = json["userId"]?.string, let a = logParse(json["authLog"]),
			let r = rotationsParse(json["rotations"]), let g = grantsParse(json["epochGrants"])
		else { return nil }
		self.init(vaultId: v, userId: u, authLog: a, rotations: r, epochGrants: g, relay: json["relay"].flatMap { RelayInfo(json: $0) })
	}
}
