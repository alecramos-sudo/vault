import Crypto
import Foundation

// Cryptographic primitives (spec §3.2, §15.6) over swift-crypto. Public-key material
// crosses every boundary as raw 32-byte values.

public enum VaultCryptoError: Error, Sendable, Equatable {
	case invalidKey
	case invalidEnvelope
	case authenticationFailed
	case unsupportedKdf(String)
}

public struct KeyPairRaw: Sendable {
	public let publicKey: Data  // raw 32 bytes
	public let privateKey: Data  // raw 32-byte seed
}

public struct XWingKeyPair: Sendable, Equatable {
	public let publicKey: Data  // raw 1216 bytes (ek_MLKEM768 || pk_X25519)
	public private(set) var privateKey: Data  // 64-byte integrityCheckedRepresentation (seed || SHA3-256(pk))
	public private(set) var seed: Data  // 32-byte seedRepresentation

	public init(publicKey: Data, privateKey: Data, seed: Data) {
		self.publicKey = publicKey
		self.privateKey = privateKey
		self.seed = seed
	}

	// Scrub both secret buffers in place. Call on the pair itself, not a copy: wiping a
	// copied `Data` zeroes the copy and leaves the buffer this struct still holds.
	public mutating func wipe() {
		SecureBytes.wipe(&privateKey)
		SecureBytes.wipe(&seed)
	}
}

public struct AeadBox: Sendable, Equatable {
	public var iv: Data
	public var ct: Data
	public var tag: Data
	public init(iv: Data, ct: Data, tag: Data) {
		self.iv = iv
		self.ct = ct
		self.tag = tag
	}
}

// base64 `{iv, ct, tag}` transport/at-rest form.
public struct EncodedBox: Sendable, Equatable {
	public var iv: String
	public var ct: String
	public var tag: String
	public init(iv: String, ct: String, tag: String) {
		self.iv = iv
		self.ct = ct
		self.tag = tag
	}

	public var json: JSONValue {
		.obj(["iv": .string(iv), "ct": .string(ct), "tag": .string(tag)])
	}

	public init?(json: JSONValue) {
		guard let iv = json["iv"]?.string, let ct = json["ct"]?.string, let tag = json["tag"]?.string
		else { return nil }
		self.init(iv: iv, ct: ct, tag: tag)
	}
}

public enum VaultCrypto {
	public static func randomBytes(_ n: Int) -> Data {
		var g = SystemRandomNumberGenerator()
		return Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &g) })
	}

	public static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }
	public static func sha256(_ s: String) -> Data { sha256(Data(s.utf8)) }

	public static let xWingPublicKeySize = 1216
	public static let xWingPrivateKeySize = 64  // integrityCheckedRepresentation (32 B seed || 32 B SHA3-256(pk))
	public static let xWingSeedSize = 32
	public static let xWingCiphertextSize = 1120

	public static func generateXWing() throws -> XWingKeyPair {
		let k = try XWingMLKEM768X25519.PrivateKey.generate()
		return XWingKeyPair(
			publicKey: k.publicKey.rawRepresentation,
			privateKey: k.integrityCheckedRepresentation,
			seed: k.seedRepresentation)
	}

	public static func xWingKeyPair(fromSeed seed: Data) throws -> XWingKeyPair {
		guard seed.count == xWingSeedSize else { throw VaultCryptoError.invalidKey }
		do {
			let k = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
			return XWingKeyPair(
				publicKey: k.publicKey.rawRepresentation,
				privateKey: k.integrityCheckedRepresentation,
				seed: k.seedRepresentation)
		} catch {
			throw VaultCryptoError.invalidKey
		}
	}

	public static func xWingPublicKey(fromIntegrityChecked priv: Data) throws -> Data {
		guard priv.count == xWingPrivateKeySize else { throw VaultCryptoError.invalidKey }
		do {
			let k = try XWingMLKEM768X25519.PrivateKey(integrityCheckedRepresentation: priv)
			return k.publicKey.rawRepresentation
		} catch {
			throw VaultCryptoError.invalidKey
		}
	}

	public static func generateX25519() -> KeyPairRaw {
		let k = Curve25519.KeyAgreement.PrivateKey()
		return KeyPairRaw(publicKey: k.publicKey.rawRepresentation, privateKey: k.rawRepresentation)
	}

	public static func generateEd25519() -> KeyPairRaw {
		let k = Curve25519.Signing.PrivateKey()
		return KeyPairRaw(publicKey: k.publicKey.rawRepresentation, privateKey: k.rawRepresentation)
	}

	public static func ed25519PublicKey(fromSeed seed: Data) throws -> Data {
		guard let k = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed) else {
			throw VaultCryptoError.invalidKey
		}
		return k.publicKey.rawRepresentation
	}

	public static func x25519PublicKey(fromSeed seed: Data) throws -> Data {
		guard let k = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: seed) else {
			throw VaultCryptoError.invalidKey
		}
		return k.publicKey.rawRepresentation
	}

	public static func x25519(_ privSeed: Data, _ peerPub: Data) throws -> Data {
		do {
			let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privSeed)
			let pub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPub)
			let shared = try priv.sharedSecretFromKeyAgreement(with: pub)
			let bytes = shared.withUnsafeBytes { Data($0) }
			// A low-order peer key yields an all-zero secret. Refuse it here rather than
			// trusting every backend (CryptoKit, BoringSSL) to.
			guard bytes.reduce(0, |) != 0 else { throw VaultCryptoError.invalidKey }
			return bytes
		} catch {
			throw VaultCryptoError.invalidKey
		}
	}

	public static func sign(_ msg: Data, _ privSeed: Data) throws -> Data {
		guard let k = try? Curve25519.Signing.PrivateKey(rawRepresentation: privSeed) else {
			throw VaultCryptoError.invalidKey
		}
		return try k.signature(for: msg)
	}

	public static func verify(_ msg: Data, pub: Data, sig: Data) -> Bool {
		guard let k = try? Curve25519.Signing.PublicKey(rawRepresentation: pub) else { return false }
		return k.isValidSignature(sig, for: msg)
	}

	public static func hkdf(ikm: Data, salt: Data, info: Data, length: Int) -> Data {
		let k = HKDF<SHA256>.deriveKey(
			inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: info, outputByteCount: length)
		return k.withUnsafeBytes { Data($0) }
	}

	public static func hkdf(ikm: Data, salt: Data, info: String, length: Int) -> Data {
		hkdf(ikm: ikm, salt: salt, info: Data(info.utf8), length: length)
	}

	public static func aeadEncrypt(key: Data, plaintext: Data, aad: Data? = nil) throws -> AeadBox {
		let iv = randomBytes(12)
		guard key.count == 32 else { throw VaultCryptoError.invalidKey }
		let sealed = try AES.GCM.seal(
			plaintext, using: SymmetricKey(data: key), nonce: try AES.GCM.Nonce(data: iv),
			authenticating: aad ?? Data())
		return AeadBox(iv: iv, ct: sealed.ciphertext, tag: sealed.tag)
	}

	public static func aeadDecrypt(key: Data, box: AeadBox, aad: Data? = nil) throws -> Data {
		guard key.count == 32 else { throw VaultCryptoError.invalidKey }
		do {
			let sb = try AES.GCM.SealedBox(
				nonce: try AES.GCM.Nonce(data: box.iv), ciphertext: box.ct, tag: box.tag)
			return try AES.GCM.open(sb, using: SymmetricKey(data: key), authenticating: aad ?? Data())
		} catch {
			throw VaultCryptoError.authenticationFailed
		}
	}

	public static func encodeBox(_ b: AeadBox) -> EncodedBox {
		EncodedBox(iv: b.iv.base64, ct: b.ct.base64, tag: b.tag.base64)
	}

	public static func decodeBox(_ e: EncodedBox) -> AeadBox {
		AeadBox(iv: Data(base64: e.iv), ct: Data(base64: e.ct), tag: Data(base64: e.tag))
	}
}

// Sealed box: anonymous seal to an X25519 public key using
// an ephemeral keypair + ECDH + HKDF + AES-256-GCM.
public struct SealedBox: Sendable, Equatable {
	public var ephPub: Data
	public var iv: Data
	public var ct: Data
	public var tag: Data
}

// Context bound into HKDF `info` for every v2 X-Wing sealed box so boxes from one
// purpose, vault, recipient, or epoch cannot be substituted into another.
public struct SealContext: Sendable, Equatable {
	public enum Purpose: String, Sendable, Equatable, CaseIterable {
		case epoch
		case grant
		case userPriv
		case recovery
		case backup
	}

	public static let domainPrefix = Data("credvault/seal/v2".utf8)

	public var purpose: Purpose
	public var vaultId: String
	public var recipientId: String
	public var epoch: UInt64

	public init(purpose: Purpose, vaultId: String, recipientId: String, epoch: UInt64) {
		self.purpose = purpose
		self.vaultId = vaultId
		self.recipientId = recipientId
		self.epoch = epoch
	}

	// "credvault/seal/v2" || lp(purpose) || lp(vaultId) || lp(recipientId) || uint64_be(epoch)
	// where lp(s) = uint32_be(byteLength(utf8(s))) || utf8(s).
	public func encode() -> Data {
		let pBytes = Data(purpose.rawValue.utf8)
		let vBytes = Data(vaultId.utf8)
		let rBytes = Data(recipientId.utf8)
		var out = Data()
		out.reserveCapacity(
			Self.domainPrefix.count + 4 + pBytes.count + 4 + vBytes.count + 4 + rBytes.count + 8)
		out.append(Self.domainPrefix)
		out.appendLengthPrefixed(pBytes)
		out.appendLengthPrefixed(vBytes)
		out.appendLengthPrefixed(rBytes)
		var epochBE = epoch.bigEndian
		withUnsafeBytes(of: &epochBE) { out.append(contentsOf: $0) }
		return out
	}

	public static func encode(
		purpose: Purpose, vaultId: String, recipientId: String, epoch: UInt64
	) -> Data {
		SealContext(purpose: purpose, vaultId: vaultId, recipientId: recipientId, epoch: epoch).encode()
	}
}

public enum SealedBoxes {
	static let info = "credvault/seal/v1"

	public static let v2Version: UInt8 = 0x02
	public static let v2EncapSize = VaultCrypto.xWingCiphertextSize  // 1120
	public static let v2IVSize = 12
	public static let v2TagSize = 16
	public static let v2MinEnvelopeSize = 1 + v2EncapSize + v2IVSize + v2TagSize  // 1149

	public static func seal(_ plain: Data, to recipientPub: Data) throws -> SealedBox {
		let eph = VaultCrypto.generateX25519()
		var shared = try VaultCrypto.x25519(eph.privateKey, recipientPub)
		defer { SecureBytes.wipe(&shared) }
		let wrap = VaultCrypto.hkdf(
			ikm: shared, salt: eph.publicKey + recipientPub, info: info, length: 32)
		let box = try VaultCrypto.aeadEncrypt(key: wrap, plaintext: plain, aad: eph.publicKey)
		return SealedBox(ephPub: eph.publicKey, iv: box.iv, ct: box.ct, tag: box.tag)
	}

	public static func unseal(_ box: SealedBox, priv: Data, pub: Data) throws -> Data {
		var shared = try VaultCrypto.x25519(priv, box.ephPub)
		defer { SecureBytes.wipe(&shared) }
		let wrap = VaultCrypto.hkdf(ikm: shared, salt: box.ephPub + pub, info: info, length: 32)
		return try VaultCrypto.aeadDecrypt(
			key: wrap, box: AeadBox(iv: box.iv, ct: box.ct, tag: box.tag), aad: box.ephPub)
	}

	// Sealed box v2 (X-Wing ML-KEM-768 + X25519 -> HKDF-SHA256 -> AES-256-GCM).
	// Envelope layout: 0x02 || encap(1120) || iv(12) || tag(16) || ct(N).
	public static func sealV2(_ plain: Data, to recipientPub: Data, context: SealContext) throws -> Data {
		guard recipientPub.count == VaultCrypto.xWingPublicKeySize else {
			throw VaultCryptoError.invalidKey
		}
		let pubKey: XWingMLKEM768X25519.PublicKey
		let encapResult: KEM.EncapsulationResult
		do {
			pubKey = try XWingMLKEM768X25519.PublicKey(rawRepresentation: recipientPub)
			encapResult = try pubKey.encapsulate()
		} catch {
			throw VaultCryptoError.invalidKey
		}
		let encap = encapResult.encapsulated
		guard encap.count == v2EncapSize else { throw VaultCryptoError.invalidKey }

		var shared = encapResult.sharedSecret.withUnsafeBytes { Data($0) }
		defer { SecureBytes.wipe(&shared) }

		var salt = Data()
		salt.reserveCapacity(encap.count + recipientPub.count)
		salt.append(encap)
		salt.append(recipientPub)

		var wrap = VaultCrypto.hkdf(ikm: shared, salt: salt, info: context.encode(), length: 32)
		defer { SecureBytes.wipe(&wrap) }

		var aad = Data()
		aad.reserveCapacity(1 + encap.count)
		aad.append(v2Version)
		aad.append(encap)

		let box = try VaultCrypto.aeadEncrypt(key: wrap, plaintext: plain, aad: aad)

		var envelope = Data()
		envelope.reserveCapacity(v2MinEnvelopeSize + box.ct.count)
		envelope.append(v2Version)
		envelope.append(encap)
		envelope.append(box.iv)
		envelope.append(box.tag)
		envelope.append(box.ct)
		return envelope
	}

	public static func unsealV2(_ envelope: Data, priv: Data, context: SealContext) throws -> Data {
		guard envelope.count >= v2MinEnvelopeSize else { throw VaultCryptoError.invalidEnvelope }
		let base = envelope.startIndex
		guard envelope[base] == v2Version else { throw VaultCryptoError.invalidEnvelope }
		guard priv.count == VaultCrypto.xWingPrivateKeySize else { throw VaultCryptoError.invalidKey }

		let privKey: XWingMLKEM768X25519.PrivateKey
		do {
			privKey = try XWingMLKEM768X25519.PrivateKey(integrityCheckedRepresentation: priv)
		} catch {
			throw VaultCryptoError.invalidKey
		}

		let encapStart = base + 1
		let ivStart = encapStart + v2EncapSize
		let tagStart = ivStart + v2IVSize
		let ctStart = tagStart + v2TagSize

		let encap = Data(envelope[encapStart..<ivStart])
		let iv = Data(envelope[ivStart..<tagStart])
		let tag = Data(envelope[tagStart..<ctStart])
		let ct = Data(envelope[ctStart..<envelope.endIndex])

		let sharedKey: SymmetricKey
		do {
			sharedKey = try privKey.decapsulate(encap)
		} catch {
			throw VaultCryptoError.authenticationFailed
		}
		var shared = sharedKey.withUnsafeBytes { Data($0) }
		defer { SecureBytes.wipe(&shared) }

		let recipientPub = privKey.publicKey.rawRepresentation
		var salt = Data()
		salt.reserveCapacity(encap.count + recipientPub.count)
		salt.append(encap)
		salt.append(recipientPub)

		var wrap = VaultCrypto.hkdf(ikm: shared, salt: salt, info: context.encode(), length: 32)
		defer { SecureBytes.wipe(&wrap) }

		var aad = Data()
		aad.reserveCapacity(1 + encap.count)
		aad.append(v2Version)
		aad.append(encap)

		return try VaultCrypto.aeadDecrypt(
			key: wrap, box: AeadBox(iv: iv, ct: ct, tag: tag), aad: aad)
	}
}
