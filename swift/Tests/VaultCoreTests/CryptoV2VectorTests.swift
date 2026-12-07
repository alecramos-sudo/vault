import Crypto
import Foundation
import Testing

@testable import VaultCore

private func parseContext(_ j: JSONValue) -> SealContext {
	SealContext(
		purpose: SealContext.Purpose(rawValue: j.str("purpose"))!,
		vaultId: j.str("vaultId"),
		recipientId: j.str("recipientId"),
		epoch: UInt64(j.at("epoch").int!))
}

@Suite struct CryptoV2VectorTests {
	let v = try! Vectors.load("crypto-v2.json")

	@Test func xWingDraft11Kats() throws {
		#expect(v.str("spec") == "draft-connolly-cfrg-xwing-kem-11")
		let kats = v.at("xwingKats").items
		#expect(kats.count == 3)

		for kat in kats {
			let seed = Data(hex: kat.str("seed"))!
			let sk = Data(hex: kat.str("sk"))!
			let pk = Data(hex: kat.str("pk"))!
			let ct = Data(hex: kat.str("ct"))!
			let ss = Data(hex: kat.str("ss"))!

			#expect(seed.count == VaultCrypto.xWingSeedSize)
			#expect(sk == seed)
			#expect(pk.count == VaultCrypto.xWingPublicKeySize)
			#expect(ct.count == VaultCrypto.xWingCiphertextSize)
			#expect(ss.count == 32)

			let priv = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
			#expect(priv.seedRepresentation == seed)
			#expect(priv.publicKey.rawRepresentation == pk)

			let pub = try XWingMLKEM768X25519.PublicKey(rawRepresentation: pk)
			let checked = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: pub)
			#expect(checked.integrityCheckedRepresentation == priv.integrityCheckedRepresentation)

			let icr = priv.integrityCheckedRepresentation
			#expect(icr.count == VaultCrypto.xWingPrivateKeySize)
			#expect(Data(icr.prefix(32)) == seed)
			let reloaded = try XWingMLKEM768X25519.PrivateKey(integrityCheckedRepresentation: icr)
			#expect(reloaded.publicKey.rawRepresentation == pk)
			#expect(try VaultCrypto.xWingPublicKey(fromIntegrityChecked: icr) == pk)

			let kp = try VaultCrypto.xWingKeyPair(fromSeed: seed)
			#expect(kp.publicKey == pk)
			#expect(kp.privateKey == icr)
			#expect(kp.seed == seed)

			let decapped = try priv.decapsulate(ct)
			let decappedBytes = decapped.withUnsafeBytes { Data($0) }
			#expect(decappedBytes == ss)
		}
	}

	@Test func sealContextEncodingMatchesVectorsAndBoundaries() {
		var seenPurposes = Set<SealContext.Purpose>()
		for item in v.at("sealedV2").items {
			let ctx = parseContext(item.at("context"))
			seenPurposes.insert(ctx.purpose)
			#expect(ctx.encode().hex == item.str("info"))
			#expect(
				SealContext.encode(
					purpose: ctx.purpose, vaultId: ctx.vaultId, recipientId: ctx.recipientId, epoch: ctx.epoch
				).hex == item.str("info"))
		}
		#expect(seenPurposes == Set(SealContext.Purpose.allCases))

		let cases = v.at("sealContextCases").items
		#expect(cases.count >= 5)
		for c in cases {
			let ctx = parseContext(c.at("context"))
			#expect(ctx.encode().hex == c.str("info"), "\(c.str("label"))")
		}

		// uint64_be max value encoding.
		let maxCtx = SealContext(purpose: .epoch, vaultId: "", recipientId: "", epoch: UInt64.max)
		let maxEncoded = maxCtx.encode()
		#expect(Data(maxEncoded.suffix(8)).hex == "ffffffffffffffff")

		// Length-prefix injectivity: moving characters across field boundaries changes encoding.
		let a = SealContext(purpose: .epoch, vaultId: "ab", recipientId: "c", epoch: 1).encode()
		let b = SealContext(purpose: .epoch, vaultId: "a", recipientId: "bc", epoch: 1).encode()
		#expect(a != b)
	}

	@Test func sealedV2GoldenVectorsAndRoundTrip() throws {
		let items = v.at("sealedV2").items
		#expect(items.count == 5)

		for item in items {
			let ctx = parseContext(item.at("context"))
			let seed = b64(item.str("recipientSeed"))
			let icr = b64(item.str("recipientIcr"))
			let pub = b64(item.str("recipientPub"))
			let pt = b64(item.str("plaintext"))
			let env = b64(item.str("envelope"))

			let kp = try VaultCrypto.xWingKeyPair(fromSeed: seed)
			#expect(kp.privateKey == icr)
			#expect(kp.publicKey == pub)

			#expect(env.count == SealedBoxes.v2MinEnvelopeSize + pt.count)
			#expect(env[0] == SealedBoxes.v2Version)

			// Golden envelope unseals to expected plaintext.
			let opened = try SealedBoxes.unsealV2(env, priv: icr, context: ctx)
			#expect(opened == pt)

			// Grant JSON parses and re-serializes identically with key order ["v","box"].
			let grantJSON = item.at("grant")
			let grant = SealedGrant(json: grantJSON)
			#expect(grant == .v2(box: item.str("envelope")))
			#expect(grant?.json.stringify() == grantJSON.stringify())
			#expect(grant?.v2Envelope == env)
			#expect(grant?.sealedBox == nil)

			// Fresh randomized seal/unseal round-trip.
			let fresh = try SealedBoxes.sealV2(pt, to: pub, context: ctx)
			#expect(fresh != env)
			#expect(fresh.count == SealedBoxes.v2MinEnvelopeSize + pt.count)
			#expect(fresh[0] == SealedBoxes.v2Version)
			#expect(try SealedBoxes.unsealV2(fresh, priv: icr, context: ctx) == pt)
		}

		// Empty plaintext round-trip (exact minimum 1149-byte envelope) and non-zero Data slice startIndex.
		let kp = try VaultCrypto.generateXWing()
		let ctx = SealContext(purpose: .backup, vaultId: "0123456789abcdef0123456789abcdef", recipientId: "0011223344556677", epoch: 7)
		let emptyEnv = try SealedBoxes.sealV2(Data(), to: kp.publicKey, context: ctx)
		#expect(emptyEnv.count == SealedBoxes.v2MinEnvelopeSize)
		#expect(try SealedBoxes.unsealV2(emptyEnv, priv: kp.privateKey, context: ctx) == Data())

		let prefixed = Data([0xFF, 0xEE, 0xDD]) + emptyEnv
		let slice = prefixed.dropFirst(3)
		#expect(slice.startIndex == 3)
		#expect(try SealedBoxes.unsealV2(slice, priv: kp.privateKey, context: ctx) == Data())
	}

	@Test func crossContextSubstitutionRejected() throws {
		let epochVec = v.at("sealedV2").items[0]
		let ctx = parseContext(epochVec.at("context"))
		#expect(ctx.purpose == .epoch)
		let icr = b64(epochVec.str("recipientIcr"))
		let env = b64(epochVec.str("envelope"))

		// Swapping purpose to any other purpose must fail AEAD authentication.
		for otherPurpose in SealContext.Purpose.allCases where otherPurpose != ctx.purpose {
			var swapped = ctx
			swapped.purpose = otherPurpose
			#expect(throws: VaultCryptoError.authenticationFailed) {
				try SealedBoxes.unsealV2(env, priv: icr, context: swapped)
			}
		}

		// Swapping vaultId must fail.
		var badVault = ctx
		badVault.vaultId = "fedcba9876543210fedcba9876543210"
		#expect(throws: VaultCryptoError.authenticationFailed) {
			try SealedBoxes.unsealV2(env, priv: icr, context: badVault)
		}

		// Swapping recipientId must fail.
		var badRecipient = ctx
		badRecipient.recipientId = "0000000000000000"
		#expect(throws: VaultCryptoError.authenticationFailed) {
			try SealedBoxes.unsealV2(env, priv: icr, context: badRecipient)
		}

		// Incrementing or decrementing epoch must fail.
		var nextEpoch = ctx
		nextEpoch.epoch = ctx.epoch + 1
		#expect(throws: VaultCryptoError.authenticationFailed) {
			try SealedBoxes.unsealV2(env, priv: icr, context: nextEpoch)
		}
		var prevEpoch = ctx
		prevEpoch.epoch = ctx.epoch - 1
		#expect(throws: VaultCryptoError.authenticationFailed) {
			try SealedBoxes.unsealV2(env, priv: icr, context: prevEpoch)
		}
	}

	@Test func tamperAndWrongKeyRejected() throws {
		let vec = v.at("sealedV2").items[0]
		let ctx = parseContext(vec.at("context"))
		let icr = b64(vec.str("recipientIcr"))
		let env = b64(vec.str("envelope"))

		// Wrong recipient key.
		let other = try VaultCrypto.generateXWing()
		#expect(throws: VaultCryptoError.authenticationFailed) {
			try SealedBoxes.unsealV2(env, priv: other.privateKey, context: ctx)
		}

		// Corrupted integrity hash on private key.
		var badIcr = icr
		badIcr[badIcr.count - 1] ^= 1
		#expect(throws: VaultCryptoError.invalidKey) {
			try SealedBoxes.unsealV2(env, priv: badIcr, context: ctx)
		}

		// Invalid key lengths.
		for badPrivLen in [0, 32, 63, 65] {
			#expect(throws: VaultCryptoError.invalidKey) {
				try SealedBoxes.unsealV2(env, priv: Data(count: badPrivLen), context: ctx)
			}
		}
		for badPubLen in [0, 32, 1215, 1217] {
			#expect(throws: VaultCryptoError.invalidKey) {
				try SealedBoxes.sealV2(Data([1, 2, 3]), to: Data(count: badPubLen), context: ctx)
			}
		}

		// Short envelopes (< 1149 bytes).
		for shortLen in [0, 1, 1148] {
			var short = Data(count: shortLen)
			if shortLen > 0 { short[0] = SealedBoxes.v2Version }
			#expect(throws: VaultCryptoError.invalidEnvelope) {
				try SealedBoxes.unsealV2(short, priv: icr, context: ctx)
			}
		}

		// Single-bit tamper on version byte.
		var badVer = env
		badVer[0] ^= 1
		#expect(throws: VaultCryptoError.invalidEnvelope) {
			try SealedBoxes.unsealV2(badVer, priv: icr, context: ctx)
		}

		// Single-bit tamper across encap (ML-KEM + X25519 parts), iv, tag, and ct.
		let offsets = [
			1,  // encap start (ML-KEM-768)
			544,  // encap mid (ML-KEM-768)
			1120,  // encap end (X25519)
			1121,  // iv start
			1132,  // iv end
			1133,  // tag start
			1148,  // tag end
			1149,  // ct start
			env.count - 1,  // ct end
		]
		for offset in offsets {
			var tampered = env
			tampered[offset] ^= 0x01
			#expect(throws: VaultCryptoError.authenticationFailed) {
				try SealedBoxes.unsealV2(tampered, priv: icr, context: ctx)
			}
		}
	}

	@Test func sealedGrantV1AndV2Codec() throws {
		// v1 stays byte-identical (no "v" field, exact member order).
		let v1Raw = #"{"ephPub":"AAAA","iv":"BBBB","ct":"CCCC","tag":"DDDD"}"#
		let v1 = SealedGrant(json: try JSONValue.parse(v1Raw))
		#expect(v1 == .v1(ephPub: "AAAA", iv: "BBBB", ct: "CCCC", tag: "DDDD"))
		#expect(v1?.json.stringify() == v1Raw)
		#expect(v1?.sealedBox != nil)
		#expect(v1?.v2Envelope == nil)

		// v2 round-trip from minimum 1149-byte envelope.
		var minEnv = Data(count: SealedBoxes.v2MinEnvelopeSize)
		minEnv[0] = SealedBoxes.v2Version
		let minGrant = try SealedGrant(v2Envelope: minEnv)
		let minJSON = minGrant.json.stringify()
		#expect(minJSON == "{\"v\":2,\"box\":\"\(minEnv.base64)\"}")
		#expect(SealedGrant(json: try JSONValue.parse(minJSON)) == minGrant)
		#expect(minGrant.v2Envelope == minEnv)
		#expect(minGrant.sealedBox == nil)

		// init(v2Envelope:) rejects short or wrong-version envelopes.
		#expect(throws: VaultCryptoError.invalidEnvelope) {
			try SealedGrant(v2Envelope: Data([0x02]) + Data(count: 1147))
		}
		#expect(throws: VaultCryptoError.invalidEnvelope) {
			try SealedGrant(v2Envelope: Data([0x01]) + Data(count: 1148))
		}

		let validBox = minEnv.base64
		var badVerEnv = minEnv
		badVerEnv[0] = 0x01
		let shortEnv = Data(minEnv.prefix(1148))
		var paddedEnv = Data(count: SealedBoxes.v2MinEnvelopeSize + 1)
		paddedEnv[0] = SealedBoxes.v2Version
		let nonCanonB64 = paddedEnv.base64.replacingOccurrences(of: "=", with: "")
		#expect(nonCanonB64 != paddedEnv.base64)

		// Numeric 2 in any JSON spelling (2.0, 2e0) is accepted to match JS JSON.parse,
		// and re-serializes canonically as {"v":2,"box":...}.
		for altV2 in [
			#"{"v":2.0,"box":"\#(validBox)"}"#,
			#"{"v":2e0,"box":"\#(validBox)"}"#,
		] {
			let parsedAlt = SealedGrant(json: try JSONValue.parse(altV2))
			#expect(parsedAlt == minGrant, "\(altV2)")
			#expect(parsedAlt?.json.stringify() == minJSON, "\(altV2)")
		}

		let malformed: [String] = [
			#"{"v":1,"ephPub":"AAAA","iv":"BBBB","ct":"CCCC","tag":"DDDD"}"#,
			#"{"v":null,"ephPub":"AAAA","iv":"BBBB","ct":"CCCC","tag":"DDDD"}"#,
			#"{"v":1,"box":"\#(validBox)"}"#,
			#"{"v":3,"box":"\#(validBox)"}"#,
			#"{"v":"2","box":"\#(validBox)"}"#,
			#"{"v":true,"box":"\#(validBox)"}"#,
			#"{"v":2.5,"box":"\#(validBox)"}"#,
			#"{"v":2}"#,
			#"{"v":2,"box":123}"#,
			#"{"box":"\#(validBox)","v":2}"#,
			#"{"v":2,"box":"\#(validBox)","extra":1}"#,
			#"{"v":2,"box":"\#(badVerEnv.base64)"}"#,
			#"{"v":2,"box":"\#(shortEnv.base64)"}"#,
			#"{"v":2,"box":"\#(nonCanonB64)"}"#,
			#"{"v":2,"box":" \#(validBox)"}"#,
			#"{"v":2,"box":"not!base64"}"#,
			"[]",
			"null",
		]
		for bad in malformed {
			#expect(SealedGrant(json: try JSONValue.parse(bad)) == nil, "\(bad)")
		}

		// RotationRecord carrying a v2 grant parses, serializes, signs, and verifies cleanly.
		let signKey = VaultCrypto.generateEd25519()
		let deviceId = AuthLog.deviceId(ofSignPub: signKey.publicKey.base64)
		var grants = OrderedMap<String, SealedGrant>()
		grants[deviceId] = minGrant
		let rec = try Rotation.sign(
			RotationRecord(
				epoch: 1, baseEpoch: 0, hlc: "0000000000001-0000-\(deviceId)", deviceId: deviceId,
				keyCommit: Rotation.keyCommit(Data(count: 32)), grants: grants, observed: [], signerId: deviceId),
			deviceSignPriv: signKey.privateKey)
		let parsed = RotationRecord.parse(rec.serialized)
		#expect(parsed == rec)
		#expect(Rotation.verify(parsed!, signerPub: signKey.publicKey))
	}

	@Test func frozenV1CryptoVectorsUnchanged() throws {
		let raw = try Data(contentsOf: Vectors.url("crypto.json"))
		// Strip CR so Windows CRLF checkouts hash identically to LF.
		let normalized = Data(raw.filter { $0 != 0x0D })
		#expect(
			VaultCrypto.sha256(normalized).hex
				== "bb36e0a6a84e2c6bd6bce1952045578f59614296c69d2be6de2db57d95ce0303")
	}
}
