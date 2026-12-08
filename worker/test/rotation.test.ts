import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { deviceIdOf, entryHash, makeEntry, replay, type LogEntry } from "../src/core/authlog.ts";
import * as crypto from "../src/core/crypto.ts";
import {
	SEALED_V2_MIN_ENVELOPE_BYTES,
	SEALED_V2_VERSION,
	decodeGrant,
	decodeGrantV2,
	encodeGrant,
	encodeGrantV2,
	isSealedGrantV2,
	keyCommit,
	parseRotation,
	rotationAuthentic,
	rotationBytes,
	rotationVerifiable,
	verifyRotation,
	wellFormedGrant,
	wellFormedRotation,
	type RotationRecord,
	type SealedGrantV2,
} from "../src/core/rotation.ts";
import { seal, unseal } from "../src/core/sealedbox.ts";

type CryptoV2Vectors = {
	spec: string;
	sealedV2: Array<{
		context: { purpose: string; vaultId: string; recipientId: string; epoch: number };
		envelope: string;
		grant: { v: number; box: string };
	}>;
};

const loadJson = <T>(relPath: string): T =>
	JSON.parse(readFileSync(new URL(relPath, import.meta.url), "utf8")) as T;

test("SealedGrant v1 encode/decode stays byte-identical (no v field)", () => {
	const recipient = crypto.generateX25519();
	const plaintext = Buffer.from("epoch-key-material", "utf8");
	const box = seal(plaintext, recipient.publicKey);
	const grant = encodeGrant(box);

	assert.equal(isSealedGrantV2(grant), false);
	assert.deepEqual(Object.keys(grant), ["ephPub", "iv", "ct", "tag"]);
	assert.equal(wellFormedGrant(grant), true);

	const decoded = decodeGrant(grant);
	assert.deepEqual(unseal(decoded, recipient.privateKey, recipient.publicKey), plaintext);
});

test("SealedGrant v2 encode/decode matches crypto-v2 golden vectors and key order", () => {
	const vectors = loadJson<CryptoV2Vectors>("../../protocol/vectors/crypto-v2.json");
	assert.equal(vectors.spec, "draft-connolly-cfrg-xwing-kem-11");
	assert.equal(vectors.sealedV2.length, 5);

	for (const vec of vectors.sealedV2) {
		const env = Buffer.from(vec.envelope, "base64");
		assert.ok(env.length >= SEALED_V2_MIN_ENVELOPE_BYTES);
		assert.equal(env[0], SEALED_V2_VERSION);

		const encoded = encodeGrantV2(env);
		assert.equal(isSealedGrantV2(encoded), true);
		assert.deepEqual(Object.keys(encoded), ["v", "box"]);
		assert.equal(JSON.stringify(encoded), JSON.stringify(vec.grant));
		assert.equal(wellFormedGrant(encoded), true);
		assert.equal(wellFormedGrant(vec.grant), true);
		assert.deepEqual(decodeGrantV2(encoded), env);
	}

	// Minimum 1149-byte envelope (empty plaintext).
	const minEnv = Buffer.alloc(SEALED_V2_MIN_ENVELOPE_BYTES, 0);
	minEnv[0] = SEALED_V2_VERSION;
	const minGrant = encodeGrantV2(minEnv);
	assert.equal(wellFormedGrant(minGrant), true);
	assert.deepEqual(decodeGrantV2(minGrant), minEnv);
});

test("wellFormedGrant and v2 codec reject malformed grants strictly", () => {
	const minEnv = Buffer.alloc(SEALED_V2_MIN_ENVELOPE_BYTES, 0);
	minEnv[0] = SEALED_V2_VERSION;
	const validBox = minEnv.toString("base64");

	const wrongVerEnv = Buffer.from(minEnv);
	wrongVerEnv[0] = 0x01;
	const shortEnv = minEnv.subarray(0, SEALED_V2_MIN_ENVELOPE_BYTES - 1);
	const paddedEnv = Buffer.alloc(SEALED_V2_MIN_ENVELOPE_BYTES + 1, 0);
	paddedEnv[0] = SEALED_V2_VERSION;
	const unpaddedBox = paddedEnv.toString("base64").replace(/=+$/, "");
	assert.notEqual(unpaddedBox, paddedEnv.toString("base64"));

	assert.throws(() => encodeGrantV2(shortEnv));
	assert.throws(() => encodeGrantV2(wrongVerEnv));
	assert.throws(() => decodeGrantV2({ v: 2, box: shortEnv.toString("base64") }));
	assert.throws(() => decodeGrantV2({ v: 2, box: wrongVerEnv.toString("base64") }));
	assert.throws(() => decodeGrantV2({ v: 2, box: unpaddedBox }));

	const malformed: unknown[] = [
		null,
		undefined,
		"not-an-object",
		42,
		[],
		{ ephPub: "a", iv: "b", ct: "c" },
		{ v: 1, ephPub: "a", iv: "b", ct: "c", tag: "d" },
		{ v: null, ephPub: "a", iv: "b", ct: "c", tag: "d" },
		{ v: undefined, ephPub: "a", iv: "b", ct: "c", tag: "d" },
		{ v: 1, box: validBox },
		{ v: 3, box: validBox },
		{ v: 0, box: validBox },
		{ v: "2", box: validBox },
		{ v: true, box: validBox },
		{ v: 2 },
		{ v: 2, box: 123 },
		{ box: validBox, v: 2 },
		{ v: 2, box: validBox, extra: 1 },
		{ v: 2, box: wrongVerEnv.toString("base64") },
		{ v: 2, box: shortEnv.toString("base64") },
		{ v: 2, box: unpaddedBox },
		{ v: 2, box: ` ${validBox}` },
		{ v: 2, box: "not!valid!base64" },
	];

	for (const bad of malformed) {
		assert.equal(wellFormedGrant(bad), false, `expected malformed: ${JSON.stringify(bad)}`);
	}
});

test("RotationRecord with v2 grants verifies and rejects malformed v2 grants", () => {
	const vectors = loadJson<CryptoV2Vectors>("../../protocol/vectors/crypto-v2.json");
	const ownerSign = crypto.generateEd25519();
	const ownerEnc = crypto.generateX25519();
	const devSign = crypto.generateEd25519();
	const devEnc = crypto.generateX25519();
	const vaultId = "0123456789abcdef0123456789abcdef";
	const userId = "owner";
	const deviceId = deviceIdOf(devSign.publicKey.toString("base64"));

	const genesis = makeEntry(
		[],
		{
			type: "genesis",
			vaultId,
			userId,
			userSignPub: ownerSign.publicKey.toString("base64"),
			userEncPub: ownerEnc.publicKey.toString("base64"),
			role: "owner",
		},
		userId,
		"user",
		ownerSign.privateKey,
	);
	const addDev = makeEntry(
		[entryHash(genesis)],
		{
			type: "add-device",
			userId,
			deviceId,
			deviceSignPub: devSign.publicKey.toString("base64"),
			deviceEncPub: devEnc.publicKey.toString("base64"),
		},
		userId,
		"user",
		ownerSign.privateKey,
	);
	const proveDev = makeEntry(
		[entryHash(addDev)],
		{ type: "prove-device", userId, deviceId },
		deviceId,
		"device",
		devSign.privateKey,
	);
	const membership = replay([genesis, addDev, proveDev], vaultId);

	const v2Grant = vectors.sealedV2[0]!.grant as SealedGrantV2;
	const unsigned: Omit<RotationRecord, "sig"> = {
		epoch: 1,
		baseEpoch: 0,
		hlc: `0000000000001-0000-${deviceId}`,
		deviceId,
		keyCommit: keyCommit(Buffer.alloc(32, 7)),
		grants: { [deviceId]: v2Grant },
		observed: [],
		signerId: deviceId,
	};
	const sig = crypto.sign(rotationBytes(unsigned), devSign.privateKey).toString("base64");
	const record: RotationRecord = { ...unsigned, sig };

	assert.equal(wellFormedRotation(record), true);
	assert.equal(verifyRotation(record, devSign.publicKey), true);
	assert.equal(rotationVerifiable(record, membership), true);
	assert.equal(rotationAuthentic(record, membership), true);

	const parsed = parseRotation(JSON.stringify(record));
	assert.ok(parsed);
	assert.equal(wellFormedRotation(parsed), true);
	assert.equal(rotationAuthentic(parsed, membership), true);

	// Swapped key order inside grants must fail wellFormedRotation.
	const swappedRaw = JSON.stringify(record).replace(
		JSON.stringify(v2Grant),
		`{"box":${JSON.stringify(v2Grant.box)},"v":2}`,
	);
	const swapped = parseRotation(swappedRaw);
	assert.ok(swapped);
	assert.equal(wellFormedRotation(swapped), false);
	assert.equal(rotationVerifiable(swapped, membership), false);
	assert.equal(rotationAuthentic(swapped, membership), false);
});

test("frozen v1 rotation and crypto vectors remain unchanged", () => {
	const rawCrypto = readFileSync(new URL("../../protocol/vectors/crypto.json", import.meta.url));
	const normalized = Buffer.from([...rawCrypto].filter((b) => b !== 0x0d));
	assert.equal(
		createHash("sha256").update(normalized).digest("hex"),
		"bb36e0a6a84e2c6bd6bce1952045578f59614296c69d2be6de2db57d95ce0303",
	);

	const rotVectors = loadJson<{
		records: Array<{ record: RotationRecord; serialized: string; bytes: string }>;
	}>("../../protocol/vectors/rotation.json");
	for (const info of rotVectors.records) {
		assert.equal(wellFormedRotation(info.record), true);
		const { sig: _sig, ...unsigned } = info.record;
		assert.equal(rotationBytes(unsigned).toString("base64"), info.bytes);
		assert.equal(JSON.stringify(info.record), info.serialized);
	}
});

test("rotationBytes canonicalizes grant field order identically to Swift", () => {
	const authVectors = loadJson<{ vaultId: string; entries: LogEntry[] }>(
		"../../protocol/vectors/auth.json",
	);
	const rotVectors = loadJson<{
		records: Array<{ record: RotationRecord; serialized: string; bytes: string }>;
	}>("../../protocol/vectors/rotation.json");
	const membership = replay(authVectors.entries, authVectors.vaultId);
	const info = rotVectors.records[0]!;

	// Rewrite every v1 grant in non-canonical key order (tag, ct, iv, ephPub).
	const reorderedGrants: Record<string, Record<string, string>> = {};
	for (const [recipient, grant] of Object.entries(info.record.grants)) {
		assert.equal(isSealedGrantV2(grant), false);
		if (isSealedGrantV2(grant)) continue;
		reorderedGrants[recipient] = {
			tag: grant.tag,
			ct: grant.ct,
			iv: grant.iv,
			ephPub: grant.ephPub,
		};
	}
	const reorderedRaw = JSON.stringify({ ...info.record, grants: reorderedGrants });
	assert.notEqual(reorderedRaw, info.serialized);

	const parsed = parseRotation(reorderedRaw);
	assert.ok(parsed);
	for (const grant of Object.values(parsed.grants)) {
		assert.deepEqual(Object.keys(grant), ["tag", "ct", "iv", "ephPub"]);
	}
	assert.equal(wellFormedRotation(parsed), true);
	const { sig: _sig, ...parsedUnsigned } = parsed;
	assert.equal(rotationBytes(parsedUnsigned).toString("base64"), info.bytes);
	assert.equal(rotationVerifiable(parsed, membership), true);
	assert.equal(rotationAuthentic(parsed, membership), true);

	// Conversely, a signature over non-canonical grant bytes must be rejected.
	const ownerSign = crypto.generateEd25519();
	const ownerEnc = crypto.generateX25519();
	const devSign = crypto.generateEd25519();
	const devEnc = crypto.generateX25519();
	const vaultId = "fedcba9876543210fedcba9876543210";
	const userId = "owner";
	const deviceId = deviceIdOf(devSign.publicKey.toString("base64"));
	const genesis = makeEntry(
		[],
		{
			type: "genesis",
			vaultId,
			userId,
			userSignPub: ownerSign.publicKey.toString("base64"),
			userEncPub: ownerEnc.publicKey.toString("base64"),
			role: "owner",
		},
		userId,
		"user",
		ownerSign.privateKey,
	);
	const addDev = makeEntry(
		[entryHash(genesis)],
		{
			type: "add-device",
			userId,
			deviceId,
			deviceSignPub: devSign.publicKey.toString("base64"),
			deviceEncPub: devEnc.publicKey.toString("base64"),
		},
		userId,
		"user",
		ownerSign.privateKey,
	);
	const proveDev = makeEntry(
		[entryHash(addDev)],
		{ type: "prove-device", userId, deviceId },
		deviceId,
		"device",
		devSign.privateKey,
	);
	const freshMembership = replay([genesis, addDev, proveDev], vaultId);

	const canonGrant = encodeGrant(seal(Buffer.alloc(32, 3), devEnc.publicKey));
	const oddGrant = {
		tag: canonGrant.tag,
		ct: canonGrant.ct,
		iv: canonGrant.iv,
		ephPub: canonGrant.ephPub,
	};
	const unsignedOdd: Omit<RotationRecord, "sig"> = {
		epoch: 1,
		baseEpoch: 0,
		hlc: `0000000000001-0000-${deviceId}`,
		deviceId,
		keyCommit: keyCommit(Buffer.alloc(32, 3)),
		grants: { [devEnc.publicKey.toString("base64")]: oddGrant },
		observed: [],
		signerId: deviceId,
	};
	const nonCanonicalRawBytes = Buffer.from(JSON.stringify(unsignedOdd), "utf8");
	assert.notDeepEqual(rotationBytes(unsignedOdd), nonCanonicalRawBytes);
	const badSig = crypto.sign(nonCanonicalRawBytes, devSign.privateKey).toString("base64");
	const badRecord: RotationRecord = { ...unsignedOdd, sig: badSig };
	assert.equal(verifyRotation(badRecord, devSign.publicKey), false);
	assert.equal(rotationVerifiable(badRecord, freshMembership), false);
	assert.equal(rotationAuthentic(badRecord, freshMembership), false);

	// Canonical signing succeeds even when grant fields arrive reordered.
	const goodSig = crypto.sign(rotationBytes(unsignedOdd), devSign.privateKey).toString("base64");
	const goodRecord: RotationRecord = { ...unsignedOdd, sig: goodSig };
	assert.equal(verifyRotation(goodRecord, devSign.publicKey), true);
	assert.equal(rotationVerifiable(goodRecord, freshMembership), true);
	assert.equal(rotationAuthentic(goodRecord, freshMembership), true);

	// rotationBytes also canonicalizes v2 grants to {"v":2,"box":...}.
	const v2Vectors = loadJson<CryptoV2Vectors>("../../protocol/vectors/crypto-v2.json");
	const v2Grant = v2Vectors.sealedV2[0]!.grant as SealedGrantV2;
	const swappedV2 = { box: v2Grant.box, v: 2 } as unknown as SealedGrantV2;
	const v2Canon = rotationBytes({ ...unsignedOdd, grants: { [deviceId]: v2Grant } });
	const v2Swapped = rotationBytes({ ...unsignedOdd, grants: { [deviceId]: swappedV2 } });
	assert.deepEqual(v2Swapped, v2Canon);
});
