import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
	admissible,
	replay,
	makeEntry,
	heads,
	entryHash,
	deviceSignKey,
	wellFormedEntry,
	XWING_PUB_BYTES,
	type LogEntry,
	type EntryBody,
	deviceIdOf,
	MAX_RETAINED_ANCESTORS,
	MAX_RETAINED_DEPTH,
	MAX_RETAINED_ENTRY_BYTES,
} from "../src/core/authlog.ts";
import * as crypto from "../src/core/crypto.ts";

type Identity = { sign: crypto.KeyPairRaw; enc: crypto.KeyPairRaw };
const id = (): Identity => ({ sign: crypto.generateEd25519(), enc: crypto.generateX25519() });

// Append a signed entry that references the current heads of `chain`.
const add = (
	chain: LogEntry[],
	body: EntryBody,
	signerId: string,
	signerKind: "user" | "device",
	signerPriv: Buffer,
): LogEntry[] => [...chain, makeEntry(heads(chain), body, signerId, signerKind, signerPriv)];

// add-device + the device's own prove-device (device ids derive from the key).
const enroll = (
	chain: LogEntry[],
	userId: string,
	dev: Identity,
	signerId: string,
	signerKind: "user" | "device",
	signerPriv: Buffer,
): { chain: LogEntry[]; deviceId: string } => {
	const deviceId = deviceIdOf(dev.sign.publicKey.toString("base64"));
	chain = add(
		chain,
		{
			type: "add-device",
			userId,
			deviceId,
			deviceSignPub: dev.sign.publicKey.toString("base64"),
			deviceEncPub: dev.enc.publicKey.toString("base64"),
		},
		signerId,
		signerKind,
		signerPriv,
	);
	chain = add(
		chain,
		{ type: "prove-device", userId, deviceId },
		deviceId,
		"device",
		dev.sign.privateKey,
	);
	return { chain, deviceId };
};

type Signer = { chain: LogEntry[]; deviceId: string; priv: Buffer };

// genesis + the owner's first (proven) device, which signs admin entries: user
// identity keys can't (only a user's first add-device is user-signed).
const ownerRoot = (owner: Identity, userId = "owner", vaultId = "v1"): Signer => {
	const dev = id();
	const chain = add([], genesis(owner, userId, vaultId), userId, "user", owner.sign.privateKey);
	const e = enroll(chain, userId, dev, userId, "user", owner.sign.privateKey);
	return { chain: e.chain, deviceId: e.deviceId, priv: dev.sign.privateKey };
};

// add-user signed by `by`'s device, then the new user's own first device.
const addMember = (
	chain: LogEntry[],
	by: Signer,
	uid: string,
	who: Identity,
	role: "admin" | "member" = "member",
): Signer => {
	chain = add(chain, userBody(uid, who, role), by.deviceId, "device", by.priv);
	const dev = id();
	const e = enroll(chain, uid, dev, uid, "user", who.sign.privateKey);
	return { chain: e.chain, deviceId: e.deviceId, priv: dev.sign.privateKey };
};

const genesis = (owner: Identity, userId = "owner", vaultId = "v1"): EntryBody => ({
	type: "genesis",
	vaultId,
	userId,
	userSignPub: owner.sign.publicKey.toString("base64"),
	userEncPub: owner.enc.publicKey.toString("base64"),
	role: "owner",
});

const userBody = (uid: string, who: Identity, role: "admin" | "member" = "member"): EntryBody => ({
	type: "add-user",
	userId: uid,
	userSignPub: who.sign.publicKey.toString("base64"),
	userEncPub: who.enc.publicKey.toString("base64"),
	role,
});

test("genesis + add-device + add-user replays into membership", () => {
	const owner = id();
	const dev = id();
	const bob = id();
	let chain: LogEntry[] = [];
	chain = add(chain, genesis(owner), "owner", "user", owner.sign.privateKey);
	const e1 = enroll(chain, "owner", dev, "owner", "user", owner.sign.privateKey);
	chain = e1.chain;
	const dev1 = e1.deviceId;
	chain = add(chain, userBody("bob", bob), dev1, "device", dev.sign.privateKey);

	const m = replay(chain);
	assert.equal(m.vaultId, "v1");
	assert.equal(m.members.size, 2);
	assert.equal(m.members.get("owner")!.role, "owner");
	assert.equal(m.members.get("bob")!.role, "member");
	assert.ok(deviceSignKey(m, dev1)!.equals(dev.sign.publicKey));
});

test("forged signature is skipped, not fatal", () => {
	const owner = id();
	const attacker = crypto.generateEd25519();
	const o = ownerRoot(owner);
	// add-user claiming the owner's device as signer, signed by another key.
	const mallory = id();
	const bad = makeEntry(
		heads(o.chain),
		userBody("evil", mallory, "admin"),
		o.deviceId,
		"device",
		attacker.privateKey,
	);
	const m = replay([...o.chain, bad]);
	assert.equal(m.members.size, 1, "forged entry must not take effect");
	assert.equal(m.members.has("evil"), false);
});

test("unauthorized signer (non-admin) is skipped", () => {
	const owner = id();
	const o = ownerRoot(owner);
	const member = addMember(o.chain, o, "m", id());
	const chain = add(member.chain, userBody("evil", id()), member.deviceId, "device", member.priv);
	assert.equal(replay(chain).members.has("evil"), false);
});

test("user identity keys cannot sign admin entries", () => {
	const owner = id();
	const o = ownerRoot(owner);
	const chain = add(o.chain, userBody("x", id()), "owner", "user", owner.sign.privateKey);
	assert.equal(replay(chain).members.has("x"), false);
});

test("remove-user deactivates the member and clears devices", () => {
	const o = ownerRoot(id());
	const bob = addMember(o.chain, o, "bob", id());
	assert.ok(deviceSignKey(replay(bob.chain), bob.deviceId), "active before removal");
	const chain = add(
		bob.chain,
		{ type: "remove-user", userId: "bob" },
		o.deviceId,
		"device",
		o.priv,
	);
	const m = replay(chain);
	assert.equal(m.members.get("bob")!.active, false);
	assert.equal(deviceSignKey(m, bob.deviceId), undefined);
	assert.equal(m.members.get("bob")!.devices.size, 0);
});

test("FORK: concurrent entries on the same parent reconcile deterministically", () => {
	const o = ownerRoot(id());
	// The owner makes two concurrent add-user entries on the same head (a fork).
	const parent = heads(o.chain);
	const e1 = makeEntry(parent, userBody("x", id()), o.deviceId, "device", o.priv);
	const e2 = makeEntry(parent, userBody("y", id()), o.deviceId, "device", o.priv);
	assert.deepEqual(e1.parents, e2.parents, "both fork from the same parent");

	// Two replicas receive the fork in opposite orders; both must converge.
	const replicaA = replay([...o.chain, e1, e2]);
	const replicaB = replay([...o.chain, e2, e1]);
	const keys = (m: ReturnType<typeof replay>) => [...m.members.keys()].sort();
	assert.deepEqual(keys(replicaA), keys(replicaB));
	assert.deepEqual(keys(replicaA), ["owner", "x", "y"], "both concurrent adds take effect");
});

test("FORK: concurrent removals of different members both take effect", () => {
	const o = ownerRoot(id());
	let base = add(o.chain, userBody("x", id()), o.deviceId, "device", o.priv);
	base = add(base, userBody("y", id()), o.deviceId, "device", o.priv);

	const parent = heads(base);
	const rmX = makeEntry(parent, { type: "remove-user", userId: "x" }, o.deviceId, "device", o.priv);
	const rmY = makeEntry(parent, { type: "remove-user", userId: "y" }, o.deviceId, "device", o.priv);

	const m = replay([...base, rmX, rmY]);
	assert.equal(m.members.get("x")!.active, false);
	assert.equal(m.members.get("y")!.active, false);
	// Order-independent.
	const m2 = replay([...base, rmY, rmX]);
	assert.equal(m2.members.get("x")!.active, false);
	assert.equal(m2.members.get("y")!.active, false);
});

test("tamper-evidence: mutating an ancestor orphans its descendants", () => {
	const o = ownerRoot(id());
	assert.ok(deviceSignKey(replay(o.chain), o.deviceId), "active before tampering");
	// Tamper the genesis body without re-signing. Its hash changes, so the
	// add-device's parent reference dangles and its signature no longer matches.
	const tampered = structuredClone(o.chain);
	(tampered[0]!.body as { vaultId: string }).vaultId = "evil";
	assert.notEqual(entryHash(tampered[0]!), o.chain[0]!.hash);
	const m = replay(tampered);
	assert.equal(m.members.size, 0, "tampering destroys the derived membership");
	assert.equal(deviceSignKey(m, o.deviceId), undefined);
});

test("an admin cannot overwrite an existing member (owner-lockout guard)", () => {
	const owner = id();
	const attacker = id();
	const o = ownerRoot(owner);
	const admin = addMember(o.chain, o, "admin", id(), "admin");
	// The admin signs an add-user reusing the owner's userId with attacker keys —
	// an attempt to replace the owner's identity/role on every replica.
	const chain = add(
		admin.chain,
		userBody("owner", attacker, "admin"),
		admin.deviceId,
		"device",
		admin.priv,
	);

	const m = replay(chain);
	const ownerMember = m.members.get("owner")!;
	assert.equal(ownerMember.role, "owner", "owner role is preserved");
	assert.equal(
		ownerMember.signPub,
		owner.sign.publicKey.toString("base64"),
		"owner keys are not overwritten",
	);
});

test("an admin cannot mint another owner via add-user", () => {
	const o = ownerRoot(id());
	const admin = addMember(o.chain, o, "admin", id(), "admin");
	const chain = add(
		admin.chain,
		{ ...userBody("mallory", id()), role: "owner" } as EntryBody,
		admin.deviceId,
		"device",
		admin.priv,
	);
	assert.equal(replay(chain).members.has("mallory"), false, "owner-role add-user is rejected");
});

test("an admin cannot remove the owner", () => {
	const o = ownerRoot(id());
	const admin = addMember(o.chain, o, "admin", id(), "admin");
	const chain = add(
		admin.chain,
		{ type: "remove-user", userId: "owner" },
		admin.deviceId,
		"device",
		admin.priv,
	);
	assert.equal(replay(chain).members.get("owner")!.active, true, "owner stays active");
});

test("replay pins the genesis to the expected vaultId (forged-root rejected)", () => {
	const owner = id();
	const attacker = id();
	// The real vault.
	const real = add([], genesis(owner, "owner", "v-real"), "owner", "user", owner.sign.privateKey);
	// A forged, self-signed rival genesis for a different vault, gossiped in.
	const forged = makeEntry(
		[],
		genesis(attacker, "attacker", "v-evil"),
		"attacker",
		"user",
		attacker.sign.privateKey,
	);
	const mixed = [...real, forged];
	// Pinned to the real vaultId, the forged root can never be selected regardless
	// of hash order.
	const m = replay(mixed, "v-real");
	assert.equal(m.vaultId, "v-real");
	assert.equal(m.members.has("attacker"), false);
});

test("add-device alone does not activate a device: the key holder must prove it", () => {
	const owner = id();
	const ownerDev = id();
	const member = id();
	const memberDev = id();
	const laptop = id(); // the owner's second device, whose public key is visible
	let chain: LogEntry[] = [];
	chain = add(chain, genesis(owner), "owner", "user", owner.sign.privateKey);
	const o = enroll(chain, "owner", ownerDev, "owner", "user", owner.sign.privateKey);
	chain = add(o.chain, userBody("m", member), o.deviceId, "device", ownerDev.sign.privateKey);
	const mm = enroll(chain, "m", memberDev, "m", "user", member.sign.privateKey);
	chain = mm.chain;
	const laptopId = deviceIdOf(laptop.sign.publicKey.toString("base64"));
	const addBody = (userId: string): EntryBody => ({
		type: "add-device",
		userId,
		deviceId: laptopId,
		deviceSignPub: laptop.sign.publicKey.toString("base64"),
		deviceEncPub: member.enc.publicKey.toString("base64"),
	});
	// The member claims the laptop's key for themselves, and even signs a
	// "proof" with their own device key; neither activates it.
	chain = add(chain, addBody("m"), mm.deviceId, "device", memberDev.sign.privateKey);
	chain = add(
		chain,
		{ type: "prove-device", userId: "m", deviceId: laptopId },
		laptopId,
		"device",
		memberDev.sign.privateKey,
	);
	let m = replay(chain);
	assert.equal(deviceSignKey(m, laptopId), undefined);
	assert.equal(m.deviceOwners.get(laptopId), undefined);
	// The owner's genuine enrollment, proven by the laptop, wins regardless of order.
	const genuine = enroll(chain, "owner", laptop, o.deviceId, "device", ownerDev.sign.privateKey);
	m = replay(genuine.chain);
	assert.ok(deviceSignKey(m, laptopId)!.equals(laptop.sign.publicKey));
	assert.equal(m.deviceOwners.get(laptopId), "owner");
	assert.equal(m.members.get("m")!.devices.has(laptopId), false);
});

test("an owner device may enroll a device for another member (recovery); others may not", () => {
	const owner = ownerRoot(id());
	const bobId = id();
	const bob = addMember(owner.chain, owner, "bob", bobId);
	const carol = addMember(bob.chain, owner, "carol", id(), "admin");

	// Owner re-enrolls a fresh device for bob.
	const rec = enroll(carol.chain, "bob", id(), owner.deviceId, "device", owner.priv);
	const m = replay(rec.chain, "v1");
	assert.ok(m.members.get("bob")!.devices.has(rec.deviceId), "owner-signed enrollment applies");

	// An admin (non-owner) device, and a plain member device, cannot.
	for (const signer of [carol, bob]) {
		const target = signer === bob ? "carol" : "bob";
		const bad = enroll(rec.chain, target, id(), signer.deviceId, "device", signer.priv);
		const mm = replay(bad.chain, "v1");
		assert.equal(mm.members.get(target)!.devices.has(bad.deviceId), false);
	}

	// Bob's user key still cannot enroll past his first device (a removed device
	// holding it could otherwise re-enroll itself).
	const self = enroll(rec.chain, "bob", id(), "bob", "user", bobId.sign.privateKey);
	assert.equal(replay(self.chain, "v1").members.get("bob")!.devices.has(self.deviceId), false);
});

test("add-device devicePqPub/createdAtMs and set-device-pq replay, rotation, fork, and rejections", () => {
	const pqKey = (fill: number) => Buffer.alloc(XWING_PUB_BYTES, fill).toString("base64");
	const owner = id();
	const dev1 = id();
	const dev2 = id();
	const bob = id();
	const bobDev = id();
	const dev1Id = deviceIdOf(dev1.sign.publicKey.toString("base64"));
	const dev2Id = deviceIdOf(dev2.sign.publicKey.toString("base64"));
	const bobDevId = deviceIdOf(bobDev.sign.publicKey.toString("base64"));

	let chain: LogEntry[] = [];
	chain = add(chain, genesis(owner, "owner", "v1"), "owner", "user", owner.sign.privateKey);
	chain = add(
		chain,
		{
			type: "add-device",
			userId: "owner",
			deviceId: dev1Id,
			deviceSignPub: dev1.sign.publicKey.toString("base64"),
			deviceEncPub: dev1.enc.publicKey.toString("base64"),
			devicePqPub: pqKey(1),
			createdAtMs: 1_700_000_000_000,
		},
		"owner",
		"user",
		owner.sign.privateKey,
	);
	chain = add(
		chain,
		{ type: "prove-device", userId: "owner", deviceId: dev1Id },
		dev1Id,
		"device",
		dev1.sign.privateKey,
	);
	// dev2 enrolled without pqPub (Stage A), initially pending
	chain = add(
		chain,
		{
			type: "add-device",
			userId: "owner",
			deviceId: dev2Id,
			deviceSignPub: dev2.sign.publicKey.toString("base64"),
			deviceEncPub: dev2.enc.publicKey.toString("base64"),
			createdAtMs: 1_700_000_005_000,
		},
		dev1Id,
		"device",
		dev1.sign.privateKey,
	);

	// Pending device cannot publish set-device-pq before prove-device
	const pendingSet = makeEntry(
		heads(chain),
		{ type: "set-device-pq", userId: "owner", deviceId: dev2Id, devicePqPub: pqKey(2) },
		dev2Id,
		"device",
		dev2.sign.privateKey,
	);
	assert.deepEqual(admissible([pendingSet], chain, "v1"), []);
	assert.equal(
		replay([...chain, pendingSet], "v1")
			.members.get("owner")!
			.pendingDevices.get(dev2Id)!.pqPub,
		undefined,
	);

	// Prove dev2 and add bob + bobDev
	chain = add(
		chain,
		{ type: "prove-device", userId: "owner", deviceId: dev2Id },
		dev2Id,
		"device",
		dev2.sign.privateKey,
	);
	chain = add(chain, userBody("bob", bob, "member"), dev1Id, "device", dev1.sign.privateKey);
	chain = add(
		chain,
		{
			type: "add-device",
			userId: "bob",
			deviceId: bobDevId,
			deviceSignPub: bobDev.sign.publicKey.toString("base64"),
			deviceEncPub: bobDev.enc.publicKey.toString("base64"),
		},
		"bob",
		"user",
		bob.sign.privateKey,
	);
	chain = add(
		chain,
		{ type: "prove-device", userId: "bob", deviceId: bobDevId },
		bobDevId,
		"device",
		bobDev.sign.privateKey,
	);

	// Rejection cases: user signer, sibling device, owner for another user, wrong userId,
	// wrong pqPub byte lengths, non-canonical base64, forged sig, bad add-device pqPub
	const badPqDev = id();
	const badPqDevId = deviceIdOf(badPqDev.sign.publicKey.toString("base64"));
	const rejected: LogEntry[] = [
		makeEntry(
			heads(chain),
			{ type: "set-device-pq", userId: "owner", deviceId: dev2Id, devicePqPub: pqKey(2) },
			"owner",
			"user",
			owner.sign.privateKey,
		),
		makeEntry(
			heads(chain),
			{ type: "set-device-pq", userId: "owner", deviceId: dev2Id, devicePqPub: pqKey(2) },
			dev1Id,
			"device",
			dev1.sign.privateKey,
		),
		makeEntry(
			heads(chain),
			{ type: "set-device-pq", userId: "bob", deviceId: bobDevId, devicePqPub: pqKey(2) },
			dev1Id,
			"device",
			dev1.sign.privateKey,
		),
		makeEntry(
			heads(chain),
			{ type: "set-device-pq", userId: "bob", deviceId: dev2Id, devicePqPub: pqKey(2) },
			dev2Id,
			"device",
			dev2.sign.privateKey,
		),
		makeEntry(
			heads(chain),
			{
				type: "set-device-pq",
				userId: "owner",
				deviceId: dev2Id,
				devicePqPub: Buffer.alloc(32, 2).toString("base64"),
			},
			dev2Id,
			"device",
			dev2.sign.privateKey,
		),
		makeEntry(
			heads(chain),
			{
				type: "set-device-pq",
				userId: "owner",
				deviceId: dev2Id,
				devicePqPub: Buffer.alloc(1215, 2).toString("base64"),
			},
			dev2Id,
			"device",
			dev2.sign.privateKey,
		),
		makeEntry(
			heads(chain),
			{
				type: "set-device-pq",
				userId: "owner",
				deviceId: dev2Id,
				devicePqPub: Buffer.alloc(1217, 2).toString("base64"),
			},
			dev2Id,
			"device",
			dev2.sign.privateKey,
		),
		makeEntry(
			heads(chain),
			{ type: "set-device-pq", userId: "owner", deviceId: dev2Id, devicePqPub: `${pqKey(2)}\n` },
			dev2Id,
			"device",
			dev2.sign.privateKey,
		),
		makeEntry(
			heads(chain),
			{ type: "set-device-pq", userId: "owner", deviceId: dev2Id, devicePqPub: pqKey(2) },
			dev2Id,
			"device",
			dev1.sign.privateKey,
		),
		makeEntry(
			heads(chain),
			{
				type: "add-device",
				userId: "owner",
				deviceId: badPqDevId,
				deviceSignPub: badPqDev.sign.publicKey.toString("base64"),
				deviceEncPub: badPqDev.enc.publicKey.toString("base64"),
				devicePqPub: Buffer.alloc(64, 9).toString("base64"),
			},
			dev1Id,
			"device",
			dev1.sign.privateKey,
		),
	];
	for (const bad of rejected) {
		assert.deepEqual(admissible([bad], chain, "v1"), [], "bad entry must not be admissible");
		assert.equal(replay([...chain, bad], "v1").appliedHashes.has(entryHash(bad)), false);
	}

	// Valid self-signed set-device-pq applies and is admissible, and later rotation overrides it
	const set1 = makeEntry(
		heads(chain),
		{ type: "set-device-pq", userId: "owner", deviceId: dev2Id, devicePqPub: pqKey(2) },
		dev2Id,
		"device",
		dev2.sign.privateKey,
	);
	assert.deepEqual(admissible([set1], chain, "v1"), [set1]);
	chain = [...chain, set1];
	chain = add(
		chain,
		{ type: "set-device-pq", userId: "owner", deviceId: dev2Id, devicePqPub: pqKey(3) },
		dev2Id,
		"device",
		dev2.sign.privateKey,
	);
	const m = replay(chain, "v1");
	assert.equal(m.members.get("owner")!.devices.get(dev1Id)!.pqPub, pqKey(1));
	assert.equal(m.members.get("owner")!.devices.get(dev1Id)!.createdAtMs, 1_700_000_000_000);
	assert.equal(m.members.get("owner")!.devices.get(dev2Id)!.pqPub, pqKey(3));
	assert.equal(m.members.get("owner")!.devices.get(dev2Id)!.createdAtMs, 1_700_000_005_000);

	// Concurrent set-device-pq fork reconciles identically in either arrival order
	const forkParents = heads(chain);
	const forkA = makeEntry(
		forkParents,
		{ type: "set-device-pq", userId: "owner", deviceId: dev2Id, devicePqPub: pqKey(4) },
		dev2Id,
		"device",
		dev2.sign.privateKey,
	);
	const forkB = makeEntry(
		forkParents,
		{ type: "set-device-pq", userId: "owner", deviceId: dev2Id, devicePqPub: pqKey(5) },
		dev2Id,
		"device",
		dev2.sign.privateKey,
	);
	assert.equal(
		replay([...chain, forkA, forkB], "v1")
			.members.get("owner")!
			.devices.get(dev2Id)!.pqPub,
		replay([...chain, forkB, forkA], "v1")
			.members.get("owner")!
			.devices.get(dev2Id)!.pqPub,
	);

	// Removed device cannot publish set-device-pq
	chain = add(
		chain,
		{ type: "remove-device", userId: "owner", deviceId: dev2Id },
		dev1Id,
		"device",
		dev1.sign.privateKey,
	);
	const afterRemove = makeEntry(
		heads(chain),
		{ type: "set-device-pq", userId: "owner", deviceId: dev2Id, devicePqPub: pqKey(6) },
		dev2Id,
		"device",
		dev2.sign.privateKey,
	);
	assert.deepEqual(admissible([afterRemove], chain, "v1"), []);

	// Malformed shapes rejected by wellFormedEntry
	const badShapes: unknown[] = [
		{
			parents: [],
			body: {
				type: "add-device",
				userId: "u",
				deviceId: "d",
				deviceSignPub: "s",
				deviceEncPub: "e",
				devicePqPub: 42,
			},
			signerId: "u",
			signerKind: "user",
			sig: "x",
		},
		{
			parents: [],
			body: {
				type: "add-device",
				userId: "u",
				deviceId: "d",
				deviceSignPub: "s",
				deviceEncPub: "e",
				createdAtMs: -5,
			},
			signerId: "u",
			signerKind: "user",
			sig: "x",
		},
		{
			parents: [],
			body: {
				type: "add-device",
				userId: "u",
				deviceId: "d",
				deviceSignPub: "s",
				deviceEncPub: "e",
				createdAtMs: 1.5,
			},
			signerId: "u",
			signerKind: "user",
			sig: "x",
		},
		{
			parents: [],
			body: {
				type: "add-device",
				userId: "u",
				deviceId: "d",
				deviceSignPub: "s",
				deviceEncPub: "e",
				createdAtMs: Number.MAX_SAFE_INTEGER + 1,
			},
			signerId: "u",
			signerKind: "user",
			sig: "x",
		},
		{
			parents: [],
			body: { type: "set-device-pq", userId: "u", deviceId: "d" },
			signerId: "d",
			signerKind: "device",
			sig: "x",
		},
	];
	for (const s of badShapes) assert.equal(wellFormedEntry(s), false);
	// Boundary createdAtMs values (0 and MAX_SAFE_INTEGER) are well-formed
	for (const ts of [0, Number.MAX_SAFE_INTEGER]) {
		assert.equal(
			wellFormedEntry({
				parents: [],
				body: {
					type: "add-device",
					userId: "u",
					deviceId: "d",
					deviceSignPub: "s",
					deviceEncPub: "e",
					createdAtMs: ts,
				},
				signerId: "u",
				signerKind: "user",
				sig: "x",
			}),
			true,
		);
	}
});

test("forward-compat: unknown future entry signed by active device is admitted and does not break descendants", () => {
	const o = ownerRoot(id());
	const future = makeEntry(
		heads(o.chain),
		{ type: "future-pq-entry", deviceId: o.deviceId } as unknown as EntryBody,
		o.deviceId,
		"device",
		o.priv,
	);
	const bob = makeEntry([future.hash], userBody("bob", id()), o.deviceId, "device", o.priv);
	const admitted = admissible([future, bob], o.chain, "v1");
	assert.deepEqual(
		admitted.map(entryHash),
		[future.hash, bob.hash],
		"both signed future entry and descendant are admitted",
	);
	const m = replay([...o.chain, future, bob], "v1");
	assert.equal(m.appliedHashes.has(future.hash), false);
	assert.equal(m.appliedHashes.has(bob.hash), true);
	assert.equal(m.members.get("bob")!.active, true);
});

// ---------------------------------------------------------------------------
// Causal revocation. A removed device can sign a new entry whose parents predate
// its removal and retry (here: a nonce field) until the entry's hash sorts ahead
// of the removal. Replay must reject it anyway: once a removal of X applies, X's
// entries count only if they are ancestors of that removal.

const pqKey = (fill: number) => Buffer.alloc(XWING_PUB_BYTES, fill).toString("base64");

const grindBefore = (
	parents: string[],
	body: EntryBody,
	signerId: string,
	signerKind: "user" | "device",
	priv: Buffer,
	before: string,
): LogEntry => {
	for (let n = 0; n < 10_000; n++) {
		const e = makeEntry(
			parents,
			{ ...body, n } as unknown as EntryBody,
			signerId,
			signerKind,
			priv,
		);
		if (e.hash < before) return e;
	}
	throw new Error("grind failed");
};

const shuffled = <T>(xs: T[]): T[] => {
	const a = [...xs];
	for (let i = a.length - 1; i > 0; i--) {
		const j = Math.floor(Math.random() * (i + 1));
		[a[i], a[j]] = [a[j]!, a[i]!];
	}
	return a;
};

const revocationFixture = (aliceRole: "admin" | "member" = "admin") => {
	const o = ownerRoot(id());
	const alice = addMember(o.chain, o, "alice", id(), aliceRole);
	const bob = addMember(alice.chain, o, "bob", id(), "admin");
	const base = bob.chain;
	const removal = makeEntry(
		heads(base),
		{ type: "remove-device", userId: "alice", deviceId: alice.deviceId },
		o.deviceId,
		"device",
		o.priv,
	);
	return { o, alice, bob, base, removal };
};

test("revocation: a removed admin device cannot mint an admin by sorting ahead of its removal", () => {
	const { alice, base, removal } = revocationFixture();
	const mallory = id();
	const mint = grindBefore(
		heads(base),
		userBody("mallory", mallory, "admin"),
		alice.deviceId,
		"device",
		alice.priv,
		removal.hash,
	);
	assert.ok(mint.hash < removal.hash, "the forged entry sorts ahead of the removal");
	const mDev = id();
	const boot = enroll(
		[...base, removal, mint],
		"mallory",
		mDev,
		"mallory",
		"user",
		mallory.sign.privateKey,
	);
	const all = boot.chain;
	for (const entries of [all, [...all].reverse(), shuffled(all)]) {
		const m = replay(entries, "v1");
		assert.equal(m.appliedHashes.has(removal.hash), true);
		assert.equal(m.appliedHashes.has(mint.hash), false, "the concurrent add-user is rejected");
		assert.equal(m.members.get("mallory")?.active ?? false, false, "no new admin account");
		assert.equal(deviceSignKey(m, boot.deviceId), undefined);
	}
	const fresh = all.slice(base.length);
	assert.deepEqual(admissible(fresh, base, "v1").map(entryHash), [removal.hash]);
});

{
	type Case = {
		name: string;
		build: (f: ReturnType<typeof revocationFixture>) => {
			body: EntryBody;
			signerId: string;
			priv: Buffer;
			extraBase?: LogEntry[];
			check: (m: ReturnType<typeof replay>) => void;
		};
	};
	const cases: Case[] = [
		{
			name: "set-device-pq",
			build: ({ alice }) => ({
				body: {
					type: "set-device-pq",
					userId: "alice",
					deviceId: alice.deviceId,
					devicePqPub: pqKey(7),
				},
				signerId: alice.deviceId,
				priv: alice.priv,
				check: () => {},
			}),
		},
		{
			name: "add-device (sibling enrollment)",
			build: ({ alice }) => {
				const n = id();
				const nId = deviceIdOf(n.sign.publicKey.toString("base64"));
				return {
					body: {
						type: "add-device",
						userId: "alice",
						deviceId: nId,
						deviceSignPub: n.sign.publicKey.toString("base64"),
						deviceEncPub: n.enc.publicKey.toString("base64"),
					},
					signerId: alice.deviceId,
					priv: alice.priv,
					check: (m) => {
						assert.equal(m.members.get("alice")!.devices.has(nId), false);
						assert.equal(m.members.get("alice")!.pendingDevices.has(nId), false);
					},
				};
			},
		},
		{
			name: "add-user (member)",
			build: ({ alice }) => ({
				body: userBody("eve", id(), "member"),
				signerId: alice.deviceId,
				priv: alice.priv,
				check: (m) => assert.equal(m.members.has("eve"), false),
			}),
		},
		{
			name: "remove-user (of an honest admin)",
			build: ({ alice }) => ({
				body: { type: "remove-user", userId: "bob" },
				signerId: alice.deviceId,
				priv: alice.priv,
				check: (m) => assert.equal(m.members.get("bob")!.active, true),
			}),
		},
		{
			name: "remove-device (of an honest admin's device)",
			build: ({ alice, bob }) => ({
				body: { type: "remove-device", userId: "bob", deviceId: bob.deviceId },
				signerId: alice.deviceId,
				priv: alice.priv,
				check: (m) => assert.ok(deviceSignKey(m, bob.deviceId)),
			}),
		},
	];
	for (const c of cases)
		test(`revocation: a removed device's concurrent ${c.name} is rejected`, () => {
			const f = revocationFixture();
			const spec = c.build(f);
			const e = grindBefore(
				heads(f.base),
				spec.body,
				spec.signerId,
				"device",
				spec.priv,
				f.removal.hash,
			);
			const all = [...f.base, f.removal, e];
			for (const entries of [all, [...all].reverse(), shuffled(all)]) {
				const m = replay(entries, "v1");
				assert.equal(m.appliedHashes.has(f.removal.hash), true, c.name);
				assert.equal(m.appliedHashes.has(e.hash), false, `${c.name}: concurrent entry rejected`);
				spec.check(m);
			}
			assert.deepEqual(
				admissible([f.removal, e], f.base, "v1").map(entryHash),
				[f.removal.hash],
				c.name,
			);
		});
}

test("revocation: a removed pending device cannot prove itself ahead of its removal", () => {
	const o = ownerRoot(id());
	const w = id();
	const wId = deviceIdOf(w.sign.publicKey.toString("base64"));
	const base = add(
		o.chain,
		{
			type: "add-device",
			userId: "owner",
			deviceId: wId,
			deviceSignPub: w.sign.publicKey.toString("base64"),
			deviceEncPub: w.enc.publicKey.toString("base64"),
		},
		o.deviceId,
		"device",
		o.priv,
	);
	const removal = makeEntry(
		heads(base),
		{ type: "remove-device", userId: "owner", deviceId: wId },
		o.deviceId,
		"device",
		o.priv,
	);
	const prove = grindBefore(
		heads(base),
		{ type: "prove-device", userId: "owner", deviceId: wId },
		wId,
		"device",
		w.sign.privateKey,
		removal.hash,
	);
	const m = replay([...base, removal, prove], "v1");
	assert.equal(m.appliedHashes.has(prove.hash), false);
	assert.equal(m.deviceKeys.has(wId), false, "the key never became a proven device key");
});

test("revocation: a removed device's entries before its removal still count", () => {
	const { o, alice, base } = revocationFixture();
	// alice adds carol, then the owner removes alice ON TOP of that entry.
	const withCarol = add(base, userBody("carol", id()), alice.deviceId, "device", alice.priv);
	const carolAdd = withCarol[withCarol.length - 1]!;
	const all = add(
		withCarol,
		{ type: "remove-device", userId: "alice", deviceId: alice.deviceId },
		o.deviceId,
		"device",
		o.priv,
	);
	for (const entries of [all, [...all].reverse(), shuffled(all)]) {
		const m = replay(entries, "v1");
		assert.equal(m.appliedHashes.has(carolAdd.hash), true);
		assert.equal(m.members.get("carol")!.active, true);
		assert.equal(deviceSignKey(m, alice.deviceId), undefined);
	}
});

test("admission keeps a rejected parent that a valid descendant needs (set-device-pq vs concurrent removal)", () => {
	const { alice, bob, base, removal } = revocationFixture();
	// alice publishes a PQ key concurrently with her removal; bob sees the PQ entry
	// (not the removal) and adds carol on top of it.
	let pq: LogEntry;
	for (let n = 1; ; n++) {
		pq = makeEntry(
			heads(base),
			{ type: "set-device-pq", userId: "alice", deviceId: alice.deviceId, devicePqPub: pqKey(n) },
			alice.deviceId,
			"device",
			alice.priv,
		);
		if (pq.hash > removal.hash) break; // the order where today's replay drops it
	}
	const carol = makeEntry([pq.hash], userBody("carol", id()), bob.deviceId, "device", bob.priv);
	const existing = [...base, removal];
	const admitted = admissible([pq, carol], existing, "v1");
	assert.deepEqual(admitted.map(entryHash), [pq.hash, carol.hash], "parent kept with its child");
	const m = replay([...existing, ...admitted], "v1");
	assert.equal(m.appliedHashes.has(pq.hash), false, "kept, but it does nothing on its own");
	assert.equal(m.members.get("carol")!.active, true, "carol survives the next replay");
	assert.equal(m.members.get("alice")!.devices.has(alice.deviceId), false);
});

test("admission retains a parent only if signed by a known key, from the same root, within the caps", () => {
	const { alice, bob, base, removal } = revocationFixture();
	const existing = [...base, removal];
	const child = (parents: string[]) =>
		makeEntry(
			parents,
			userBody(`u${parents.length}-${parents[0]!.slice(0, 6)}`, id()),
			bob.deviceId,
			"device",
			bob.priv,
		);
	const pqBy = (parents: string[], n: number, signer = alice) =>
		makeEntry(
			parents,
			{ type: "set-device-pq", userId: "alice", deviceId: signer.deviceId, devicePqPub: pqKey(n) },
			signer.deviceId,
			"device",
			signer.priv,
		);

	// An unknown key: neither the parent nor its child is stored.
	const s = id();
	const junk = pqBy(heads(base), 1, {
		chain: [],
		deviceId: deviceIdOf(s.sign.publicKey.toString("base64")),
		priv: s.sign.privateKey,
	});
	assert.deepEqual(admissible([junk, child([junk.hash])], existing, "v1"), []);

	// A parent rooted in another vault's genesis is never retained.
	const rival = makeEntry(
		[],
		genesis(id(), "owner", "other"),
		"owner",
		"user",
		id().sign.privateKey,
	);
	assert.deepEqual(admissible([rival, child([rival.hash, ...heads(base)])], existing, "v1"), []);

	// Oversized entries are not retained.
	const big = makeEntry(
		heads(base),
		{
			type: "set-device-pq",
			userId: "alice",
			deviceId: alice.deviceId,
			devicePqPub: pqKey(3),
			pad: "x".repeat(MAX_RETAINED_ENTRY_BYTES),
		} as EntryBody,
		alice.deviceId,
		"device",
		alice.priv,
	);
	assert.deepEqual(admissible([big, child([big.hash])], existing, "v1"), []);

	// Depth: a chain of MAX_RETAINED_DEPTH rejected entries is kept; one more is not.
	const chainOf = (len: number) => {
		const out: LogEntry[] = [];
		let parents = heads(base);
		for (let i = 0; i < len; i++) {
			const e = pqBy(parents, 10 + i);
			out.push(e);
			parents = [e.hash];
		}
		return out;
	};
	const deepOk = chainOf(MAX_RETAINED_DEPTH);
	const okChild = child([deepOk[deepOk.length - 1]!.hash]);
	assert.equal(admissible([...deepOk, okChild], existing, "v1").length, MAX_RETAINED_DEPTH + 1);
	const tooDeep = chainOf(MAX_RETAINED_DEPTH + 1);
	assert.deepEqual(
		admissible([...tooDeep, child([tooDeep[tooDeep.length - 1]!.hash])], existing, "v1"),
		[],
	);

	// Count: at most MAX_RETAINED_ANCESTORS rejected parents per admission.
	const wide = Array.from({ length: MAX_RETAINED_ANCESTORS + 1 }, (_, i) =>
		pqBy(heads(base), 100 + i),
	);
	assert.deepEqual(admissible([...wide, child(wide.map((e) => e.hash))], existing, "v1"), []);
	const fits = wide.slice(0, MAX_RETAINED_ANCESTORS);
	assert.equal(
		admissible([...fits, child(fits.map((e) => e.hash))], existing, "v1").length,
		MAX_RETAINED_ANCESTORS + 1,
	);
});

test("frozen auth.json vectors replay to the reference membership", () => {
	const v = JSON.parse(
		readFileSync(new URL("../../protocol/vectors/auth.json", import.meta.url), "utf8"),
	) as {
		vaultId: string;
		entries: LogEntry[];
		linearized: string[];
		membership: unknown;
		membershipShuffled: unknown;
	};
	const summary = (m: ReturnType<typeof replay>) => ({
		vaultId: m.vaultId,
		members: [...m.members.values()].map((mem) => ({
			userId: mem.userId,
			role: mem.role,
			active: mem.active,
			devices: [...mem.devices.keys()],
			pending: [...mem.pendingDevices.keys()],
			hasEverHadDevice: mem.hasEverHadDevice,
			addedByDeviceId: mem.addedByDeviceId ?? null,
		})),
		deviceKeys: [...m.deviceKeys.keys()].sort(),
		deviceOwners: [...m.deviceOwners.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)),
		applied: [...m.appliedHashes].sort(),
	});
	assert.deepEqual(summary(replay(v.entries, v.vaultId)), v.membership);
	assert.deepEqual(summary(replay([...v.entries].reverse(), v.vaultId)), v.membershipShuffled);
	for (let i = 0; i < 10; i++)
		assert.deepEqual(summary(replay(shuffled(v.entries), v.vaultId)), v.membership);
});
