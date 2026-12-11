// Signed membership log (spec §5, §9, §10.2; plan §4).
//
// Identity model: user-with-device-subkeys. A user identity (Ed25519) signs
// subordinate device subkeys; the log lists people, each carrying a device set.
//
// Structure: a **signed Merkle DAG**, not a single linear chain. Each entry
// references the heads it observed as `parents` (by content hash) and is signed
// over its content + parents — but NOT over any global index. This makes entries
// position-independent so concurrent membership edits (forks) reconcile
// deterministically instead of becoming an unresolvable conflict:
//
//   - tamper-evidence: an entry's hash covers its body + parents, so editing any
//     ancestor orphans its descendants (they reference a hash that no longer
//     exists) — exactly the Merkle property the linear chain gave.
//   - deterministic merge: every replica linearizes the DAG identically via a
//     hash-ordered topological sort, so all replicas derive the same membership.
//   - causal authority: entries are folded in that canonical order and each is
//     judged against the state of the entries before it; an entry whose signer
//     was not authorized at that point is skipped (not fatal — a bad entry in a
//     merged branch must not poison the rest of the log).
//
// Concurrent removals of *different* members therefore both take effect (they are
// independently authorized against their causal past), matching spec §10.2.

import { sha256, verify, sign } from "./crypto.ts";
import { wellFormedEntry } from "./wire.ts";

export { wellFormedEntry };

export type Role = "owner" | "admin" | "member";

// Genesis: establishes the vault creator (a user) and roots the DAG.
export type GenesisEntry = {
	type: "genesis";
	vaultId: string;
	userId: string;
	userSignPub: string; // base64 Ed25519 user identity public key
	userEncPub: string; // base64 X25519 user public key
	role: "owner";
};

export type AddUserEntry = {
	type: "add-user";
	userId: string;
	userSignPub: string;
	userEncPub: string;
	role: Role;
};

export const XWING_PUB_BYTES = 1216;

export const isValidPqPub = (b64: string): boolean => {
	const raw = Buffer.from(b64, "base64");
	return raw.length === XWING_PUB_BYTES && raw.toString("base64") === b64;
};

export type AddDeviceEntry = {
	type: "add-device";
	userId: string;
	deviceId: string;
	deviceSignPub: string; // base64 Ed25519 device public key
	deviceEncPub: string; // base64 X25519 device public key
	devicePqPub?: string; // base64 X-Wing (1216 B) device public key
	createdAtMs?: number; // wall-clock ms when enrolled (for pending TTL)
};

export type SetDevicePqEntry = {
	type: "set-device-pq";
	userId: string;
	deviceId: string;
	devicePqPub: string; // base64 X-Wing (1216 B) device public key
};

// Proof of possession: signed by the device's OWN key (signerId === deviceId),
// naming the user it belongs to. add-device only proposes a key (anyone can copy
// a public key); the device becomes active once it proves it holds the private
// half for that user. Without this, a member could register another user's
// device key under themselves first in DAG order and hijack it.
export type ProveDeviceEntry = { type: "prove-device"; userId: string; deviceId: string };

export type RemoveDeviceEntry = { type: "remove-device"; userId: string; deviceId: string };
export type RemoveUserEntry = { type: "remove-user"; userId: string };

export type EntryBody =
	| GenesisEntry
	| AddUserEntry
	| AddDeviceEntry
	| SetDevicePqEntry
	| ProveDeviceEntry
	| RemoveDeviceEntry
	| RemoveUserEntry;

// A signed DAG node. `parents` are the hashes of the heads observed at creation
// (sorted); `hash` is derived (cached for storage/transport keying).
export type LogEntry = {
	parents: string[];
	body: EntryBody;
	signerId: string;
	signerKind: "user" | "device";
	sig: string; // base64 Ed25519 over canonicalBytes
	hash: string; // hex sha256 of canonicalBytes (NOT part of the signed bytes)
};

// The bytes that are signed and hashed. Parents are sorted so the encoding is
// canonical regardless of insertion order.
export const canonicalBytes = (
	parents: string[],
	body: EntryBody,
	signerId: string,
	signerKind: "user" | "device",
): Buffer =>
	Buffer.from(JSON.stringify({ parents: [...parents].sort(), body, signerId, signerKind }), "utf8");

export const entryHash = (
	e: Pick<LogEntry, "parents" | "body" | "signerId" | "signerKind">,
): string => sha256(canonicalBytes(e.parents, e.body, e.signerId, e.signerKind)).toString("hex");

// Build a signed entry referencing the given parent heads.
export const makeEntry = (
	parents: string[],
	body: EntryBody,
	signerId: string,
	signerKind: "user" | "device",
	signerPriv: Buffer,
): LogEntry => {
	const p = [...parents].sort();
	const bytes = canonicalBytes(p, body, signerId, signerKind);
	return {
		parents: p,
		body,
		signerId,
		signerKind,
		sig: sign(bytes, signerPriv).toString("base64"),
		hash: sha256(bytes).toString("hex"),
	};
};

// The current heads: entries not referenced as a parent by any other entry.
// New entries reference all heads, which heals a fork at the next write.
export const heads = (all: LogEntry[]): string[] => {
	const entries = all.filter(wellFormedEntry);
	const referenced = new Set<string>();
	for (const e of entries) for (const p of e.parents) referenced.add(p);
	return entries
		.map(entryHash)
		.filter((h) => !referenced.has(h))
		.sort();
};

// Deterministic topological sort: among entries whose parents are all already
// placed, emit the one with the smallest hash. An entry whose parent isn't in
// this set (not yet synced) is skipped this pass and simply omitted from the
// result; it linearizes on a later call once its ancestors have arrived.
export const linearize = (entries: LogEntry[]): LogEntry[] => {
	const byHash = new Map<string, LogEntry>();
	for (const e of entries) if (wellFormedEntry(e)) byHash.set(entryHash(e), e);

	const placed = new Set<string>();
	const order: LogEntry[] = [];
	// Repeatedly pick the smallest-hash entry whose parents are all placed.
	// (n is tiny for membership logs, so the simple O(n^2) scan is fine.)
	for (;;) {
		let pick: { hash: string; entry: LogEntry } | undefined;
		for (const [h, e] of byHash) {
			if (placed.has(h)) continue;
			if (!e.parents.every((p) => placed.has(p))) continue; // parent missing/unplaced
			if (!pick || h < pick.hash) pick = { hash: h, entry: e };
		}
		if (!pick) break;
		placed.add(pick.hash);
		order.push(pick.entry);
	}
	return order;
};

// A device's id: the first 16 hex chars of sha256(signing public key).
export const deviceIdOf = (signPubB64: string): string =>
	sha256(Buffer.from(signPubB64, "base64")).toString("hex").slice(0, 16);

// Derived membership.
export type Device = {
	deviceId: string;
	signPub: string;
	encPub: string;
	pqPub?: string;
	createdAtMs?: number;
	// A device key delegates enrollment authority only to descendants it signed.
	// Removing it revokes a *concurrent* delegation too (see remove-device), so a
	// racing/replayed enrollment cannot turn a removed device into a fresh
	// replacement identity.
	enrolledByDeviceId?: string;
	// Hash of the add-device entry that created this device. Used by remove-device
	// to tell a legitimate prior enrollment (causally before the removal) from a
	// concurrent one the removed device raced in.
	enrolledAtHash: string;
};
export type Member = {
	userId: string;
	signPub: string;
	encPub: string;
	role: Role;
	active: boolean;
	// Active (proven) devices.
	devices: Map<string, Device>;
	// Added but not yet proven (see ProveDeviceEntry). Not active: they can't
	// sign or authorize anything. Rotations still seal to them, since only the
	// member's own device (or first-device bootstrap) can add one.
	pendingDevices: Map<string, Device>;
	// A user identity is shared with every enrolled device, so it cannot be the
	// continuing authority to add devices: a removed device retains it.  It may
	// bootstrap exactly the user's first device; every later enrollment must be
	// signed by an already-active device subkey, which is individually revocable.
	hasEverHadDevice: boolean;
	// Device that signed the add-user entry that (last) admitted this member, if
	// it was device-signed. Lets a joiner derive the SAS from the admin that
	// actually added them.
	addedByDeviceId?: string;
};
export type Membership = {
	vaultId: string;
	members: Map<string, Member>;
	// Every device signing key ever validly added (by deviceId), retained even
	// after the device/user is removed. Used to verify the signature on rotation
	// records that may have been authored before the signer was removed — a
	// forgery by a non-key-holder (e.g. the relay) is still rejected, while a
	// historically-valid rotation remains decryptable.
	deviceKeys: Map<string, Buffer>;
	// deviceId -> owning userId for every device ever added, retained after
	// removal. Lets a recovery-escrow grant signed by a since-removed device still
	// be attributed to its author (protocol.grantVerifiable) — escrow must survive
	// the removal of the very device that lost access.
	deviceOwners: Map<string, string>;
	// Hashes of the entries replay actually applied (validly signed and
	// authorized). Anything else in the stored log has no effect, so callers
	// reasoning about "what happened" (e.g. the catch-up rule) must use this.
	appliedHashes: Set<string>;
};

const isAdmin = (m: Member | undefined): boolean =>
	!!m && m.active && (m.role === "owner" || m.role === "admin");

// Resolve an *active* device to its owning member.  In contrast to deviceKeys,
// this deliberately excludes removed devices; use deviceKeys only where a
// historical signature still needs to be checked.
export const activeDeviceMember = (state: Membership, deviceId: string): Member | undefined => {
	for (const m of state.members.values()) {
		if (m.active && m.devices.has(deviceId)) return m;
	}
	return undefined;
};

// Resolve the public key that must have signed an entry, enforcing authority
// against the membership state accumulated so far. Throws if unauthorized; the
// caller catches and skips the entry.
const resolveSigner = (state: Membership, e: LogEntry): string => {
	const b = e.body;
	switch (b.type) {
		case "genesis":
			if (e.signerKind !== "user" || e.signerId !== b.userId)
				throw new Error("genesis must be self-signed by creator");
			return b.userSignPub;
		case "add-user": {
			// Only an active admin *device* may: user identity keys are copied to
			// every device in Token B, so a removed device still holds them.
			const signer = e.signerKind === "device" ? activeDeviceMember(state, e.signerId) : undefined;
			if (!signer || !isAdmin(signer)) throw new Error("add-user requires an active admin device");
			const signerPub = signer.devices.get(e.signerId)!.signPub;
			// An add-user must not overwrite a live member: without this, an
			// admin-signed entry reusing an existing userId (e.g. the owner's, which
			// is public in every enrollment token) replaces that member's keys and
			// role on every replica — an owner-lockout / impersonation. A userId that
			// exists only as an inactive (removed) member may be re-added (rejoin).
			const existing = state.members.get(b.userId);
			if (existing?.active) throw new Error("add-user cannot overwrite an existing member");
			// Only the genesis mints an owner; add-user is member|admin (spec §9).
			if (b.role === "owner") throw new Error("add-user cannot grant the owner role");
			return signerPub;
		}
		case "remove-user": {
			const signer = e.signerKind === "device" ? activeDeviceMember(state, e.signerId) : undefined;
			if (!signer || !isAdmin(signer))
				throw new Error("remove-user requires an active admin device");
			const signerPub = signer.devices.get(e.signerId)!.signPub;
			// The owner is the root of authority and cannot be removed by an admin
			// (ownership transfer is not a supported operation); otherwise an admin
			// could deactivate the owner and seize sole control.
			const target = state.members.get(b.userId);
			if (target?.role === "owner" && signer.userId !== b.userId)
				throw new Error("the owner cannot be removed");
			return signerPub;
		}
		case "add-device": {
			const target = state.members.get(b.userId);
			if (!target?.active) throw new Error("add-device requires an active member");
			// A deviceId is the hash of its signing key, so an entry can't bind another
			// device's (public) id to a different key. The device stays pending until
			// the key holder proves possession (prove-device).
			if (b.deviceId !== deviceIdOf(b.deviceSignPub))
				throw new Error("add-device deviceId must be derived from its signing key");
			if (b.devicePqPub !== undefined && !isValidPqPub(b.devicePqPub))
				throw new Error("add-device devicePqPub must be a 1216-byte base64 X-Wing public key");
			// A newly-created identity has no device key yet, so its first device is
			// signed by the user identity.  Once a device has ever existed, the user
			// identity is no longer sufficient: Token B copies it to every device and
			// a removed device would otherwise be able to enroll itself again.
			if (e.signerKind === "user") {
				if (e.signerId !== b.userId || target.hasEverHadDevice)
					throw new Error("add-device bootstrap must be the user's first device");
				return target.signPub;
			}
			if (e.signerKind !== "device") throw new Error("add-device requires a device signer");
			// An active OWNER device may also enroll a device for another member
			// (owner-assisted recovery); matches the Swift AuthLog.
			const signer = activeDeviceMember(state, e.signerId);
			if (!signer || (signer.userId !== b.userId && signer.role !== "owner"))
				throw new Error(
					"add-device requires an active device of the owning user (or an owner device)",
				);
			return signer.devices.get(e.signerId)!.signPub;
		}
		case "set-device-pq": {
			if (e.signerKind !== "device" || e.signerId !== b.deviceId)
				throw new Error("set-device-pq must be signed by the device itself");
			const signer = activeDeviceMember(state, b.deviceId);
			if (!signer || signer.userId !== b.userId)
				throw new Error("set-device-pq requires an active device of that user");
			if (!isValidPqPub(b.devicePqPub))
				throw new Error("set-device-pq devicePqPub must be a 1216-byte base64 X-Wing public key");
			return signer.devices.get(b.deviceId)!.signPub;
		}
		case "prove-device": {
			if (e.signerKind !== "device" || e.signerId !== b.deviceId)
				throw new Error("prove-device must be signed by the device itself");
			const target = state.members.get(b.userId);
			const pending = target?.active ? target.pendingDevices.get(b.deviceId) : undefined;
			if (!pending) throw new Error("prove-device requires a pending device of that user");
			// A key belongs to one user for the life of the vault.
			const owner = state.deviceOwners.get(b.deviceId);
			if (owner !== undefined && owner !== b.userId)
				throw new Error("prove-device cannot claim another user's device key");
			return pending.signPub;
		}
		case "remove-device": {
			if (e.signerKind !== "device") throw new Error("remove-device requires a device signer");
			const signer = activeDeviceMember(state, e.signerId);
			if (!signer) throw new Error("unknown signer");
			if (signer.userId !== b.userId && !isAdmin(signer))
				throw new Error("remove-device requires owner-of-device or admin");
			// An admin cannot strip the owner's devices (would let an admin lock the
			// owner out of their own vault); only the owner's device may remove one.
			const target = state.members.get(b.userId);
			if (target?.role === "owner" && signer.userId !== b.userId)
				throw new Error("only the owner may remove the owner's device");
			return signer.devices.get(e.signerId)!.signPub;
		}
		default:
			// A type this version doesn't understand (see wire.wellFormedEntry).
			throw new Error("unknown entry type");
	}
};

// The key a signer is revoked under: device and user ids are separate namespaces.
const signerKey = (kind: "user" | "device", id: string): string => `${kind}:${id}`;

// `hash` is this entry's own hash; `ancestorHashes` is the set of entries
// causally before it (transitive parents). Only remove-device consults them.
// Returns the signer keys a removal revoked (empty for every other type).
const applyEntry = (
	state: Membership,
	e: LogEntry,
	hash: string,
	ancestorHashes: Set<string>,
): string[] => {
	const b = e.body;
	switch (b.type) {
		case "genesis":
			state.members.set(b.userId, {
				userId: b.userId,
				signPub: b.userSignPub,
				encPub: b.userEncPub,
				role: "owner",
				active: true,
				devices: new Map(),
				pendingDevices: new Map(),
				hasEverHadDevice: false,
			});
			break;
		case "add-user":
			state.members.set(b.userId, {
				userId: b.userId,
				signPub: b.userSignPub,
				encPub: b.userEncPub,
				role: b.role,
				active: true,
				devices: new Map(),
				pendingDevices: new Map(),
				hasEverHadDevice: false,
				addedByDeviceId: e.signerKind === "device" ? e.signerId : undefined,
			});
			break;
		case "remove-user": {
			const m = state.members.get(b.userId);
			if (!m) return [];
			const revoked = [
				signerKey("user", b.userId),
				...[...m.devices.keys(), ...m.pendingDevices.keys()].map((d) => signerKey("device", d)),
			];
			m.active = false;
			m.devices.clear();
			m.pendingDevices.clear();
			return revoked;
		}
		case "add-device": {
			const m = state.members.get(b.userId);
			if (!m) throw new Error("add-device for unknown user");
			m.pendingDevices.set(b.deviceId, {
				deviceId: b.deviceId,
				signPub: b.deviceSignPub,
				encPub: b.deviceEncPub,
				...(b.devicePqPub !== undefined ? { pqPub: b.devicePqPub } : {}),
				...(b.createdAtMs !== undefined ? { createdAtMs: b.createdAtMs } : {}),
				enrolledByDeviceId: e.signerKind === "device" ? e.signerId : undefined,
				enrolledAtHash: hash,
			});
			m.hasEverHadDevice = true;
			break;
		}
		case "set-device-pq": {
			const m = state.members.get(b.userId);
			const d = m?.devices.get(b.deviceId);
			if (d) d.pqPub = b.devicePqPub;
			break;
		}
		case "prove-device": {
			const m = state.members.get(b.userId)!;
			const d = m.pendingDevices.get(b.deviceId)!;
			m.pendingDevices.delete(b.deviceId);
			m.devices.set(b.deviceId, d);
			// Retain the key and owner for historical rotation-signature / grant checks
			// (not cleared on removal).
			state.deviceKeys.set(b.deviceId, Buffer.from(d.signPub, "base64"));
			state.deviceOwners.set(b.deviceId, b.userId);
			break;
		}
		case "remove-device": {
			const m = state.members.get(b.userId);
			if (!m) return [];
			// Revocation is transitive over the enrollment delegation tree, but only
			// for enrollments that are NOT causally before this removal. A device the
			// removed device enrolled earlier (e.g. the owner's phone, enrolled from a
			// laptop later decommissioned) is legitimate prior delegation and must
			// survive. A concurrent/later enrollment — a removed device racing in a
			// replacement — is discarded even if canonical DAG ordering happened to
			// fold that add before this removal.
			// Pending (unproven) devices are revoked the same way.
			const revoked = [b.deviceId];
			for (const deviceId of revoked) {
				m.devices.delete(deviceId);
				m.pendingDevices.delete(deviceId);
				for (const d of [...m.devices.values(), ...m.pendingDevices.values()]) {
					if (d.enrolledByDeviceId === deviceId && !ancestorHashes.has(d.enrolledAtHash))
						revoked.push(d.deviceId);
				}
			}
			return revoked.map((d) => signerKey("device", d));
		}
	}
	return [];
};

// The DAG in canonical order, with each entry's causal ancestry. Computed in
// topological order (parents precede their children in `order`).
type CausalLog = {
	order: LogEntry[];
	hashes: string[];
	ancestors: Map<string, Set<string>>;
	genesis: number; // index of the root genesis in `order`
};

const causalLog = (entries: LogEntry[], expectedVaultId?: string): CausalLog => {
	const order = linearize(entries);
	const hashes = order.map(entryHash);
	const ancestors = new Map<string, Set<string>>();
	order.forEach((e, i) => {
		const set = new Set<string>();
		for (const p of e.parents) {
			set.add(p);
			for (const a of ancestors.get(p) ?? []) set.add(a);
		}
		ancestors.set(hashes[i]!, set);
	});
	const genesis = order.findIndex(
		(e) =>
			e.body.type === "genesis" &&
			e.parents.length === 0 &&
			(expectedVaultId === undefined || e.body.vaultId === expectedVaultId),
	);
	if (genesis < 0) throw new Error("auth log has no genesis");
	return { order, hashes, ancestors, genesis };
};

// Neither entry is an ancestor of the other.
const concurrent = (c: CausalLog, a: string, b: string): boolean =>
	a !== b && !c.ancestors.get(a)!.has(b) && !c.ancestors.get(b)!.has(a);

// One fold of the canonical order. `cutoffs` maps a revoked signer key to the
// removals that revoked it; an entry by that signer that is concurrent with one
// of those removals is skipped, wherever the hash order happened to place it.
// Returns the state and the cutoffs this fold's applied removals imply.
const fold = (
	c: CausalLog,
	cutoffs: Map<string, string[]>,
	verified: Map<string, boolean>,
): { state: Membership; cutoffs: Map<string, string[]> } => {
	const root = c.order[c.genesis]!;
	if (root.body.type !== "genesis") throw new Error("auth log has no genesis");
	const state: Membership = {
		vaultId: root.body.vaultId,
		members: new Map(),
		deviceKeys: new Map(),
		deviceOwners: new Map(),
		appliedHashes: new Set(),
	};
	const next = new Map<string, string[]>();
	c.order.forEach((e, i) => {
		// Exactly one genesis roots the DAG; ignore any others (different vault).
		if (e.body.type === "genesis" && i !== c.genesis) return;
		const hash = c.hashes[i]!;
		const removals = cutoffs.get(signerKey(e.signerKind, e.signerId));
		if (removals?.some((r) => concurrent(c, hash, r))) return;
		try {
			const signerPub = resolveSigner(state, e);
			const vkey = `${hash}:${signerPub}`;
			let ok = verified.get(vkey);
			if (ok === undefined) {
				ok = verify(
					canonicalBytes(e.parents, e.body, e.signerId, e.signerKind),
					Buffer.from(signerPub, "base64"),
					Buffer.from(e.sig, "base64"),
				);
				verified.set(vkey, ok);
			}
			if (!ok) return; // bad signature — skip
			for (const k of applyEntry(state, e, hash, c.ancestors.get(hash)!)) {
				const list = next.get(k);
				if (list) list.push(hash);
				else next.set(k, [hash]);
			}
			state.appliedHashes.add(hash);
		} catch {
			// unauthorized signer / inapplicable entry — skip, keep folding the rest
		}
	});
	return { state, cutoffs: next };
};

const cutoffsKey = (m: Map<string, string[]>): string =>
	JSON.stringify(
		[...m.entries()].map(([k, v]) => [k, [...v].sort()]).sort((a, b) => (a[0]! < b[0]! ? -1 : 1)),
	);

const replayCausal = (
	entries: LogEntry[],
	expectedVaultId?: string,
): { state: Membership; log: CausalLog } => {
	const log = causalLog(entries, expectedVaultId);
	// Causal revocation: once a removal of X applies, X's entries count only if
	// they are ancestors of that removal (or descend from it, where X must have
	// been re-enrolled). Which removals apply depends on what was revoked, so fold
	// until the set of cutoffs is stable: usually two folds, more when one removal
	// decides whether another applies. Concurrent removals that knock each other
	// out in a cycle (A removes B, B removes C, C removes A) never settle; the
	// bound (one fold per removal) ends them at the same fold on every replica.
	const removals = log.order.filter(
		(e) => e.body.type === "remove-device" || e.body.type === "remove-user",
	).length;
	const verified = new Map<string, boolean>();
	let cutoffs = new Map<string, string[]>();
	let key = cutoffsKey(cutoffs);
	for (let pass = 0; ; pass++) {
		const r = fold(log, cutoffs, verified);
		const nextKey = cutoffsKey(r.cutoffs);
		if (nextKey === key || pass > removals) return { state: r.state, log };
		cutoffs = r.cutoffs;
		key = nextKey;
	}
};

// Validate and fold the DAG into a membership state. Every honest replica
// computes the same result regardless of the order entries arrived in. Invalid
// or unauthorized entries are skipped; only a missing genesis is fatal.
//
// `expectedVaultId` pins the root: a genesis is self-signed by whoever authored
// it, so a hostile relay/peer can gossip a rival genesis whose content hash
// sorts below the real one and — since the root was previously chosen purely by
// hash order — hijack the log (every honest membership entry then fails
// authority and the vault goes unusable). When the caller knows which vault it
// is replaying (the common case: an established replica, or a token whose
// vaultId is authenticated by the enrollment ceremony), only a genesis for that
// vault is accepted. The store-level import guard (engine.importAuthAndRotations)
// additionally refuses any second genesis, so a same-vaultId forgery can never
// enter a replica in the first place.
export const replay = (entries: LogEntry[], expectedVaultId?: string): Membership =>
	replayCausal(entries, expectedVaultId).state;

const KNOWN_TYPES = new Set([
	"genesis",
	"add-user",
	"add-device",
	"prove-device",
	"remove-device",
	"remove-user",
	"set-device-pq",
]);

// Limits on entries admission keeps only because an admitted entry descends
// from them (see admissible). They have no effect at replay, so the limits only
// bound what a key the log has seen can make the store hold.
// Rejected ancestors kept per admission call.
export const MAX_RETAINED_ANCESTORS = 64;
// Parent hops from an admitted entry to a kept ancestor.
export const MAX_RETAINED_DEPTH = 8;
// Canonical (signed) bytes of one kept ancestor.
export const MAX_RETAINED_ENTRY_BYTES = 4096;

// Every signing key an applied entry introduced, by signer key: user keys
// (genesis, add-user) and device keys (add-device, proven or not).
const seenKeys = (log: CausalLog, m: Membership): Map<string, Set<string>> => {
	const keys = new Map<string, Set<string>>();
	const put = (k: string, pub: string) => {
		const set = keys.get(k);
		if (set) set.add(pub);
		else keys.set(k, new Set([pub]));
	};
	log.order.forEach((e, i) => {
		if (!m.appliedHashes.has(log.hashes[i]!)) return;
		const b = e.body;
		if (b.type === "genesis" || b.type === "add-user")
			put(signerKey("user", b.userId), b.userSignPub);
		else if (b.type === "add-device") put(signerKey("device", b.deviceId), b.deviceSignPub);
	});
	return keys;
};

const verifies = (e: LogEntry, pub: string): boolean => {
	try {
		return verify(
			canonicalBytes(e.parents, e.body, e.signerId, e.signerKind),
			Buffer.from(pub, "base64"),
			Buffer.from(e.sig, "base64"),
		);
	} catch {
		return false;
	}
};

// Relay/peer admission (matches the Swift AuthLog.admissible): of `candidates`,
// keep the entries replay over `existing + candidates` actually applies, plus
// correctly signed entries of unknown future types. Anything else — forged,
// unauthorized, or orphaned — is dropped, so an authorized token holder cannot
// grow the append-only log with junk.
//
// One exception keeps the DAG whole: an entry replay rejects (e.g. by a device
// whose removal is concurrent with it) is kept when an admitted entry descends
// from it, so that descendant still linearizes on the next replay. It is kept
// only if well-formed, rooted in this vault's genesis, signed by a key the log
// has seen, and within the MAX_RETAINED_* limits; replay still decides that it
// has no effect. An admitted entry whose ancestry is not complete is dropped and
// requested again later.
export const admissible = (
	candidates: LogEntry[],
	existing: LogEntry[],
	expectedVaultId?: string,
): LogEntry[] => {
	if (candidates.length === 0) return [];
	let r: { state: Membership; log: CausalLog };
	try {
		r = replayCausal([...existing, ...candidates], expectedVaultId);
	} catch {
		return [];
	}
	const { state: m, log } = r;
	const admitted = new Set<string>();
	for (const e of candidates) {
		if (!wellFormedEntry(e)) continue;
		const h = entryHash(e);
		if (m.appliedHashes.has(h)) {
			admitted.add(h);
			continue;
		}
		const type = (e.body as { type?: unknown }).type;
		if (typeof type !== "string" || KNOWN_TYPES.has(type)) continue;
		const pub =
			e.signerKind === "user"
				? m.members.get(e.signerId)?.signPub
				: m.deviceKeys.get(e.signerId)?.toString("base64");
		if (pub && verifies(e, pub)) admitted.add(h);
	}

	// Rejected ancestors of admitted entries, breadth-first by parent hops.
	const held = new Set(existing.filter(wellFormedEntry).map(entryHash));
	const byHash = new Map<string, LogEntry>();
	for (const e of candidates) if (wellFormedEntry(e)) byHash.set(entryHash(e), e);
	const placed = new Set(log.hashes);
	const root = log.hashes[log.genesis]!;
	const keys = seenKeys(log, m);
	const retainable = (h: string): boolean => {
		const e = byHash.get(h)!;
		if (!placed.has(h) || !log.ancestors.get(h)!.has(root)) return false;
		if (
			canonicalBytes(e.parents, e.body, e.signerId, e.signerKind).length > MAX_RETAINED_ENTRY_BYTES
		)
			return false;
		for (const pub of keys.get(signerKey(e.signerKind, e.signerId)) ?? [])
			if (verifies(e, pub)) return true;
		return false;
	};
	const retained = new Set<string>();
	let frontier = [...admitted];
	for (let depth = 1; depth <= MAX_RETAINED_DEPTH && frontier.length > 0; depth++) {
		const next = new Set<string>();
		for (const h of frontier)
			for (const p of byHash.get(h)!.parents)
				if (byHash.has(p) && !held.has(p) && !admitted.has(p) && !retained.has(p)) next.add(p);
		frontier = [];
		for (const p of [...next].sort()) {
			if (retained.size >= MAX_RETAINED_ANCESTORS) break;
			if (!retainable(p)) continue;
			retained.add(p);
			frontier.push(p);
		}
	}

	// Keep only entries whose every parent is stored or kept (topological order),
	// then drop kept ancestors no remaining admitted entry descends from.
	const present = new Set(held);
	for (const h of log.hashes) {
		if (!admitted.has(h) && !retained.has(h)) continue;
		if (byHash.get(h)!.parents.every((p) => present.has(p))) present.add(h);
		else {
			admitted.delete(h);
			retained.delete(h);
		}
	}
	// An admitted entry replay could not place (an ancestor never arrived).
	for (const h of admitted) if (!placed.has(h)) admitted.delete(h);
	const needed = new Set<string>();
	const stack = [...admitted];
	while (stack.length > 0) {
		for (const p of byHash.get(stack.pop()!)!.parents)
			if (retained.has(p) && !needed.has(p)) {
				needed.add(p);
				stack.push(p);
			}
	}
	return candidates.filter((e) => {
		if (!wellFormedEntry(e)) return false;
		const h = entryHash(e);
		return admitted.has(h) || needed.has(h);
	});
};

// A root is trusted for relay pinning only when its self-signature actually
// materializes the claimed creator. replay() intentionally skips bad signatures
// rather than throwing, so merely returning a Membership is not sufficient.
export const validRootGenesis = (entry: LogEntry, expectedVaultId: string): boolean => {
	try {
		if (
			entry.body.type !== "genesis" ||
			entry.body.vaultId !== expectedVaultId ||
			entry.parents.length !== 0
		)
			return false;
		const membership = replay([entry], expectedVaultId);
		const creator = membership.members.get(entry.body.userId);
		return (
			creator?.active === true &&
			creator.role === "owner" &&
			creator.signPub === entry.body.userSignPub &&
			creator.encPub === entry.body.userEncPub
		);
	} catch {
		return false;
	}
};

// Resolve a device's signing public key (for op verification), if authorized.
export const deviceSignKey = (state: Membership, deviceId: string): Buffer | undefined => {
	const m = activeDeviceMember(state, deviceId);
	const d = m?.devices.get(deviceId);
	return d ? Buffer.from(d.signPub, "base64") : undefined;
};
