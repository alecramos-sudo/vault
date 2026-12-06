# Post-Quantum Key Wrapping (v2) & Personal Vault Design

**Status:** Draft for security review (Bastion) · **Scope:** Post-quantum hybrid sealed boxes (`X-Wing`), fleet migration & compaction, `personal` password vault isolation, Chrome CSV import, and `vault audit`.  
**Constraint:** Frozen v1 golden vectors in `protocol/vectors/` remain untouched (`vault.spec.md:538,647`).

---

## 1. Threat Model

**Primary threat:** Harvest-now, decrypt-later (HNDL) against ciphertext captured from the Cloudflare Worker/DO relay, self-hosted Swift relay, tailnet peer sync, or out-of-band enrollment tokens, decrypted later by a Cryptographically Relevant Quantum Computer (CRQC) running Shor's algorithm.

| Surface                                          | Current Primitive                     | Code Reference                                                                                | Quantum Posture                                                         | Action in v2                             |
| ------------------------------------------------ | ------------------------------------- | --------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- | ---------------------------------------- |
| Item payloads (`FieldOp`)                        | AES-256-GCM                           | `swift/Sources/VaultCore/Engine/VaultEngine.swift:131-148`, `Crypto/Primitives.swift:121-139` | Safe (128-bit Grover margin)                                            | Keep                                     |
| At-rest `encPrivKeys`                            | scrypt + HKDF-SHA256 + AES-256-GCM    | `VaultEngine.swift:87-127`, `KDF/KDF.swift:86-106`                                            | Safe (symmetric)                                                        | Keep                                     |
| Commitments & DAG hashes                         | SHA-256                               | `Rotation/Rotation.swift:112`, `Auth/AuthLog.swift:164-168`, `Protocol/Protocol.swift:190`    | Safe                                                                    | Keep                                     |
| **Epoch grants (`RotationRecord.grants`)**       | Ephemeral X25519 → HKDF → AES-256-GCM | `VaultEngine.swift:240,457-458`, `Primitives.swift:159-179`                                   | **Vulnerable (HNDL on relay/DO/peers)**                                 | **Upgrade to X-Wing (v2)**               |
| **Enrollment / sharing (`TokenB`, `JoinToken`)** | Ephemeral X25519 sealed box           | `Engine/Enrollment.swift:82-91,215-220,359-365`                                               | **Vulnerable (HNDL on captured tokens)**                                | **Upgrade to X-Wing (v2)**               |
| **Recovery escrow (`recovery:<userId>`)**        | Sealed to X25519 `orgPublicKey`       | `Enrollment.swift:305-321`, `Protocol.swift:54-59`                                            | **Vulnerable (HNDL on relay `relay_grants`)**                           | **Upgrade to X-Wing (`keyVersion = 1`)** |
| Local Secure Enclave DUK wrap                    | P-256 ECDH (`<id>.se`)                | `VaultPlatformDarwin/Darwin.swift:86-110`                                                     | Local-only; combined with scrypt `accountKey` (`VaultEngine.swift:116`) | Keep (SE hardware only supports P-256)   |
| Signatures (ops, auth DAG, rotations, grants)    | Ed25519                               | `Primitives.swift:65-75,99-109`, `AuthLog.swift:170-178,399-402`                              | Forgery only (requires live CRQC, not retroactive HNDL)                 | **Deferred to Phase 2 (out of scope)**   |

**Why signatures are deferred:** Breaking Ed25519 does not decrypt archived ciphertext; it only enables active forgery once a CRQC exists. Migrating to hybrid Ed25519 + ML-DSA-65 (FIPS 204) changes `deviceId` derivation (`AuthLog.swift:206-208`), `OpEnvelope`/`LogEntry`/`RotationRecord`/`GrantRow` canonical bytes, and requires ML-DSA verification inside the Cloudflare Worker (`worker/src/core/authlog.ts`, `rotation.ts`, `protocol.ts`), where `nodejs_compat` `node:crypto` does not yet guarantee ML-DSA support. Eliminating HNDL now while keeping the Worker Ed25519-only isolates the urgent risk.

**Honest boundary on prior traffic:** Upgrading to v2 and compacting the relay stops _future_ compromise of relay/DO storage or future traffic capture from yielding v1 grants, but cannot retroactively un-harvest v1 traffic captured before cutover. High-value secrets that previously crossed a v1 relay should be rotated at their upstream services after v2 compaction completes.

---

## 2. Sealed Box v2 (`X-Wing`)

### 2.1 Verified `swift-crypto` 5.x Feasibility Spike

Verified in a throwaway `/tmp` SwiftPM package against **`apple/swift-crypto` `5.2.0`** (revision `b0b1963823fe828065ef49c09c8c9489f43cf7be`, Swift 6.4.2 on macOS arm64):

- **API type:** `Crypto.XWingMLKEM768X25519` (`draft-connolly-cfrg-xwing-kem-06`, hybrid ML-KEM-768 + X25519).
  - Non-Darwin (Linux, Windows): compiled in-tree via `Sources/Crypto/KEM/XWing.swift:35` → `Sources/Crypto/KEM/BoringSSL/XWing_boring.swift` → `CCryptoBoringSSL_XWING_*` (`CCryptoBoringSSL_xwing.h:42-52`).
  - Darwin (macOS, iOS): `XWing.swift:15-17` re-exports Apple's system `CryptoKit` (`@_exported import CryptoKit`), requiring **`macOS 26.0+` / `iOS 26.0+`**.
- **Exact APIs verified in round-trip:**
  - `XWingMLKEM768X25519.PrivateKey.generate()`
  - `privateKey.seedRepresentation` (**32 B**), `privateKey.integrityCheckedRepresentation` (**64 B** = `seed(32) || SHA3-256(pk)(32)`)
  - `XWingMLKEM768X25519.PrivateKey(seedRepresentation:publicKey:)` and `PrivateKey(integrityCheckedRepresentation:)`
  - `privateKey.publicKey.rawRepresentation` (**1216 B** = `ek_MLKEM768(1184) || pk_X25519(32)`)
  - `XWingMLKEM768X25519.PublicKey(rawRepresentation:)`
  - `publicKey.encapsulate()` → `KEM.EncapsulationResult` with `.encapsulated` (**1120 B** = `ct_MLKEM768(1088) || ct_X25519(32)`) and `.sharedSecret` (**32 B** `SymmetricKey`)
  - `privateKey.decapsulate(_: Data)` → **32 B** `SymmetricKey`
- **Cross-backend KAT check:** Apple `CryptoKit`'s `XWingMLKEM768X25519` passed all 3 BoringSSL `draft-connolly-cfrg-xwing-kem-06` KATs from `swift-crypto/Tests/CryptoTests/KEM/test-vectors.json` byte-for-byte (`seed → pk` and `decapsulate(ct) → ss`), confirming macOS (`CryptoKit`) and Linux/Windows (`BoringSSL`) wire interoperability.

### 2.2 Construction & Envelope Layout

Direct parallel to `SealedBoxes` v1 (`swift/Sources/VaultCore/Crypto/Primitives.swift:159-179`):

1. **Encapsulate:** `(sharedSecret, encap) = XWing.encapsulate(recipientPub)` (`sharedSecret`: 32 B; `encap`: 1120 B; `recipientPub`: 1216 B).
2. **Derive wrap key:**
   ```text
   wrapKey = HKDF-SHA256(
     ikm:    sharedSecret,
     salt:   encap || recipientPub,     // 1120 + 1216 = 2336 B (explicit key commitment)
     info:   "credvault/seal/v2",
     length: 32
   )
   ```
   Including `recipientPub` in the salt mirrors v1 (`ephPub + recipientPub`, `Primitives.swift:167`) and commits the AEAD key to the full ML-KEM-768 public key (X-Wing's internal SHA3-256 combiner hashes `pk_X25519` but not `ek_MLKEM768`).
3. **AEAD seal:**
   - `iv = CSPRNG(12)`
   - `aad = 0x02 || encap` (1121 B — binds the version byte and full KEM ciphertext against downgrade/substitution)
   - `(ct, tag) = AES-256-GCM.seal(plaintext, key: wrapKey, nonce: iv, aad: aad)` (`tag`: 16 B)
4. **Unseal:** Verify `envelope[0] == 0x02` and `envelope.count >= 1149`, slice `encap/iv/tag/ct`, decapsulate with recipient's X-Wing private key (wiping `sharedSecret` and `wrapKey` via `SecureBytes.wipe`), re-derive `wrapKey`, and open AES-256-GCM with `aad = 0x02 || encap`.

**Canonical binary envelope (v2):**

```text
Offset   Size     Field
0        1 B      version = 0x02
1        1120 B   encap   (X-Wing ciphertext: 1088 B ML-KEM-768 || 32 B X25519)
1121     12 B     iv      (AES-256-GCM nonce)
1133     16 B     tag     (AES-256-GCM authentication tag)
1149     N B      ct      (ciphertext, length N = plaintext.count)
```

| Metric                  | v1 (X25519)          | v2 (X-Wing)                                                               |
| ----------------------- | -------------------- | ------------------------------------------------------------------------- |
| Public key              | 32 B (44 chars b64)  | 1216 B (1624 chars b64)                                                   |
| Private key (stored)    | 32 B raw             | 64 B `integrityCheckedRepresentation` (32 B seed + 32 B SHA3-256 pk hash) |
| Envelope overhead       | 60 B (JSON 4 fields) | 1149 B raw binary                                                         |
| 32-byte epoch key grant | ~160 B JSON          | 1181 B raw → 1576 chars b64 (~1595 B JSON)                                |

### 2.3 Wire JSON Representation (`SealedGrant`)

`SealedGrant` (`swift/Sources/VaultCore/Rotation/Rotation.swift:7-37`, `worker/src/core/rotation.ts:12-17,87-93`) becomes a tagged union:

- **v1 (unchanged):** `{"ephPub":"...","iv":"...","ct":"...","tag":"..."}` (no `"v"` field; member order preserved for v1 canonical signatures).
- **v2:** `{"v":2,"box":"<base64(0x02 || encap || iv || tag || ct)>"}` (exact key order `["v", "box"]`).
- **Parsing rule (both Swift and Worker):**
  - If `"v"` is absent → parse v1 (`ephPub`, `iv`, `ct`, `tag` strings).
  - If `"v" == 2` → require `"box"` string (and in Swift, decode base64, verify byte `0 == 0x02` and length `>= 1149`).
  - Any other `"v"` → reject as malformed.
- **Grant map keying in `RotationRecord.grants` (`Rotation.swift:45`, `VaultEngine.swift:458`):**
  - v1 records keep keying by `d.encPub` (44 chars b64 X25519 pub).
  - v2 records key by **`d.deviceId`** (16 hex chars, unique per device in `AuthLog.swift:206-208`) instead of the 1624-char base64 X-Wing public key, saving ~1.6 KB per device per rotation. `recoverEpochKeys` (`VaultEngine.swift:177-186`) checks `r.grants[deviceId]` (v2) first, then falls back to `r.grants[pub.deviceEnc.base64]` (v1).

### 2.4 Golden Vectors

- `protocol/vectors/crypto.json` (lines 91-114 `sealed`) is **not modified**.
- Add **`protocol/vectors/crypto-v2.json`** alongside it with:
  1. Upstream `draft-connolly-cfrg-xwing-kem-06` KATs (`seed`, `pk`, `ct`, `ss`) checked on every CI OS (macOS CryptoKit + Linux/Windows BoringSSL).
  2. Two `sealedV2` vectors (`recipientSeed`, `recipientIcr`, `recipientPub`, `plaintext`, `envelope` base64, `grant` JSON `{"v":2,"box":"..."}`) verified by a new `CryptoV2VectorTests` suite (unseal exact match, randomized seal/unseal round trip, wrong key rejection, single-bit tamper rejection on version byte, `encap`, `iv`, `tag`, and `ct`).

---

## 3. Device Keys & Enrollment

### 3.1 Storage & Hardware Protection (Secure Enclave Cannot Hold ML-KEM)

Today, neither `deviceEnc` (X25519) nor `deviceSign` (Ed25519) lives inside hardware; all private keys are stored as a JSON map inside `meta["encPrivKeys"]` (`VaultEngine.swift:87-104,251-257`), AES-256-GCM-encrypted under `wrapKey = HKDF-SHA256(ikm: accountKey, salt: DUK, info: "credvault/keystore/v1")` (`VaultEngine.swift:32,108-127`).

**Decision:** Store the X-Wing private key's 64-byte `integrityCheckedRepresentation` as `"devicePq"` inside `encPrivKeys` (loaded into `PrivKeys.devicePq: SecureBytes?`, `VaultEngine.swift:10-15`, `mlock`ed and zeroed on release) and its 1216-byte public key in `meta["devicePqPub"]`.

Using `integrityCheckedRepresentation` (seed + SHA3-256 public-key hash) guarantees storage corruption or key-mismatch tampering is caught on load (`XWing_boring.swift:196-198`). Every platform's existing hardware-backed DUK protection applies automatically:

| Platform                       | Where `devicePq` Lives                                     | Protection Layer                                                                                                                                                                                                  | Code Reference                                                              |
| ------------------------------ | ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| macOS (strong)                 | `encPrivKeys` in `<config>/vaults/<name>.db` (mode `0600`) | Passphrase (scrypt) + 32 B DUK sealed to non-exportable Secure Enclave P-256 key (`device.sekey`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `[.privateKeyUsage, .userPresence]` = Touch ID on every unlock) | `VaultPlatformDarwin/Darwin.swift:112-184`, `Store.swift:70`                |
| macOS (fallback)               | Same                                                       | Passphrase + DUK in Login Keychain (`dev.vault.unlock-key`)                                                                                                                                                       | `Darwin.swift:27-71`                                                        |
| iOS (future)                   | App container SQLite (`NSFileProtectionComplete`)          | Passphrase + DUK in Secure Enclave gated by Face ID / Touch ID (`LAContext`)                                                                                                                                      | No `ios/` target yet; reuses `VaultCore` + `Darwin.swift`                   |
| Linux (default)                | `encPrivKeys` in `0600` SQLite                             | Passphrase + DUK sealed via `systemd-creds` (`--with-key=host\|tpm2\|auto`) in `0700`/`0600` `BlobKeyStore`                                                                                                       | `VaultPlatformLinux/Linux.swift:32-36`, `Keystore/BlobKeyStore.swift:40-50` |
| Linux (strong, `VAULT_TPM2=1`) | Same                                                       | Passphrase + DUK sealed to TPM2 owner primary (`fixedtpm\|fixedparent\|userwithauth`, optional `VAULT_TPM2_PIN` with DA lockout)                                                                                  | `Linux.swift:26-31`, `Keystore/Tpm2Tools.swift`                             |
| Windows                        | Same                                                       | Passphrase + DUK via Windows Hello (`KeyCredentialManager` deterministic signature wrap) or DPAPI (`CurrentUser`)                                                                                                 | `Keystore/Windows.swift:11-131`                                             |

`userEnc` (user-level X25519 key) does **not** need an X-Wing counterpart: epoch grants and `TokenB` seal to **device** encryption keys (`vault.spec.md:78,388`), and org recovery escrow uses its own separate `orgPublicKey`.

### 3.2 Publishing X-Wing Keys in AuthLog & Enrollment

1. **New devices (`init`, `auth`, `invite`):**
   - `VaultEngine.initialize` (`VaultEngine.swift:210-235`), `authNewDevice` (`Enrollment.swift:47-66`), and `inviteInit` (`Enrollment.swift:175-200`) also generate `devicePq` and store `devicePq` inside `pendingPriv` / `pendingInvitePriv` / `encPrivKeys` and `devicePqPub` in `meta`.
   - `EntryBody.addDevice` (`AuthLog.swift:40-48`, `worker/src/core/authlog.ts:50-56`) adds optional trailing field `"devicePqPub": "<b64 1216B>"`. Existing v1 structural checks (`AuthLog.swift:67`, `worker/src/core/wire.ts:27-30`) already permit extra fields and preserve them in `canonicalBytes`, so v1 relays and clients handle them without breaking.
2. **Existing enrolled devices (`set-device-pq` auth-log entry):**
   - Add a new `AuthLog` entry type:
     ```json
     { "type": "set-device-pq", "userId": "...", "deviceId": "...", "devicePqPub": "<b64 1216B>" }
     ```
   - Signed by the device itself (`signerKind: .device`, `signerId: deviceId`).
   - Validation in `AuthLog.resolveSigner` (`AuthLog.swift:221-303`) and `worker/src/core/authlog.ts:236-329`: `signerKind == .device`, `signerId == deviceId`, `activeDeviceMember(state, deviceId)?.userId == userId`, and `Data(base64: devicePqPub).count == 1216`.
   - `applyEntry` updates `state.members[userId].devices[deviceId].pqPub = devicePqPub`. Last applied in topological order wins (supports future X-Wing key rotation).
   - **Forward compatibility:** Both v1 Swift (`AuthLog.swift:70,435-445`) and v1 Worker (`worker/src/core/wire.ts:36-39`, `authlog.ts:515-531`) ALREADY admit and relay unknown entry types signed by a known device key and skip them cleanly during v1 replay.
3. **Tokens & QR Enrollment (`Tokens.swift`, `macos/vault/QRCode.swift`, `TokenQRView.swift`):**
   - `TokenA` (`Tokens.swift:87-102`) adds optional `"pqPub"` after `"encPub"`; `InviteToken` (`Tokens.swift:142-172`) adds optional `"devicePqPub"` after `"deviceEncPub"`.
   - **QR capacity constraint:** Adding a 1624-char base64 `pqPub` grows base64-encoded JSON `TokenA` from ~240 chars to **~2,430 chars**. `macos/vault/QRCode.swift:14` uses `correctionLevel = "M"`, whose QR Version 40 cap is **2,331 bytes** — so JSON-in-base64 `TokenA` will return `nil` from `CIQRCodeGenerator` and drop to paste-only (`TokenQRView.swift:18-21`)!
   - **Decision:** Keep base64-JSON `TokenA`/`InviteToken` for CLI copy/paste, and add a compact binary QR framing (`0x02 || signPub(32) || encPub(32) || pqPub(1216)` = **1,281 bytes**, `deviceId` derived via `AuthLog.deviceId(ofSignPub:)`) for `Vault.app` QR rendering & scanning (fits comfortably in QR Version 26-M; ~half the density of Version 40-L). `TokenB`/`JoinToken` already exceed single-QR limits (`README.md:471-473`, `TokenQRView.swift:1-4`) and remain paste/file-based (growing by ~1.5 KB per epoch grant + ~1.5 KB for `userPriv`).
4. **Old devices with X25519 only:**
   - `Device.pqPub` is `nil` in `Membership`.
   - `device-add` / `share` / `recoverDevice` seal `TokenB` / `JoinToken` using v2 iff the incoming `TokenA` / `InviteToken` includes a valid `pqPub`; otherwise they seal v1 (unless `--require-pq` is passed, which refuses v1 enrollment).
   - `vault pq-status` lists active/pending devices and whether each has published `devicePqPub` so operators can upgrade or `device-remove` stragglers.

---

## 4. Migration, Compaction, and Rollback

### 4.1 Why All Readers Must Upgrade Before Any v2 Rotation

`RotationRecord.init?(json:)` (`swift/Sources/VaultCore/Rotation/Rotation.swift:90-94`) and `wellFormedRotation` (`worker/src/core/rotation.ts:110`) validate **every** entry in `grants` and reject the entire record if _any_ grant lacks `{ephPub, iv, ct, tag}`. Therefore, a single v2 grant in a `RotationRecord` causes un-upgraded clients or relays to drop the rotation.

### 4.2 Three-Phase Migration

1. **Stage A — Dual-read rollout (read v1+v2, write v1):**
   - Deploy updated Worker (`worker/src/core/rotation.ts`, `authlog.ts`, `protocol.ts`) and self-hosted Swift `vault relay`.
   - Upgrade all enrolled clients (`vault` CLI, `Vault.app`).
   - Run `vault pq-upgrade` (or auto-run on unlock when `meta["devicePqPub"] == nil`): atomically generates `devicePq`, re-wraps `encPrivKeys` under the existing `wrapKey` (preserving keystore binding), stores `meta["devicePqPub"]`, appends signed `set-device-pq`, and syncs.
   - While _any_ active or pending device in `Membership` has `pqPub == nil`, `rotate()` (`VaultEngine.swift:441-475`) continues writing **v1** `RotationRecord`s.
2. **Stage B — Automatic v2 cutover & epoch rotation:**
   - Once **every** active and pending device in `Membership` has a valid `pqPub` (which also proves every device runs v2-capable code), `rotate()` emits a **v2** `RotationRecord` (`epoch = baseEpoch + 1`), sealing a fresh 32-byte `K_new` with `SealedBoxes.sealV2` to each device's `pqPub` (keyed by `deviceId`), and eagerly re-encrypting all `reencryptableOps` (`VaultEngine.swift:383-395,473`) under `K_new`.
   - **Recovery escrow upgrade:** Extend `principalOk` (`Protocol.swift:220-225`, `worker/src/core/protocol.ts:91-96`) to allow `keyVersion ∈ {0, 1}` (`0` = v1 X25519, `1` = v2 X-Wing). `recovery-enable` on PQ-only vaults mints an X-Wing `orgPublicKey` at `keyVersion = 1`; existing escrowed vaults run `vault recovery-rotate-pq` to publish `orgPublicKey` (`keyVersion = 1`) and have members contribute v2 `recovery:<userId>` (`keyVersion = 1`) on next sync.
   - New vaults initialized with v2 clients (including `personal`) start **PQ-native from epoch 1** (v2 bootstrap rotation, no v1 grants ever written).
3. **Stage C — Relay, DO, and local compaction (deleting v1 grants):**
   - Today the relay has **no deletion or compaction** (`deploy/README.md:357-360`; `RelayHandler.swift:65-69` only exposes `/sync` and `/push`; `RelayStore.swift:229,248` and `worker/src/worker.ts:217,245` are append-only).
   - Leaving old `relay_rotations` (epochs `1..N`), old `relay_ops` (encrypted under `K_1..K_N`), and old `relay_grants` (`keyVersion = 0`) on the relay leaves the HNDL window wide open on relay/DO storage.
   - **Mechanism:** Introduce an **owner-signed `compact` AuthLog entry**:
     ```json
     {"type":"compact","minEpoch":<E>,"minGrantVersion":<0|1>,"seqFloor":{"<deviceId>":<seq>,...}}
     ```
     - Authorized only when signed by an active `owner` device (`AuthLog.resolveSigner`).
     - Client preconditions before emitting `vault compact`: winning rotation is at epoch `E` with all-v2 grants, all live items are re-encrypted at epoch `E` and synced to the relay, and if escrow is enabled, all active members have contributed `keyVersion = 1` (or `--allow-incomplete-escrow` explicitly acknowledged).
     - When `RelayStore` (`RelayStore.swift`), `RelayDO` (`worker/src/worker.ts`), `PeerStore` (`PeerStore.swift`), or local `Store` (`Store.swift`) admits a verified `compact` entry via `/push` (or sync), it atomically:
       1. Persists `min_epoch`, `min_grant_version`, and `relay_seq_floor(team_id, device_id, floor_seq)` (monotonic max; cannot decrease).
       2. Executes `DELETE FROM relay_rotations WHERE team_id = ? AND epoch < ?`.
       3. Executes `DELETE FROM relay_ops WHERE team_id = ? AND device_id = ? AND seq <= ?` for each entry in `seqFloor` (adjusting `maxSeq` and `vector` to return `MAX(COALESCE(MAX(seq), 0), floor_seq)` so `acceptContiguous` in `Protocol.swift:246-260` / `wire.ts:68-85` never rejects post-compaction ops and never treats missing `1..floor_seq` as a gap).
       4. Executes `DELETE FROM relay_grants WHERE team_id = ? AND key_version < ?`.
       5. On SQLite (`RelayStore`, local `Store`): clears compacted epochs from `meta["selfEpochGrants"]` (`Enrollment.swift:155,273`) and runs `PRAGMA wal_checkpoint(TRUNCATE); VACUUM;` so freed disk pages do not retain v1 grant bytes.
     - **Anti-resurrection guard:** `putRotation` drops `epoch < minEpoch`, `putGrant` drops `keyVersion < minGrantVersion`, and `putOp` drops `seq <= floor_seq` — so a previously offline device cannot re-upload purged v1 grants on reconnect.
     - **Cloudflare DO PITR caveat:** DO SQLite retains 30-day point-in-time recovery (`vault.spec.md:237`). Existing v1 fleet vaults either accept the 30-day decay window after `DELETE`, or cut over to a fresh `teamId`/DO if zero PITR exposure is required. Brand-new `personal` starts PQ-native at epoch 1 and never writes v1 grants to DO storage.

### 4.3 Rollback

- **Before Stage C compaction:** Every device retains its X25519 `deviceEnc` key inside `encPrivKeys`. If a v2 interoperability bug appears, an admin runs `vault rotate --v1` to issue epoch `E+1` with v1 X25519 grants and re-encrypt ops; all clients adopt `E+1` with no data loss.
- **After Stage C compaction:** Purged v1 history is intentionally unrecoverable on the relay, but live data can still roll forward to a v1 epoch `E+1` if needed (X25519 `deviceEnc` stays in `encPrivKeys` until a future v3 removes v1 read support). Before running `vault compact` on any fleet vault, take an offline `0600` backup of the local SQLite replica on the home mini.

---

## 5. The `swift-crypto` 3 → 5 Bump

Current pins: `swift/Package.swift:19` (`from: "3.0.0"`), `swift/Package.resolved:77-83` (`3.15.1`), `swift/Package.swift:12` (`platforms: [.macOS(.v14)]`), `macos/vault.xcodeproj/project.pbxproj:205,264` (`MACOSX_DEPLOYMENT_TARGET = 14.0`).

Verified in `/tmp` against **`swift-crypto` `5.2.0`** with all 6 repo dependencies from `swift/Package.swift:18-25`:

1. **Dependency resolution — clean, no diamond conflicts:**
   `swift-crypto 5.2.0` resolves cleanly alongside `swift-certificates 1.21.2`, `swift-nio-ssl 2.37.8`, `async-http-client 1.37.1`, `swift-asn1 1.7.6`, and `swift-nio 2.105.3`.
2. **Breaking platform availability on macOS (MUST address):**
   Because `swift-crypto` delegates `Crypto` on Darwin to system `CryptoKit`, `XWingMLKEM768X25519` fails to compile under `.macOS(.v14)` with:
   `error: 'XWingMLKEM768X25519' is only available in macOS 26.0 or newer`.
   - **Decision:** Raise `swift/Package.swift:12` to `platforms: [.macOS(.v26)]` and `macos/vault.xcodeproj/project.pbxproj:205,264` to `MACOSX_DEPLOYMENT_TARGET = 26.0`. CI already builds on `macos-26` with Xcode 26.6 / Swift 6.3.3 (`.github/workflows/ci.yml:94,99,114,136`), and Alec's Macs run macOS 26+. (If macOS 14/15 support is ever required, gate `sealV2`/`unsealV2` behind `#available(macOS 26.0, *)` and fail closed on older macOS.)
3. **API compatibility across all existing call sites — zero breaking changes:**
   - `Primitives.swift` (`SHA256`, `Curve25519`, `HKDF<SHA256>`, `AES.GCM`): unchanged.
   - `KDF/KDF.swift:1,91` (`KDF.Scrypt.deriveKey`): verified compiles unchanged.
   - `Secrets/TOTP.swift:75-77` (`HMAC<Insecure.SHA1|SHA256|SHA512>`): unchanged.
   - `VaultNet/Access.swift:2,93-94` (`_RSA.Signing.PublicKey(n:e:)`, `.insecurePKCS1v1_5`): verified compiles unchanged.
   - `VaultNet/Proxy/CertificateAuthority.swift:27,46` (`P256.Signing.PrivateKey`): unchanged.
   - Module rename note: `swift-crypto` 5.x provides `CryptoExtras` and keeps `_CryptoExtras` as a compatibility wrapper (`@_exported import CryptoExtras`). Migrate `Package.swift:50`, `KDF.swift:1`, `Access.swift:2`, and `RelayTests.swift:2` to `CryptoExtras` in PR 1 (or keep `_CryptoExtras` if minimizing diff).
4. **Linux, Windows, and CI (`.github/workflows/ci.yml`):**
   - `swift-crypto` 5.2.0 targets `swift-tools-version: 6.2` and `cxxLanguageStandard: .cxx17` (compiles BoringSSL C++17 `crypto/xwing/xwing.cc`, `crypto/mlkem/mlkem.cc`, and `CXKCP` for SHA3/SHAKE on Linux and Windows).
   - **Linux (`ubuntu-24.04` / `ubuntu-24.04-arm`, Swift 6.3.3, `ci.yml:116-117,158-166`):** BoringSSL + XKCP link statically into `dist/vault` under `--static-swift-stdlib`. Verify the existing `ldd dist/vault` check (`ci.yml:161-165`) stays green (no dynamic `libswift*` or missing shared libs).
   - **Windows (`windows-2025`, `ci.yml:120-125`):** Already sets `-Xcxx -D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH`; `swift-crypto` defines `_HAS_EXCEPTIONS=0` on Windows.
   - **Lockfile:** `ci.yml:147,149,201` pass `--force-resolved-versions`, so PR 1 must commit the updated `swift/Package.resolved`.

---

## 6. `personal` Vault & Isolation Analysis

**Target topology:** `personal` is a PQ-native vault (epoch 1 uses X-Wing) enrolled **only** on Alec's own devices (MacBook, iPhone once iOS app ships, home mini — subject to Gap 2 below), **never** on agent boxes (Puget, Omarchy, or any run-only box).

### 6.1 What Current Code Guarantees Today

1. **Cryptographic & local-replica isolation (HOLDING):**
   - Every vault is a separate SQLite file `<config>/vaults/<name>.db` (`swift/Sources/VaultCommands/Paths.swift:33-35`) with its own random 128-bit `vaultId`, independent `userSign`/`userEnc`/`deviceSign`/`deviceEnc` keys, independent `AuthLog`, and independent epoch keys (`VaultEngine.swift:210-219,236-245`).
   - Item `title`, `url`, `username`, `password`, `note`, and `__type__` are all encrypted inside `FieldOp` ciphertexts (`VaultEngine.swift:131-148,416`). An agent box enrolled only in `storefronts-dev` or `willa-storefronts` holds no key for `personal` and **cannot decrypt any item or list any item title** of `personal`.
   - `vault vaults` (`Paths.swift:37-40`) enumerates only local `*.db` files, so an agent box with no `personal.db` cannot list `personal`.
   - `Resolve.swift:23-25` refuses any `vault://<other>/...` reference that does not match the currently open vault.
2. **Run-only enforcement on agent boxes (HOLDING):**
   - `Commands.swift:178-180` and `Paths.swift:48-95` restrict run-only boxes to `runOnlyCommands` (`run`, `list`, `vaults`, `sync`, `auth`, `invite`, `join`, `device-confirm`, `run-only`), force output masking on `run` (`Run.swift:45-46`), forbid `VAULT_*`/`CF_ACCESS_*` in `.env` (`Paths.swift:99-102`), stamp `meta["fleet.runOnly"] = "1"` into every opened replica (`Commands.swift:88-93`), and reject SQLite `file:` URIs (`Commands.swift:175-177`, tested in `FleetHardeningTests.swift:131-183`).

### 6.2 Isolation Gaps Found in Current Code (MUST Fix Before Deploying `personal`)

| #               | Gap                                                                           | Current Code                                                                                                                 | Impact                                                                                                                                                                                                                                                                                                                                                                                          | Required Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| --------------- | ----------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **G1 (High)**   | **Relay auth is global, not per-`teamId`**                                    | `RelayHandler.swift:60,75-87`, `VaultNet/Access.swift:72-77`, `worker/src/worker.ts:423-444`, `worker/src/access.ts:194-213` | Any agent box holding a valid `VAULT_RELAY_TOKEN` or Access service token for `storefronts-dev` can `POST /sync {"teamId":"<personal-vaultId>"}` on a shared relay and download `personal`'s encrypted ops, cleartext `authLog` (device IDs/keys), rotations, and grants if it learns `personal`'s `vaultId` (still cannot decrypt or list titles, but leaks ciphertext + membership metadata). | **Both:** (1) Isolate `personal` on a separate relay/Access app (or tailnet-only between Alec's personal devices), **AND** (2) add per-`teamId` token scoping (`VAULT_RELAY_TOKEN_SCOPES` mapping token → allowed `teamId`s) and optional Ed25519-signed `/sync` requests verified against `teamId`'s `AuthLog` in `RelayServer` + `worker/src/worker.ts`.                                                                                                                                                                                                                                               |
| **G2 (High)**   | **Home mini runs both personal tools and coding agents under Alec's OS user** | `README.md:400-410`, `Paths.swift:7` (`defaultVault = "personal"`), `Commands.swift:86`                                      | If `personal.db` lives in `~/.config/vault/vaults/personal.db` on the home mini, any agent process running as Alec's user can read the DB file. Worse, `defaultVault = "personal"` (`Paths.swift:7`) means any bare `vault` command without `--vault` targets `personal` by default.                                                                                                            | (1) Never create a passphrase file (`VAULT_PASSPHRASE_FILE` / `$VAULT_PASSPHRASE`) for `personal`; protect `personal` with `secure-enclave` (Touch ID on every unlock, `Darwin.swift:112-184`) and a unique passphrase not shared with fleet vaults. (2) Either **do not enroll `personal` on the home mini** (MacBook + iPhone + relay already gives 2 devices + hub) OR store `personal` in a separate non-agent OS user / separate `VAULT_HOME`. (3) Require explicit `--vault` when multiple vaults exist (or change `defaultVault` behavior so fleet boxes never silently fall back to `personal`). |
| **G3 (Medium)** | **`vault serve` peer token sharing**                                          | `PeerServer.swift:11-38`, `PeerStore.swift:39`                                                                               | `PeerStore.mine(t)` properly scopes a peer server to one `vaultId`, so `serve --vault storefronts-dev` cannot expose `personal`. However, running `serve --vault personal` with a tailnet-wide peer token lets agent boxes pull `personal` ciphertexts/authLog.                                                                                                                                 | Never share a `--peer-token` between `personal` and fleet vaults; restrict `personal` tailnet sync with `--peer` / `VAULT_PEER_ALLOW` and Tailscale ACL tags separating Alec's personal devices from agent boxes.                                                                                                                                                                                                                                                                                                                                                                                        |

---

## 7. Moving Off Chrome's Password Manager (CSV Import)

**Current state:** **No import (or export) command exists today.** Verified in `swift/Sources/VaultCommands/Commands.swift`, `Extended.swift`, `VaultCore/Engine/VaultEngine.swift`, and `macos/` — items can only be created individually via `vault add` (`Commands.swift:208-226`).

### 7.1 Command & Operator Flow

```bash
vault --vault personal import --from chrome --file ~/Downloads/Chrome\ Passwords.csv [--dry-run] [--on-duplicate rename|skip|overwrite]
```

- **Alec-only execution:** Alec exports Chrome passwords locally on his MacBook, runs `vault import` interactively in his own terminal (with Touch ID / Secure Keyboard Entry), inspects `--dry-run` first, imports, and immediately deletes the CSV file. Agents never see or touch the CSV.
- **Blocked on run-only boxes:** `import` is excluded from `runOnlyCommands` (`Paths.swift:95`).
- **Safety checks on `--file`:** Refuse symlinks and non-regular files (same `lstat` check used for `--passphrase-file`, `FleetHardeningTests.swift:242-281`); emit a stderr warning if the CSV is group/world-readable (not `0600`) or inside a synced directory (`iCloud`, `Dropbox`), and print a reminder to delete the plaintext CSV after import (never leave temp copies on disk).

### 7.2 Chrome CSV Parsing & Field Mapping

- **Parser (in-tree RFC 4180 in `VaultCore`, zero new deps):** Strip optional UTF-8 BOM (`\u{FEFF}`), accept CRLF/LF, handle quoted fields with embedded commas, newlines, and escaped `""`. Validate header contains exact Chrome columns `name,url,username,password,note` (order-independent by header name, case-insensitive).
- **Mapping to `ItemType.login` (`CRDT.swift:14-17`, `VaultEngine.swift:414-419`):**
  - `title` ← `name`; if empty, fall back to `URL(string: url)?.host` or `"untitled-<row>"`.
  - `url`, `username`, `note` ← stored as ordinary LWW fields (omitted when empty).
  - `password` ← stored in `CRDTFields.password` multi-value register (omitted when empty).
- **Duplicate title handling (important):** `VaultEngine.findByTitle` (`VaultEngine.swift:401`) resolves items by exact `title`, and Chrome exports commonly contain multiple logins with the same `name` (e.g., two Google or Shopify accounts).
  - Default `--on-duplicate rename`: append `" (<username>)"`, or `" (#2)"`, `" (#3)"` if still colliding against existing vault titles or earlier CSV rows.
  - `--on-duplicate skip`: skip colliding titles and count them.
  - `--on-duplicate overwrite`: call `editItem` on existing title (preserving CRDT `livePasswordHlcs`, `VaultEngine.swift:425`).
- **Batching & sync:** Add `VaultEngine.addItemsBatch(_:)` so all imported `FieldOp`s commit in bounded `BEGIN IMMEDIATE` transactions (e.g., 100 items/txn) instead of one fsync per row; `RelaySync.swift:176,221-237` already chunks pushes at 4 MiB.
- **Output & secret hygiene:** Wipe the raw CSV `Data` buffer after parsing (`SecureBytes.wipe`). Never interpolate passwords or notes into error messages (`Commands.swift:348-351`). Print only counts (`Imported 214 logins, renamed 9, skipped 0`; in `--dry-run`, print planned titles and duplicate actions — never passwords).

---

## 8. `vault audit`

**Current state:** Does not exist today.

```bash
vault [--vault <name>] audit [--hibp] [--min-length <N>] [--json]
```

- **Blocked on run-only boxes:** Not in `runOnlyCommands` (`Paths.swift:95`).
- **Offline by default:** Zero network calls unless `--hibp` is explicitly passed.

### 8.1 Reused & Weak Password Detection (In-Process, Keyed Hash)

1. Unlock the vault normally (`withEngine`, `Commands.swift:104-112`) and read `engine.listItems()` (`VaultEngine.swift:434`).
2. Generate a fresh ephemeral 32-byte key `K_audit = VaultCrypto.randomBytes(32)` stored in `SecureBytes` and zeroed on return.
3. For each non-deleted item and each live value `pw` in `item.passwords` (`CRDT.swift:65`):
   - Compute `tag = HMAC<SHA256>.authenticationCode(for: Data(pw.utf8), using: SymmetricKey(data: K_audit))`.
   - Group item titles (`item.title ?? item.itemId`) by `tag`. Any group with `>= 2` items is reported as a **reused password cluster**.
   - Keying the hash with a per-run secret avoids placing raw plaintext passwords as dictionary keys and prevents cross-run correlation of digests.
4. Also report local structural findings with zero network cost:
   - **Conflicting passwords:** `item.passwords.count > 1` (unresolved CRDT concurrent edits, `CRDT.swift:65`).
   - **Short passwords:** `pw.count < minLength` (default `12`; empty passwords reported separately as `missing`/`empty`).
5. **Output contract:** Emit **only** item titles, cluster sizes/indices, and finding categories (both human text and `--json`). **Never** print passwords, password prefixes, lengths beyond `< minLength`, or HMAC/SHA-1 digests.

### 8.2 Optional HIBP Pwned Passwords Check (`--hibp`, Off by Default)

1. Deduplicate unique passwords across the vault using the in-process HMAC clusters (so a password reused on 5 items triggers only **one** range query).
2. For each unique password, compute uppercase hex `SHA1(Data(pw.utf8))` via `Crypto.Insecure.SHA1` (already used in `Secrets/TOTP.swift:75`). Split into `prefix` (first 5 hex chars) and `suffix` (remaining 35 hex chars).
3. Deduplicate prefixes, shuffle query order, and fetch `GET https://api.pwnedpasswords.com/range/<prefix>` with:
   - Header `Add-Padding: true` (pads responses to uniform size so traffic analysis cannot infer whether a prefix matched or how popular the suffix is).
   - Header `User-Agent: vault-audit` (no version/device fingerprint).
   - Ephemeral `URLSession` (`URLSessionConfiguration.ephemeral`, no cookies/cache, redirects refused, bounded response cap reusing the `CappedFetch` pattern from `RelaySync.swift:49-138`, max 256 KB per range response, bounded concurrency e.g. 4 requests).
4. Match `suffix` locally in memory against `<35-hex>:<count>` lines (ignoring `count == 0` padding lines) and report `title` + breach count (e.g., `example.com: breached (seen 184 times)`).
5. Emit a one-line stderr notice explaining what left the box (`checking <K> unique 5-char SHA-1 prefixes against api.pwnedpasswords.com with padding`). Never send or log full hashes or passwords.

---

## 9. Phased Build Plan

Each PR stays small, independently testable, and mergeable on green CI across macOS, Linux (`x64`/`arm64` static), Windows, and Worker TypeScript tests.

| Phase | PR          | Scope                                                                                                                                                                                                             | Required Tests                                                                                                                                                             | Bastion Sign-Off Gate                                                                                                                                         |
| ----- | ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **0** | _(this PR)_ | Design doc `docs/design/pq-v2.md`                                                                                                                                                                                 | N/A                                                                                                                                                                        | **Gate 0:** Bastion approves design & Alec resolves §10 open questions before any product code PR starts.                                                     |
| **1** | **PR 1**    | Bump `swift-crypto` 3.15.1 → 5.2.0 (`Package.swift`, `Package.resolved`, `.macOS(.v26)`, `project.pbxproj`, `CryptoExtras` imports)                                                                               | Full existing `swift test`, frozen v1 vectors, `ldd dist/vault` static Linux check, `macos/build.sh`                                                                       | —                                                                                                                                                             |
| **1** | **PR 2**    | `SealedBoxes.sealV2`/`unsealV2`, `SealedGrant` v1/v2 codec in Swift (`Rotation.swift`) + Worker (`worker/src/core/rotation.ts`), `protocol/vectors/crypto-v2.json`                                                | `CryptoV2VectorTests` (upstream X-Wing KATs + v2 envelope vectors + tamper/wrong-key tests), Worker `rotation` unit tests; assert `protocol/vectors/crypto.json` unchanged | **Gate 1:** Bastion verifies v2 envelope, HKDF salt/AAD binding, untouched v1 vectors, and macOS↔Linux KAT interop in CI.                                     |
| **2** | **PR 3**    | `devicePq` in `PrivKeys`/`encPrivKeys`, `devicePqPub` on `add-device`, `set-device-pq` AuthLog entry (Swift + Worker), `TokenA`/`InviteToken` `pqPub` + binary QR framing, `vault pq-status` / `vault pq-upgrade` | AuthLog DAG replay/authority/rejection tests (Swift + Worker), v1-client forward-compat replay test, QR encode/decode round-trip test, keystore re-wrap test               | —                                                                                                                                                             |
| **2** | **PR 4**    | Auto v2 `rotate()` once all active/pending devices have `pqPub`, v2 `TokenB`/`JoinToken`, recovery escrow `keyVersion = 1` (Swift + Worker `principalOk`), `rotate --v1` rollback flag                            | Mixed v1/v2 fleet test (stays v1 while any device lacks `pqPub`, cuts over to v2 once all upgrade), `rotate --v1` rollback test, v2 escrow recovery round-trip             | —                                                                                                                                                             |
| **2** | **PR 5**    | Owner-signed `compact` AuthLog entry, `minEpoch`/`minGrantVersion`/`seqFloor` deletion & anti-resurrection in `RelayStore`, `RelayDO`, `PeerStore`, `Store` + SQLite `VACUUM`                                     | Compaction + anti-resurrection tests (offline v1 device re-push rejected, post-compaction contiguous sync succeeds, `VACUUM` leaves zero v1 grant bytes in DB file)        | **Gate 2:** Bastion audits `set-device-pq`, `compact` auth & anti-resurrection, and rollback tests; signs off on live fleet rollout + v1 compaction.          |
| **3** | **PR 6**    | Per-`teamId` relay access scoping (`VAULT_RELAY_TOKEN_SCOPES` and/or device-signed `/sync`) in Swift `RelayServer` + Worker; default-vault safety guard                                                           | Cross-team `/sync` returns `403` with another vault's token; `FleetHardeningTests` verifying run-only box cannot access or list `personal`                                 | —                                                                                                                                                             |
| **3** | **PR 7**    | `vault import --from chrome --file <path>` (RFC 4180 CSV parser, `--dry-run`, `--on-duplicate`, `addItemsBatch`, symlink/permission checks)                                                                       | Quoted commas/newlines/BOM/duplicate-title tests, run-only refusal test, zero-secret-in-output/error assertions                                                            | —                                                                                                                                                             |
| **3** | **PR 8**    | `vault audit [--hibp]` (ephemeral HMAC-SHA256 reuse clustering, conflict/short checks, opt-in HIBP range client with `Add-Padding: true`)                                                                         | Reuse clustering + conflict + length unit tests, stubbed HIBP range/padding/cap tests, run-only refusal test, assert zero passwords/hashes in stdout/stderr/JSON           | **Gate 3:** Bastion audits relay isolation proof, home-mini `personal` enrollment policy, CSV hygiene, and HIBP privacy before Alec imports Chrome passwords. |

---

## 10. Open Questions

### For Bastion (Security Review)

1. **Direct X-Wing → HKDF → AES-GCM vs. RFC 9180 HPKE:** `swift-crypto` 5.2.0 also ships `HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256`. This design uses direct X-Wing → HKDF-SHA256 (`credvault/seal/v2`, salt `encap || recipientPub`) → AES-256-GCM (AAD `0x02 || encap`) to mirror v1 cleanly and add explicit ML-KEM public-key commitment. Confirm you prefer this direct construction over HPKE.
2. **Home mini dual-role exposure for `personal` (Gap G2):** Because coding agents execute under Alec's OS user on the home mini, is enrolling `personal` on the home mini with mandatory Touch ID (`secure-enclave`, no passphrase file) acceptable, or should `personal` be excluded from the home mini entirely (MacBook + iPhone + relay only) or isolated in a dedicated non-agent OS user?
3. **Relay isolation for `personal` (Gap G1):** Is per-`teamId` token scoping on the existing relay sufficient, or should `personal` use a separate Worker/Access application (or tailnet-only sync) and/or Ed25519-signed `/sync` requests?
4. **Cloudflare DO 30-day PITR on compacted fleet vaults:** After Stage C compaction deletes v1 rows from existing fleet DOs, is waiting out Cloudflare's 30-day PITR window acceptable, or should existing fleet vaults rotate to a fresh `teamId`/DO?
5. **Deferring ML-DSA-65 signatures:** Confirm that keeping Ed25519 for Phase 1/2 (addressing HNDL first) and scheduling hybrid Ed25519+ML-DSA-65 signatures for a later design doc matches your threat-model priority.

### For Alec (Product & Operations)

6. **macOS minimum version (14 → 26):** `CryptoKit.XWingMLKEM768X25519` requires `macOS 26.0+`. OK to bump `swift/Package.swift` and `macos/vault.xcodeproj` from macOS 14 to macOS 26 (matching CI `macos-26` and your current Macs), or do any machines still run macOS 14/15?
7. **QR enrollment for PQ `TokenA`:** Base64-JSON `TokenA` with a 1216 B X-Wing public key (~2,430 chars) overflows QR level M (2,331 B cap). Confirm binary QR framing (1,281 B, scannable at QR-M) in `Vault.app` vs. falling back to copy/paste for PQ tokens.
8. **iOS app timing:** There is no `ios/` target in this repo today (`macos/` only). Should iOS (`VaultCore` + SwiftUI + Face ID Secure Enclave) be planned as a separate project right after Phase 3, or before rolling out `personal`?
9. **Home mini enrollment for `personal`:** Given Gap G2, do you need `personal` on the home mini at all, or are MacBook + iPhone (+ relay) enough?
10. **Default vault & Chrome import duplicates:** Confirm `--on-duplicate rename` (e.g. `GitHub (alec@...)`) as the Chrome import default, and whether bare `vault` (without `--vault`) should require an explicit `--vault` name once both `personal` and fleet vaults exist on a machine.
