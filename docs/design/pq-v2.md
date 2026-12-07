# Post-Quantum Key Wrapping (v2) & Personal Vault Design

**Status:** Revised after security review (2026-12-06 — Phase 1 `GO` with final review notes applied; see §11 for resolution mapping) · **Scope:** Post-quantum hybrid sealed boxes (`X-Wing`), fleet migration & compaction, relay isolation, `personal` password vault policy, Chrome CSV import, and `vault audit`.  
**Constraint:** Frozen v1 golden vectors in `protocol/vectors/` remain untouched (`vault.spec.md:538,647`).

---

## 1. Threat Model

**Primary threat:** Harvest-now, decrypt-later (HNDL) against ciphertext captured from the Cloudflare Worker/DO relay, self-hosted Swift relay, tailnet peer sync, out-of-band enrollment tokens, or pre-compaction backups, decrypted later by a Cryptographically Relevant Quantum Computer (CRQC) running Shor's algorithm.

| Surface                                                           | Current Primitive                      | Code Reference                                                                                | Quantum Posture                                                                      | Action in v2                                            |
| ----------------------------------------------------------------- | -------------------------------------- | --------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ | ------------------------------------------------------- |
| Item payloads (`FieldOp`)                                         | AES-256-GCM                            | `swift/Sources/VaultCore/Engine/VaultEngine.swift:131-148`, `Crypto/Primitives.swift:121-139` | Safe (128-bit Grover margin)                                                         | Keep                                                    |
| At-rest `encPrivKeys`                                             | scrypt + HKDF-SHA256 + AES-256-GCM     | `VaultEngine.swift:87-127`, `KDF/KDF.swift:86-106`                                            | Safe (symmetric)                                                                     | Keep                                                    |
| Commitments & DAG hashes                                          | SHA-256                                | `Rotation/Rotation.swift:112`, `Auth/AuthLog.swift:164-168`, `Protocol/Protocol.swift:190`    | Safe                                                                                 | Keep                                                    |
| **Epoch grants (`RotationRecord.grants`)**                        | Ephemeral X25519 → HKDF → AES-256-GCM  | `VaultEngine.swift:240,457-458`, `Primitives.swift:159-179`                                   | **Vulnerable (HNDL on relay/DO/peers)**                                              | **Upgrade to X-Wing (v2)**                              |
| **Enrollment / sharing (`TokenB`, `JoinToken`)**                  | Ephemeral X25519 sealed box            | `Engine/Enrollment.swift:82-91,215-220,359-365`                                               | **Vulnerable (HNDL on captured tokens)**                                             | **Upgrade to X-Wing (v2)**                              |
| **Recovery escrow (`recovery:<userId>`)**                         | Sealed to X25519 `orgPublicKey`        | `Enrollment.swift:305-321`, `Protocol.swift:54-59`                                            | **Vulnerable (HNDL on relay `relay_grants`)**                                        | **Upgrade to X-Wing (`keyVersion = 1`)**                |
| **Pre-compaction replica backup**                                 | Plain SQLite replica holding v1 grants | §4.4                                                                                          | **Vulnerable (HNDL on backup artifact)**                                             | **Encrypt to X-Wing (v2) with TTL + deletion**          |
| Local Secure Enclave DUK wrap                                     | P-256 ECDH (`<id>.se`)                 | `VaultPlatformDarwin/Darwin.swift:86-110`                                                     | Local-only; combined with scrypt `accountKey` (`VaultEngine.swift:116`)              | Keep (SE hardware only supports P-256)                  |
| Signatures (ops, auth DAG, rotations, grants, device-signed sync) | Ed25519                                | `Primitives.swift:65-75,99-109`, `AuthLog.swift:170-178,399-402`                              | **Active forgery & static-key compromise once a CRQC exists** (not retroactive HNDL) | **Deferred to Phase 2 (explicit gap & triggers below)** |

### 1.1 Signature Deferral — Honest Gap & Phase-2 Trigger

**What remains classical in v2:** Authentication, integrity, and membership authority remain on classical **Ed25519** across `AuthLog` entries (`genesis`, `add-user`, `add-device`, `prove-device`, `remove-device`, `pq-enforce`, `allow-v1`, `compact`), `RotationRecord` signatures, `OpEnvelope` authorship signatures, `GrantRow` signatures, and device-signed `/sync` / `/push` HTTP requests.

**Residual risk:** Breaking Ed25519 does not retroactively decrypt v2-sealed ciphertext (X-Wing eliminates HNDL for confidentiality), **but** once an attacker possesses a live CRQC capable of solving Curve25519 discrete logs, they could forge authority: enroll a rogue device, mint a forged `allow-v1` entry, publish a forged `RotationRecord` sealing future keys to themselves, or forge device-signed relay requests. Because device and user Ed25519 public keys are **long-lived and visible in cleartext** inside the `AuthLog` on the relay, an attacker with a CRQC does not need millisecond online breaks — breaking a static Ed25519 key in hours or days suffices to forge entries against a live vault.

**Why deferred now:** Migrating to hybrid Ed25519 + ML-DSA-65 (FIPS 204) changes `deviceId` derivation (`AuthLog.swift:206-208`), `OpEnvelope`/`LogEntry`/`RotationRecord`/`GrantRow` canonical bytes, and requires ML-DSA-65 verification inside the Cloudflare Worker (`worker/src/core/authlog.ts`, `rotation.ts`, `protocol.ts`). While `apple/swift-crypto` `5.2.0` already ships cross-platform `MLDSA65` (`Sources/Crypto/Signatures/MLDSA.swift`, re-exporting Apple `CryptoKit` on Darwin and `BoringSSL` via `Sources/Crypto/Signatures/BoringSSL/MLDSA_boring.swift` on Linux/Windows), Cloudflare Workers (`nodejs_compat` `node:crypto` / WebCrypto) does not yet guarantee production ML-DSA-65 verification. Addressing HNDL confidentiality now while keeping the Worker Ed25519-only closes the immediate retroactive-decryption exposure.

**Concrete Phase-2 triggers** (any **one** of the following triggers opening the hybrid Ed25519 + ML-DSA-65 design and migration):

1. **Platform & runtime readiness (proactive trigger):** Cloudflare Workers (`nodejs_compat` / WebCrypto) ships production ML-DSA-65 verification. The Swift half is already met by `apple/swift-crypto` `5.2.0`'s cross-platform `MLDSA65` (`CryptoKit` on macOS/iOS, `BoringSSL` on Linux/Windows), so Cloudflare Workers support is the only remaining runtime blocker to migrating proactively ahead of any quantum threat.
2. **Standards / deprecation milestone:** IETF CFRG/LAMPS finalizes hybrid Ed25519 + ML-DSA-65 composite signatures (`draft-ietf-lamps-pq-composite-sigs`) **or** we reach **24 months before NIST's 2030 deprecation target** for classical 128-bit signatures (NIST IR 8547 / CNSA 2.0) — i.e., **no later than 2028** if not already triggered by (1).
3. **CRQC timeline / cryptanalytic signal (urgent trigger):** Credible public demonstration or cryptographic-community / NIST / CISA / security-review advisory indicating fault-tolerant logical-qubit scaling or cryptanalytic progress bringing practical Curve25519 discrete-log breaks within a 5-year horizon.

**Honest boundary on prior traffic:** Upgrading to v2 and compacting the relay stops _future_ compromise of relay/DO storage or future traffic capture from yielding v1 grants, but cannot retroactively un-harvest v1 traffic captured before cutover. High-value secrets that previously crossed a v1 relay should be rotated at their upstream services after v2 compaction completes.

---

## 2. Sealed Box v2 (`X-Wing`)

### 2.1 Verified `swift-crypto` 5.2 Feasibility & Draft `-06` → `-11` Check

Verified in a throwaway `/tmp` SwiftPM package against **`apple/swift-crypto` `5.2.0`** (revision `b0b1963823fe828065ef49c09c8c9489f43cf7be`, Swift 6.4.2 on macOS arm64):

- **Specification reference:** **`draft-connolly-cfrg-xwing-kem-11`** (published 2026-09-23; hybrid ML-KEM-768 + X25519).
- **What changed between draft `-06` and `-11`:**
  - `-06` → `-07` (2025-05-03): Added X.509 ASN.1 module (`X509-XWING-2024.asn`, issue #24); changed SHAKE-256 notation from bytes to bits to match FIPS 202 (issue #27 — editorial notation fix only, identical 768-bit / 96-byte output); corrected X.509 PEM header example (issue #25); updated implementations list.
  - `-07` → `-08` (2025-07-07): Clarified relation between randomized and derandomized APIs (`KeyGen`/`KeyGenDerand`, `Encapsulate`/`EncapsulateDerand`); added Google BoringSSL and Apple CryptoKit to the implementations list.
  - `-08` → `-09` → `-10` → `-11` (2025-09-01, 2026-03-02, 2026-09-23): Expiration date bumps and author affiliation update only.
  - **Zero cryptographic, combiner, key-size, wire-format, or KAT changes since draft `-05` (2024-10-20).**
- **Explicit `swift-crypto 5.2.0` ↔ draft `-11` match:** Although `swift-crypto` `5.2.0`'s doc comment in `Sources/Crypto/KEM/XWing.swift:38` still cites `-06`, all 3 KATs (`seed`, `eseed`, `sk`, `pk`, `ct`, `ss`) in `apple/swift-crypto@5.2.0`'s `Tests/CryptoTests/KEM/test-vectors.json` match `draft-connolly-cfrg-xwing-kem-11`'s `spec/test-vectors.txt` **byte-for-byte**. Both backends match `-11` identically:
  - Non-Darwin (Linux, Windows): compiled in-tree via `Sources/Crypto/KEM/XWing.swift:35` → `Sources/Crypto/KEM/BoringSSL/XWing_boring.swift` → `CCryptoBoringSSL_XWING_*` (`CCryptoBoringSSL_xwing.h:42-52`).
  - Darwin (macOS, iOS): `XWing.swift:15-17` re-exports Apple's system `CryptoKit` (`@_exported import CryptoKit`), requiring **`macOS 26.0+` / `iOS 26.0+`** (see §5 and §10).
- **Exact APIs verified in round-trip:**
  - `XWingMLKEM768X25519.PrivateKey.generate()`
  - `privateKey.seedRepresentation` (**32 B**), `privateKey.integrityCheckedRepresentation` (**64 B** = `seed(32) || SHA3-256(pk)(32)`)
  - `XWingMLKEM768X25519.PrivateKey(seedRepresentation:publicKey:)` and `PrivateKey(integrityCheckedRepresentation:)`
  - `privateKey.publicKey.rawRepresentation` (**1216 B** = `ek_MLKEM768(1184) || pk_X25519(32)`)
  - `XWingMLKEM768X25519.PublicKey(rawRepresentation:)`
  - `publicKey.encapsulate()` → `KEM.EncapsulationResult` with `.encapsulated` (**1120 B** = `ct_MLKEM768(1088) || ct_X25519(32)`) and `.sharedSecret` (**32 B** `SymmetricKey`)
  - `privateKey.decapsulate(_: Data)` → **32 B** `SymmetricKey`
- **Cross-backend KAT check:** Apple `CryptoKit`'s `XWingMLKEM768X25519` passed all 3 `draft-connolly-cfrg-xwing-kem-11` KATs byte-for-byte (`seed → pk` and `decapsulate(ct) → ss`), confirming macOS (`CryptoKit`) and Linux/Windows (`BoringSSL`) wire interoperability.

### 2.2 Construction, Context-Bound HKDF `info`, & Envelope Layout

Direct **X-Wing → HKDF-SHA256 → AES-256-GCM** (not RFC 9180 HPKE — confirmed in security review), paralleling `SealedBoxes` v1 (`swift/Sources/VaultCore/Crypto/Primitives.swift:159-179`) while binding every box to its exact protocol context.

**Why context-bound `info` is required:** Epoch keys are checked against `RotationRecord.keyCommit` on unseal (`VaultEngine.swift:183,194`), but **`userPriv` (`Enrollment.swift:88,133,365`) and `recovery` (`Enrollment.swift:319,332`) boxes have no `keyCommit` binding**. Using a constant HKDF `info` would allow cross-purpose or cross-vault box substitution to decrypt cleanly. Binding `(purpose, vaultId, recipientId, epoch)` unambiguously into HKDF `info` derives a distinct 256-bit `wrapKey` per context so any substitution fails AES-256-GCM authentication.

**Length-prefixed `info` encoding (`SealContext`):**

```text
lp(s) = uint32_be(byteLength(utf8(s))) || utf8(s)

info  = "credvault/seal/v2"       // 17 B fixed ASCII domain prefix
        || lp(purpose)            // exact ASCII purpose tag (table below)
        || lp(vaultId)            // 32-char lowercase hex vaultId
        || lp(recipientId)        // recipient deviceId (16 hex) or escrowed principal
        || uint64_be(epoch)       // 8 B unsigned big-endian integer
```

Every variable-length field is 4-byte big-endian length-prefixed and `epoch` is fixed-width 8-byte big-endian, so `info` is strictly injective (no delimiter ambiguity).

| `purpose`    | Sealed Box / Call Site                                                                                                                    | `vaultId` | `recipientId`                                                  | `epoch` (`uint64_be`)                                        | Commit-Bound Separately?          |
| ------------ | ----------------------------------------------------------------------------------------------------------------------------------------- | --------- | -------------------------------------------------------------- | ------------------------------------------------------------ | --------------------------------- |
| `"epoch"`    | `RotationRecord.grants[deviceId]` (`VaultEngine.swift:240,457`)                                                                           | `vaultId` | Recipient `deviceId` (16 hex)                                  | `record.epoch` (`>= 1`)                                      | Yes (`r.keyCommit`)               |
| `"grant"`    | Enrollment epoch grants in `TokenB.epochGrants` & `JoinToken.epochGrants` (`Enrollment.swift:84,218,361`, persisted in `selfEpochGrants`) | `vaultId` | Target `deviceId` (`a.deviceId` / `invite.deviceId`)           | `0` (`selfEpochGrants` is commit-indexed, not epoch-indexed) | Yes (`commit` map key)            |
| `"userPriv"` | `TokenB.userPriv` (`Enrollment.swift:88,365` → `deviceConfirm:133`)                                                                       | `vaultId` | Target `deviceId` (`a.deviceId`)                               | `0`                                                          | **No** — relies on `info` context |
| `"recovery"` | `GrantRow` `recovery:<userId>` (`keyVersion = 1`, `Enrollment.swift:319` → `recoverUser:332`)                                             | `vaultId` | `"recovery:\(userId)"` (`orgPublicKey` is committed in `salt`) | `1` (`GrantRow.keyVersion`)                                  | **No** — relies on `info` context |
| `"backup"`   | Pre-compaction v2 encrypted replica backup (§4.4)                                                                                         | `vaultId` | Owner `deviceId` (16 hex)                                      | `currentEpoch` (`>= 1`)                                      | Header AAD + `info`               |

**Seal / Unseal algorithm:**

1. **Encapsulate:** `(sharedSecret, encap) = XWing.encapsulate(recipientPub)` (`sharedSecret`: 32 B; `encap`: 1120 B; `recipientPub`: 1216 B).
2. **Derive wrap key:**
   ```text
   wrapKey = HKDF-SHA256(
     ikm:    sharedSecret,
     salt:   encap || recipientPub,     // 1120 + 1216 = 2336 B (explicit key commitment)
     info:   SealContext.encode(purpose, vaultId, recipientId, epoch),
     length: 32
   )
   ```
   Including `recipientPub` in the salt mirrors v1 (`ephPub + recipientPub`, `Primitives.swift:167`) and commits the AEAD key to the full ML-KEM-768 public key (X-Wing's internal SHA3-256 combiner hashes `pk_X25519` but not `ek_MLKEM768`).
3. **AEAD seal:**
   - `iv = CSPRNG(12)`
   - `aad = 0x02 || encap` (1121 B — binds the version byte and full KEM ciphertext against downgrade/substitution)
   - `(ct, tag) = AES-256-GCM.seal(plaintext, key: wrapKey, nonce: iv, aad: aad)` (`tag`: 16 B)
4. **Unseal:** Verify `envelope[0] == 0x02` and `envelope.count >= 1149`, slice `encap/iv/tag/ct`, decapsulate with recipient's X-Wing private key (wiping `sharedSecret` and `wrapKey` via `SecureBytes.wipe`), re-derive `wrapKey` using the caller's expected `(purpose, vaultId, recipientId, epoch)`, and open AES-256-GCM with `aad = 0x02 || encap`.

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
  - If `"v" == 2` → require `"box"` string (and in Swift, decode base64, verify byte `0 == 0x02` and length `>= 1149`; in Worker, verify decoded byte length `>= 1149` and byte `0 == 0x02`).
  - Any other `"v"` → reject as malformed.
- **Grant map keying in `RotationRecord.grants` (`Rotation.swift:45`, `VaultEngine.swift:458`):**
  - v1 records keep keying by `d.encPub` (44 chars b64 X25519 pub).
  - v2 records key by **`d.deviceId`** (16 hex chars, unique per device in `AuthLog.swift:206-208`) instead of the 1624-char base64 X-Wing public key, saving ~1.6 KB per device per rotation. `recoverEpochKeys` (`VaultEngine.swift:177-186`) checks `r.grants[deviceId]` (v2, with `SealContext(purpose: "epoch", vaultId: vaultId, recipientId: deviceId, epoch: r.epoch)`) first, then falls back to `r.grants[pub.deviceEnc.base64]` (v1) only for pre-cutover epochs (or an `allow-v1`-scoped grant).

### 2.4 Golden Vectors

- `protocol/vectors/crypto.json` (lines 91-114 `sealed`) is **not modified**.
- Add **`protocol/vectors/crypto-v2.json`** alongside it with:
  1. Upstream **`draft-connolly-cfrg-xwing-kem-11`** KATs (`seed`, `eseed`, `sk`, `pk`, `ct`, `ss` — verified byte-for-byte identical to `swift-crypto 5.2.0`'s `test-vectors.json`) checked on every CI OS (macOS CryptoKit + Linux/Windows BoringSSL).
  2. Context-bound `sealedV2` vectors — **one vector per purpose** (`"epoch"`, `"grant"`, `"userPriv"`, `"recovery"`, `"backup"`) — each specifying `context: { purpose, vaultId, recipientId, epoch }`, expected hex `info` bytes (pinning the `uint32_be` length-prefix + `uint64_be` epoch encoding), `recipientSeed`, `recipientIcr`, `recipientPub`, `plaintext`, `envelope` base64, and `grant` JSON `{"v":2,"box":"..."}`.
  3. **`CryptoV2VectorTests` suite** verifying:
     - Exact `SealContext.encode` byte match against `info` hex for all 5 purposes (including empty/boundary-length fields).
     - Exact unseal match against golden envelopes and randomized seal/unseal round trips.
     - Wrong key rejection and single-bit tamper rejection on version byte, `encap`, `iv`, `tag`, and `ct`.
     - **Cross-context substitution rejection:** unsealing an `"epoch"` envelope as `"grant"` or `"userPriv"`, swapping `vaultId`, swapping `recipientId`, or incrementing `epoch` by 1 must all fail AEAD authentication.

---

## 3. Device Keys, Enrollment & Pairing Code Binding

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
   - `EntryBody.addDevice` (`AuthLog.swift:40-48`, `worker/src/core/authlog.ts:50-56`) adds optional trailing fields `"devicePqPub": "<b64 1216B>"` and `"createdAtMs": <int64>` (plus optional `"allowV1Hash"` / `"hlc"` only when enrolling a non-PQ device under an active owner-signed `allow-v1` entry, §4.3). Existing v1 structural checks (`AuthLog.swift:67`, `worker/src/core/wire.ts:27-30`) already permit extra fields and preserve them in `canonicalBytes`, so v1 relays and clients handle them without breaking during Stage A.
   - When `devicePqPub` is present, both Swift and Worker validate `Data(base64: devicePqPub).count == 1216`.
2. **Existing enrolled devices (`set-device-pq` auth-log entry):**
   - Add a new `AuthLog` entry type:
     ```json
     { "type": "set-device-pq", "userId": "...", "deviceId": "...", "devicePqPub": "<b64 1216B>" }
     ```
   - Signed by the device itself (`signerKind: .device`, `signerId: deviceId`).
   - Validation in `AuthLog.resolveSigner` (`AuthLog.swift:221-303`) and `worker/src/core/authlog.ts:236-329`: `signerKind == .device`, `signerId == deviceId`, `activeDeviceMember(state, deviceId)?.userId == userId`, and `Data(base64: devicePqPub).count == 1216`.
   - `applyEntry` updates `state.members[userId].devices[deviceId].pqPub = devicePqPub`. Last applied in topological order wins (supports future X-Wing key rotation).
   - **Forward compatibility:** Both v1 Swift (`AuthLog.swift:70,435-445`) and v1 Worker (`worker/src/core/wire.ts:36-39`, `authlog.ts:515-531`) ALREADY admit and relay unknown entry types signed by a known device key and skip them cleanly during v1 replay.
3. **Tokens & QR Enrollment (`Engine/Tokens.swift`, `macos/vault/QRCode.swift`, `TokenQRView.swift`):**
   - `TokenA` (`Tokens.swift:87-102`) adds optional `"pqPub"` after `"encPub"` and optional `"sig"` (64 B Ed25519 self-signature over `"credvault/tokenA/v2" || lp(signPub) || lp(encPub) || lp(pqPub)`). `InviteToken` (`Tokens.swift:142-172`) adds optional `"devicePqPub"` after `"deviceEncPub"` and optional `"sig"` (Ed25519 self-signature by `deviceSign` over `"credvault/invite/v2" || lp(userSignPub) || lp(userEncPub) || lp(deviceSignPub) || lp(deviceEncPub) || lp(devicePqPub)`).
   - **QR capacity constraint:** Adding a 1624-char base64 `pqPub` (plus optional `sig`) grows base64-encoded JSON `TokenA` from ~240 chars to **~2,550 chars**. `macos/vault/QRCode.swift:14` uses `correctionLevel = "M"`, whose QR Version 40 cap is **2,331 bytes** — so JSON-in-base64 `TokenA` returns `nil` from `CIQRCodeGenerator` and drops to paste-only (`TokenQRView.swift:18-21`).
   - **Decision:** Keep base64-JSON `TokenA`/`InviteToken` for CLI copy/paste, and add a compact binary QR framing (`0x02 || signPub(32) || encPub(32) || pqPub(1216) || sig(64)` = **1,345 bytes**, `deviceId` derived via `AuthLog.deviceId(ofSignPub:)`) for `Vault.app` QR rendering & scanning (well below the 2,331-byte QR-M cap). `TokenB`/`JoinToken` already exceed single-QR limits (`README.md:471-473`, `TokenQRView.swift:1-4`) and remain paste/file-based (growing by ~1.5 KB per epoch grant + ~1.5 KB for `userPriv`).
4. **Old devices with X25519 only:**
   - **Before cutover (Stage A only):** `Device.pqPub` may be `nil` in `Membership`; `device-add` / `share` / `recoverDevice` seal `TokenB` / `JoinToken` using v2 when the incoming `TokenA` / `InviteToken` carries a valid `pqPub` (with `SealContext` `"grant"` / `"userPriv"`), and warn loudly if sealing v1.
   - **After cutover (and on all PQ-native vaults):** Enrolling a non-PQ device is **rejected by default** in both clients and relays (`AuthLog.resolveSigner` refuses `add-device` without a valid 1216 B `devicePqPub`) unless an active, unexpired, device-scoped owner-signed `allow-v1` entry exists (§4.3).
   - `vault pq-status` lists active and pending devices (highlighting PQ status, pending age, and relay protocol version/capabilities) so operators can upgrade or `device-remove` stragglers.

### 3.3 Pairing Code (SAS) Binding Across All Three Public Keys

**Vulnerability in v1:** `TokenA` and `InviteToken` are unsigned (`Tokens.swift:87-102,142-172`), and the 6-digit pairing code `VaultEngine.sas(_:_:)` (`Enrollment.swift:14-23,131,247`; `Extended.swift:261,290,324`) hashes **only** `SHA-256(enrollerSignPub || newDeviceSignPub)`. A MITM tampering with the pairing channel can strip `pqPub` (forcing a v1 HNDL downgrade on `TokenB` / `JoinToken`) or replace `encPub`/`pqPub` while keeping `signPub` unchanged, and the 6-digit SAS still matches on both screens.

**Fix (two reinforcing layers):**

1. **Bind the SAS commitment to signing, encryption, AND PQ public keys (`sasV2`):**
   ```text
   h = SHA-256(
     "credvault/sas/v2"
     || lp(enrollerSignPub)     // 32 B
     || lp(newDeviceSignPub)    // 32 B
     || lp(newDeviceEncPub)     // 32 B
     || lp(newDevicePqPub)      // 1216 B (or 0 B only under pre-cutover / allow-v1 fallback)
   )
   sas = String(format: "%06u", uint32_be(h[0..<4]) % 1_000_000)
   ```
   - **Enrolling/admin side** (`device-add`, `share`, `recover`): computes `sasV2` from its own `pub.deviceSign` and the `signPub`, `encPub`, `pqPub` received in `TokenA` / `InviteToken`.
   - **New/joining side** (`device-confirm`, `join`): derives `enrollerSignPub` from the verified `token.authLog` (`m.deviceKeys[enroller]` / `m.deviceKeys[adder]`) and reads **its own locally generated** `deviceSignPub`, `deviceEncPub`, and `devicePqPub` from `store.meta` — never trusting the token's copy.
   - **Explicit `add-device` key-match check in `deviceConfirm` (`Enrollment.swift:123`):** Before accepting `TokenB`, `deviceConfirm` MUST assert all three keys in the `authLog`'s `pendingDevices[deviceId]` match local `store.meta`:
     `enrolled.signPub == localSignPub && enrolled.encPub == localEncPub && enrolled.pqPub == localPqPub`.
   - **Result:** Stripping `pqPub` or substituting `encPub`/`pqPub` on the pairing channel causes both a `sasV2` mismatch (colliding with probability $10^{-6}$) **and** a hard `deviceConfirm` rejection.
2. **Device self-signature on `TokenA` / `InviteToken`:** v2 `authNewDevice` and `inviteInit` sign `TokenA` / `InviteToken` with `deviceSign` covering `(signPub, encPub, pqPub)`. `device-add`, `share`, and `recover` verify `"sig"` before accepting a v2 token, stopping silent `pqPub` stripping before the user even reaches the SAS comparison.
3. **Stage A transition compatibility:** Only pre-cutover (or under an active `allow-v1` entry for that `deviceId`), when a v2 enroller receives a legacy v1 token lacking both `pqPub` and `sig`, it prints a prominent warning (`LEGACY v1 TOKEN — NO PQ KEY`) and falls back to v1 `sas(enrollerSignPub, newSignPub)`. Once a token carries `pqPub` (or after cutover), `sasV2` is mandatory.

---

## 4. Migration, One-Way Cutover, Compaction, and Backup Lifecycle

### 4.1 Why All Readers and Relays Must Upgrade Before Any v2 Rotation

`RotationRecord.init?(json:)` (`swift/Sources/VaultCore/Rotation/Rotation.swift:90-94`) and `wellFormedRotation` (`worker/src/core/rotation.ts:110`) validate **every** entry in `grants` and reject the entire record if _any_ grant lacks `{ephPub, iv, ct, tag}`. Therefore, a single v2 grant in a `RotationRecord` causes an un-upgraded client **or an un-upgraded relay/Worker** to drop the rotation.

### 4.2 Cutover Preconditions & Three-Phase Migration

1. **Stage A — Dual-read rollout (read v1+v2, write v1):**
   - Deploy updated v2 Cloudflare Worker (`worker/src/core/rotation.ts`, `authlog.ts`, `protocol.ts`, `handler.ts`, `worker.ts`) and self-hosted Swift `vault relay`.
   - **Relay version/capability advertisement (required for cutover):**
     - `GET /health` (`worker.ts:412-415`, `handler.ts:85`, `RelayHandler.swift:58`) returns `{"ok":true,"protocolVersion":2,"capabilities":["pq-v2","pq-enforce","compact","device-auth"]}`.
     - `POST /sync` (`SyncResponse` in `Protocol.swift:106-152`, `worker/src/core/protocol.ts`) adds optional trailing fields `"relayProtocolVersion": 2` and `"relayCapabilities": ["pq-v2","pq-enforce","compact","device-auth"]` (ignored by v1 clients; absent fields are treated as protocol v1).
     - `syncWithRelay` (`RelaySync.swift`) caches the relay's last observed version/capabilities and timestamp in `meta["relayCapabilities"]`.
   - Upgrade all enrolled clients (`vault` CLI, `Vault.app`).
   - Run `vault pq-upgrade` (or auto-run on unlock when `meta["devicePqPub"] == nil`): atomically generates `devicePq`, re-wraps `encPrivKeys` under the existing `wrapKey` (preserving keystore binding), stores `meta["devicePqPub"]`, appends signed `set-device-pq`, and syncs.
   - While still in Stage A (before `pq-enforce`), `rotate()` (`VaultEngine.swift:441-475`) continues writing **v1** `RotationRecord`s.

2. **Stage B — Explicit, One-Way v2 Cutover (`vault pq-cutover`):**
   An **owner** device triggers cutover via `vault --vault <name> pq-cutover` (new v2 vaults initialized with `vault init` start **PQ-enforced from epoch 1** automatically, emitting `pq-enforce` at bootstrap so no v1 grant is ever written). Cutover requires **all three preconditions**:
   - **(a) Relay/Worker capability check (mandatory):** Probe the vault's configured relay live (fresh `/sync` or `/health`; never rely solely on stale cache) and verify `relayProtocolVersion >= 2` and `relayCapabilities` includes `"pq-v2"`, `"pq-enforce"`, and `"compact"`. If the relay is still v1 or unreachable, cutover **fails closed** (`relay <url> reports protocol v1; deploy v2 Worker/relay before PQ cutover`). Pure local/tailnet-only vaults with no saved relay require `--no-relay` (and verify any configured tailnet peers advertise `protocolVersion >= 2`).
   - **(b) Active device PQ readiness:** Every **active** device in `Membership` has published a valid 1216 B `pqPub` (if any active device still lacks `pqPub`, cutover refuses and lists it so the operator upgrades or `device-remove`s it).
   - **(c) Pending-device timeout & eviction rule (prevents stuck-v1 lockup):** An abandoned `pendingDevice` (one that never synced `prove-device`) must **not** hold the fleet on v1 indefinitely.
     - Default pending enrollment TTL: **7 days**.
     - Legacy v1 pending devices (added before `createdAtMs` existed) and any pending device without `pqPub` older than **7 days** are flagged as **stale** by `vault pq-status`.
     - `vault pq-cutover` refuses if unexpired non-PQ pending devices exist, and for stale pending devices (>7 days or legacy v1) prompts (or accepts `--evict-stale-pending`) to append explicit owner-signed `remove-device` entries (`AuthLog.swift:361`, `authlog.ts:413`, `VaultEngine.swift:495`) before appending `pq-enforce`. Making eviction an explicit `remove-device` entry in `AuthLog` keeps DAG replay 100% deterministic across all replicas with no clock-skew divergence.
     - Additionally provide `vault device-prune-pending [--older-than 7d]` for ongoing hygiene.
   - **Atomic cutover action:** Once (a), (b), and (c) pass, `pq-cutover`:
     1. Appends owner-signed `{"type":"pq-enforce","minV2Epoch":<baseEpoch + 1>}` to `AuthLog`.
     2. Issues a **v2** `RotationRecord` (`epoch = baseEpoch + 1`), sealing fresh `K_new` with `SealedBoxes.sealV2` (`purpose: "epoch"`, `vaultId`, `recipientId: d.deviceId`, `epoch`) keyed by `deviceId`, and eagerly re-encrypts all `reencryptableOps` (`VaultEngine.swift:383-395,473`) under `K_new`.
     3. Syncs to the relay and verifies the relay accepted both `pq-enforce` and the v2 `RotationRecord`.
   - **Recovery escrow upgrade:** Extend `principalOk` (`Protocol.swift:220-225`, `worker/src/core/protocol.ts:91-96`) to allow `keyVersion ∈ {0, 1}` (`0` = v1 X25519, `1` = v2 X-Wing). `recovery-enable` on PQ-enforced vaults mints an X-Wing `orgPublicKey` at `keyVersion = 1` (and rejects `keyVersion = 0`). Existing escrowed vaults run `vault recovery-rotate-pq` to publish `orgPublicKey` (`keyVersion = 1`) and have members contribute v2 `recovery:<userId>` (`keyVersion = 1`, `SealContext` `"recovery"`) on next sync.

3. **Stage C — Relay, DO, and local compaction (deleting v1 grants):**
   - Today the relay has **no deletion or compaction** (`deploy/README.md:357-360`; `RelayHandler.swift:65-69` only exposes `/sync` and `/push`; `RelayStore.swift:229,248` and `worker/src/worker.ts:217,245` are append-only).
   - Leaving old `relay_rotations` (epochs `1..N`), old `relay_ops` (encrypted under `K_1..K_N`), and old `relay_grants` (`keyVersion = 0`) on the relay leaves the HNDL window wide open on relay/DO storage.
   - **Mechanism:** Introduce an **owner-signed `compact` AuthLog entry**:
     ```json
     {"type":"compact","minEpoch":<E>,"minGrantVersion":<0|1>,"seqFloor":{"<deviceId>":<seq>,...}}
     ```
     - Authorized only when signed by an active `owner` device (`AuthLog.resolveSigner`).
     - Client preconditions before emitting `vault compact`: `pqEnforced == true`, winning rotation is at epoch `E >= minV2Epoch` with all-v2 grants, all live items are re-encrypted at epoch `E` and synced to the relay, the pre-compaction v2-encrypted backup has been written (§4.4), and if escrow is enabled, all active members have contributed `keyVersion = 1` (or `--allow-incomplete-escrow` explicitly acknowledged).
     - When `RelayStore` (`RelayStore.swift`), `RelayDO` (`worker/src/worker.ts`), `PeerStore` (`PeerStore.swift`), or local `Store` (`Store.swift`) admits a verified `compact` entry via `/push` (or sync), it atomically:
       1. Persists `min_epoch`, `min_grant_version`, and `relay_seq_floor(team_id, device_id, floor_seq)` (monotonic max; cannot decrease).
       2. Executes `DELETE FROM relay_rotations WHERE team_id = ? AND epoch < ?`.
       3. Executes `DELETE FROM relay_ops WHERE team_id = ? AND device_id = ? AND seq <= ?` for each entry in `seqFloor` (adjusting `maxSeq` and `vector` to return `MAX(COALESCE(MAX(seq), 0), floor_seq)` so `acceptContiguous` in `Protocol.swift:246-260` / `wire.ts:68-85` never rejects post-compaction ops and never treats missing `1..floor_seq` as a gap).
       4. Executes `DELETE FROM relay_grants WHERE team_id = ? AND key_version < ?`.
       5. On SQLite (`RelayStore`, local `Store`): clears compacted epochs from `meta["selfEpochGrants"]` (`Enrollment.swift:155,273`) and runs `PRAGMA wal_checkpoint(TRUNCATE); VACUUM;` so freed disk pages do not retain v1 grant bytes.
     - **Anti-resurrection guard:** `putRotation` drops `epoch < minEpoch`, `putGrant` drops `keyVersion < minGrantVersion`, and `putOp` drops `seq <= floor_seq` — so a previously offline device cannot re-upload purged v1 grants on reconnect.
     - **Cloudflare DO PITR caveat:** DO SQLite retains 30-day point-in-time recovery (`vault.spec.md:237`). Existing v1 fleet vaults either accept the 30-day decay window after `DELETE`, or cut over to a fresh `teamId`/DO if zero PITR exposure is required (open decision for the owner in §10). Brand-new `personal` starts PQ-native at epoch 1 on its dedicated Worker and never writes v1 grants to DO storage.

### 4.3 One-Way v2 Enforcement & Scoped `allow-v1` Break-Glass

Once `pq-enforce` is applied in `AuthLog` (i.e., `Membership.pqEnforced == true`, which is true from epoch 1 for new vaults and permanently true after Stage B cutover for migrated vaults), **v2 is strictly one-way** in both Swift clients and the relay/Worker:

- **Default rejections (no opt-in flag required — `--require-pq` is retired in favor of default-on enforcement):**
  1. **`add-device` without `devicePqPub`:** Rejected by `AuthLog.resolveSigner` (clients + relays) and by `device-add` / `share` / `recover`. Adding a device can never silently flip the fleet back to X25519.
  2. **v1 `RotationRecord` writes (`epoch >= minV2Epoch`):** `Rotation.authentic` (clients + relays) rejects any rotation containing a v1 grant, and `vault rotate --v1` fails closed.
  3. **v1 `TokenB` / `JoinToken` sealing & `keyVersion = 0` escrow grants:** Rejected by `Enrollment` and `WireProtocol.grantAuthentic`.
  4. **Post-compaction `rotate --v1`:** Once `compact` with `minEpoch >= minV2Epoch` is applied in `AuthLog`, v1 rotations (`rotate-v1`) are **permanently forbidden** — no exception can re-enable v1 rotations after compaction.

- **Owner-signed, scoped, expiring `allow-v1` break-glass entry:**
  If an emergency requires enrolling a specific legacy device (or issuing a pre-compaction rollback epoch during Stage B before Stage C compaction), an **active owner device** (never an admin) must explicitly append an `allow-v1` `AuthLog` entry:
  ```json
  {
    "type": "allow-v1",
    "scope": "enroll-device" | "rotate-v1",
    "targetDeviceId": "<16-hex deviceId when scope=enroll-device, else null>",
    "targetEpoch": "<int when scope=rotate-v1, else null>",
    "issuedAtMs": 1796600000000,
    "expiresAtMs": 1797204800000,
    "reason": "short operator note"
  }
  ```
  - **Hard TTL cap (keep windows short):** `expiresAtMs > issuedAtMs` and `expiresAtMs - issuedAtMs <= 7 days` (604,800,000 ms); longer windows are rejected as malformed. Because any active v1 grant weakens confidentiality for the entire epoch (see below), operators should set `allow-v1` as short as practical (e.g., hours) rather than using the 7-day maximum.
  - **Strict scoping & honest HNDL impact:**
    - `scope = "enroll-device"` permits **only** the single named `targetDeviceId` to be added without `devicePqPub` and receive v1 grants (`TokenB` + its individual slot in `RotationRecord.grants`). Other devices in the rotation continue receiving v2 X-Wing grants (thanks to `SealedGrant` being a per-grant tagged union), **but this does not isolate the vault from HNDL:** that exempted device's v1 grant wraps the **same shared epoch key** as every other device, so **the entire epoch is harvest-now, decrypt-later material for the whole vault** for as long as any v1 grant exists — until the device upgrades (`set-device-pq`) or is removed, and the vault rotates to a clean all-v2 epoch and compacts out the exposed epoch. Keep `allow-v1` strictly temporary and short for this reason.
    - `scope = "rotate-v1"` permits **only** the single named `targetEpoch` (`== baseEpoch + 1`) and is **valid only before Stage C compaction** (`compact` with `minEpoch >= minV2Epoch` unconditionally invalidates `rotate-v1`).
  - **First rotation after `allow-v1` expiry (fail-closed + eviction, never silent v1):**
    - Once `allowV1.expiresAtMs` passes (or `revoke-allow-v1` is applied) while `targetDeviceId` still has no `pqPub`, `rotate()` **refuses to seal to that device** — it must **never** silently emit a v1 grant — and both clients and relays (`Rotation.authentic`) reject any `RotationRecord` containing a v1 grant for an expired or revoked exemption.
    - **Owner device rotating:** `vault rotate` prompts (or accepts `--evict-expired-v1`) to append an explicit owner-signed `remove-device` entry evicting the un-upgraded device before issuing the new all-v2 `RotationRecord` (and re-encrypting live items under `K_new`, after which compaction purges the exposed v1 epoch).
    - **Non-owner device rotating:** `vault rotate` fails closed with an error naming the expired non-PQ `deviceId` and instructing an owner device to upgrade it (`vault pq-upgrade`) or evict it (`vault device-remove <deviceId>` / `vault rotate --evict-expired-v1`).
    - Re-granting access to an un-upgraded device after expiry requires an owner to explicitly append a new scoped, short-lived `allow-v1` entry.
  - **Deterministic DAG replay + anti-backdating:**
    - Any `add-device` or `RotationRecord` relying on `allow-v1` must reference its entry hash (`allowV1Hash` in `add-device`, or causal observation in `RotationRecord.observed`) and carry an HLC whose physical timestamp satisfies `hlcMs <= allowV1.expiresAtMs`.
    - During DAG replay, clients and relays verify `allowV1Hash` is a causal ancestor, not revoked by a causally prior owner-signed `{"type":"revoke-allow-v1","allowV1Hash":"..."}`, scope matches, and `hlcMs <= expiresAtMs` — keeping replay 100% deterministic over time.
    - At **write and relay `/push` admission time**, clients and relays also verify wall-clock `nowMs <= allowV1.expiresAtMs` and HLC forward-drift bounds (`HLCCodec.isWithinForwardDrift`), preventing offline backdating past expiry.

### 4.4 Pre-Compaction Backup: v2-Encrypted, Enforced Expiry, Zero Plaintext Temp Files

Taking an unencrypted (plain SQLite) backup of a pre-compaction replica on a shared-user agent machine would preserve harvestable v1 grants and v1-epoch ops on disk, defeating compaction.

1. **Serialize in memory & seal directly to v2 (`X-Wing`) — no plaintext temp file:**
   - Provide `vault --vault <name> backup-export --out <path>.v2bak` (invoked automatically or required before `vault compact`):
     1. Acquires a consistent snapshot and serializes the SQLite database **entirely in memory** via `sqlite3_serialize(db, "main", &size, 0)` (available in bundled `CSQLiteBundled`). **Never write a plaintext SQLite temp file to disk** — copy-on-write filesystems (APFS) and SSD wear-leveling/FTL layers do not reliably scrub overwritten or unlinked temp files, so any temporary plaintext copy can leave harvestable v1 grants on flash media.
     2. Generates a fresh 32-byte `K_bak`, encrypts the in-memory serialized buffer directly with AES-256-GCM (AAD binding header `{magic: "CVBAK2", version: 2, vaultId, epoch, createdAtMs, expiresAtMs}`), wraps `K_bak` via **`SealedBoxes.sealV2`** to the owner device's `devicePqPub` with `SealContext(purpose: "backup", vaultId: vaultId, recipientId: deviceId, epoch: currentEpoch)` (optionally wrapping `K_bak` to a second owner device's `devicePqPub` as well), then wipes the plaintext buffer and `K_bak` (`SecureBytes.wipe`) and frees the serialized memory via `sqlite3_free`.
     3. Writes **only the sealed `.v2bak` blob** to `<path>.v2bak` at mode `0600`, refusing symlinks and cloud-synced directories (`iCloud`, `Dropbox`, `OneDrive`, `Google Drive`).
   - Because plaintext never touches disk and the written blob is wrapped under v2 X-Wing + AES-256-GCM, exfiltrating the backup artifact yields zero harvestable v1 material.
2. **Enforced expiry & automatic CLI deletion (with audit entry):**
   - **Default expiry:** **14 days** (hard max 30 days) from creation, embedded in the AEAD-authenticated `.v2bak` header and recorded in local `meta["pendingBackupCleanup"]` (`{path, createdAtMs, expiresAtMs, sha256}`).
   - **Restore path refuses expired backups:** `vault --vault <name> backup-restore --file <path>.v2bak` verifies the AEAD-authenticated header (preventing `expiresAtMs` tampering) and **hard-refuses** any backup where `nowMs > expiresAtMs`, exiting non-zero without writing a restored database.
   - **Automatic deletion on next CLI run (with audit entry):** Whenever any vault-scoped CLI command runs for that vault and `nowMs > expiresAtMs` for a record in `meta["pendingBackupCleanup"]`, the CLI verifies the target is a regular non-symlink file matching the recorded `.v2bak` (preventing symlink-swap abuse), **deletes the expired backup automatically**, clears the pending entry, and records an audit entry (emitting an `audit: <ISO8601> backup-expired-deleted ...` line to stderr and appending a structured entry `{timestampMs, vaultId, path, expiresAtMs, outcome}` to local `meta["backupAuditLog"]`). If unlinking fails (e.g., permissions or unmounted path), the CLI emits an error, logs the failure audit entry, and keeps the pending entry so subsequent runs retry.
   - **Manual verification & early deletion runbook:**
     1. Run `vault --vault <name> compact` and confirm relay compaction succeeds.
     2. Sync every active fleet device and verify `vault --vault <name> list` item count matches at the post-compaction epoch `E`.
     3. **Delete the backup** immediately after fleet verification (do not wait for the 14-day expiry): `rm /abs/path/to/<vault>-pre-compact.v2bak`, then run `vault --vault <name> backup-confirm-deleted` to clear `meta["pendingBackupCleanup"]` and log the audit entry.
     4. Until deleted or auto-deleted at expiry, `vault --vault <name> pq-status` and `vault --vault <name> sync` print a stderr reminder (`pre-compaction backup pending deletion at <path>, expires <date>`).

---

## 5. The `swift-crypto` 3 → 5 Bump

Current pins: `swift/Package.swift:19` (`from: "3.0.0"`), `swift/Package.resolved:77-83` (`3.15.1`), `swift/Package.swift:12` (`platforms: [.macOS(.v14)]`), `macos/vault.xcodeproj/project.pbxproj:205,264` (`MACOSX_DEPLOYMENT_TARGET = 14.0`).

Verified in `/tmp` against **`swift-crypto` `5.2.0`** with all 6 repo dependencies from `swift/Package.swift:18-25`:

1. **Dependency resolution — clean, no diamond conflicts:**
   `swift-crypto 5.2.0` resolves cleanly alongside `swift-certificates 1.21.2`, `swift-nio-ssl 2.37.8`, `async-http-client 1.37.1`, `swift-asn1 1.7.6`, and `swift-nio 2.105.3`.
2. **Breaking platform availability on macOS (open decision for the owner in §10):**
   Because `swift-crypto` delegates `Crypto` on Darwin to system `CryptoKit`, `XWingMLKEM768X25519` fails to compile under `.macOS(.v14)` with:
   `error: 'XWingMLKEM768X25519' is only available in macOS 26.0 or newer`.
   - **Proposed choice (pending the owner's confirmation in §10):** Raise `swift/Package.swift:12` to `platforms: [.macOS(.v26)]` and `macos/vault.xcodeproj/project.pbxproj:205,264` to `MACOSX_DEPLOYMENT_TARGET = 26.0`. CI already builds on `macos-26` with Xcode 26.6 / Swift 6.3.3 (`.github/workflows/ci.yml:94,99,114,136`). (If any Mac still runs macOS 14/15, `sealV2`/`unsealV2` would need `#available(macOS 26.0, *)` gating and fail closed on older macOS.)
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

## 6. `personal` Vault Policy & Relay Isolation

**Hard prerequisite:** `personal` **must NOT be created** until Phase 3 (dedicated `personal` Worker + identity-only Cloudflare Access + device-signed `/sync`/`/push` + fleet per-vault token scoping + mandatory `--vault`) ships and passes the security review's sign-off gate.

**Target topology:** `personal` is a PQ-native vault (epoch 1 uses X-Wing + `pq-enforce`) enrolled **only on the owner's personal non-agent devices** (personal macOS devices, and iOS devices once an iOS target ships). It is **never enrolled on a shared-user agent machine or any box that runs coding or autonomous agents.**

### 6.1 What Current Code Guarantees Today

1. **Cryptographic & local-replica isolation (HOLDING):**
   - Every vault is a separate SQLite file `<config>/vaults/<name>.db` (`swift/Sources/VaultCommands/Paths.swift:33-35`) with its own random 128-bit `vaultId`, independent `userSign`/`userEnc`/`deviceSign`/`deviceEnc` keys, independent `AuthLog`, and independent epoch keys (`VaultEngine.swift:210-219,236-245`).
   - Item `title`, `url`, `username`, `password`, `note`, and `__type__` are all encrypted inside `FieldOp` ciphertexts (`VaultEngine.swift:131-148,416`). An agent box enrolled only in fleet vaults holds no key for `personal` and **cannot decrypt any item or list any item title** of `personal`.
   - `vault vaults` (`Paths.swift:37-40`) enumerates only local `*.db` files, so an agent box with no `personal.db` cannot list `personal`.
   - `Resolve.swift:23-25` refuses any `vault://<other>/...` reference that does not match the currently open vault.
2. **Run-only enforcement on agent boxes (HOLDING):**
   - `Commands.swift:178-180` and `Paths.swift:48-95` restrict run-only boxes to `runOnlyCommands` (`run`, `list`, `vaults`, `sync`, `auth`, `invite`, `join`, `device-confirm`, `run-only`), force output masking on `run` (`Run.swift:45-46`), forbid `VAULT_*`/`CF_ACCESS_*` in `.env` (`Paths.swift:99-102`), stamp `meta["fleet.runOnly"] = "1"` into every opened replica (`Commands.swift:88-93`), and reject SQLite `file:` URIs (`Commands.swift:175-177`, tested in `FleetHardeningTests.swift:131-183`).

### 6.2 Relay Isolation Design (Replaces Shared-Token Relay Model)

**Why token scoping alone is not enough:** Today (`RelayHandler.swift:60,75-87`, `VaultNet/Access.swift:72-77`, `worker/src/worker.ts:423-444`, `worker/src/access.ts:194-213`), relay auth checks only whether _any_ valid `VAULT_RELAY_TOKEN` or Access credential was presented, ignoring `teamId`. Any holder of a shared token can `POST /sync {"teamId":"<vaultId>"}` for any vault ID it knows and read that vault's encrypted ops, cleartext `authLog` (device/user IDs and keys), rotations, and grants — leaking membership, op/item counts, and write timing, and enabling bulk ciphertext harvesting. Even with per-vault token scoping on a shared fleet Worker, a misconfiguration, shared secret, or fleet Access policy change would place `personal` inside the agent fleet's blast radius.

**Required two-tier isolation architecture:**

1. **Dedicated `personal` Worker + Identity-Only Cloudflare Access + Device-Signed `/sync` & `/push`:**
   - **Separate Worker & DO storage:** Deploy `personal` on its own Cloudflare Worker (`vault-relay-personal`, separate `wrangler.personal.toml`, separate custom domain/hostname, separate Durable Object namespace & SQLite storage) completely disjoint from the fleet Worker.
   - **Identity-only Cloudflare Access app (no service tokens):** Front `vault-relay-personal` with a dedicated Cloudflare Access application whose sole policy matches **the owner's human identity** (interactive SSO / passkey → `Cf-Access-Jwt-Assertion`). Configure **zero** Cloudflare Access service tokens and **zero** static `VAULT_RELAY_TOKENS`; add `ALLOW_SERVICE_TOKENS = "0"` in the Worker env so `authorizeHeaders` (`worker/src/access.ts:194-213`) hard-rejects `cf-access-token` and service-token JWTs (requiring a human user `sub`/`email` JWT claim) even if a secret were ever misconfigured. Extend `RelayAuth` (`RelaySync.swift:12-33`) to send `Cf-Access-Jwt-Assertion` (obtained via `cloudflared access token` / `--access-jwt-file` or interactive Access session in `Vault.app`).
   - **Device-signed `/sync` and `/push` (required on `personal` Worker; supported on fleet relay via `REQUIRE_DEVICE_AUTH=1`):**
     - Every `/sync` and `/push` request carries headers:
       - `X-Vault-Device-Id`: `<16-hex deviceId>`
       - `X-Vault-Timestamp`: `<int64 Unix epoch seconds>`
       - `X-Vault-Nonce`: `<16-byte random hex>`
       - `X-Vault-Sig`: `<base64 Ed25519 signature>` over canonical bytes:
         ```text
         "credvault/relay-req/v1\n" || method || "\n" || path || "\n" || teamId || "\n" || timestamp || "\n" || nonce || "\n" || sha256_hex(rawBody)
         ```
     - Inside `RelayDO` / `RelayHandler`, before executing `/sync` or `/push`:
       1. Check `abs(nowSec - timestamp) <= 300` and reject replayed `(deviceId, nonce)` within a bounded 10-minute in-memory/DO cache.
       2. Look up `deviceSignKey(membershipFor(teamId), deviceId)` (must be an **active** device — removed devices are rejected immediately).
       3. Verify `X-Vault-Sig` over the exact request body hash and `teamId`.
       4. **Bootstrap case:** Only on the very first `/push` when `relay_roots` has no pinned genesis for `teamId`, admit a self-consistent `genesis` + initial `add-device` + `prove-device` batch signed by that bootstrap device (already gated at the edge by the owner's identity-only Access JWT); once `relay_roots` is pinned, every subsequent `/sync` and `/push` requires an active device in the stored `AuthLog`.
     - Result: Even if an Access JWT were intercepted, an unenrolled or revoked device cannot read `personal`'s ops, `authLog`, membership counts, or timing.

2. **Per-vault token scoping on the fleet relay (Worker + Swift `vault relay`):**
   - Replace flat `VAULT_RELAY_TOKENS` with `VAULT_RELAY_TOKEN_SCOPES` (mapping each per-box token to its exact allowed set of `teamId`s; compared across all entries in constant time without short-circuiting so token bytes/lengths never leak).
   - Enforce the token → `teamId` check at the **Worker edge** (`worker/src/worker.ts:423-444`) immediately after parsing `teamId` and **before** calling `env.RELAY_DO.idFromName(teamId)` (so a mis-scoped token cannot spin up or probe another vault's DO), and defensively inside `RelayDO` and Swift `RelayHandler.handle`.
   - Enable `REQUIRE_DEVICE_AUTH=1` on the fleet relay once all fleet clients upgrade in Stage A.

3. **Tailnet peer sync (`vault serve`, Gap G3):**
   - `PeerStore.mine(t)` (`PeerStore.swift:39`) already scopes a peer server to one `vaultId`, but never share a `--peer-token` between `personal` and fleet vaults; restrict `personal` tailnet sync (if ever used between the owner's personal devices) with `--peer` / `VAULT_PEER_ALLOW`, Tailscale ACL tags separating personal devices from agent boxes, and device-signed `/sync`/`/push`.

### 6.3 Policy: No `personal` on Shared-User Agent Machines / Agent Boxes & Mandatory `--vault`

1. **`personal` is NEVER enrolled on a shared-user agent machine (or any agent box):**
   - **Why:** Coding agents run under the owner's OS user on a shared-user agent machine. Any same-user process can:
     1. **Swap or shadow the `vault` binary** (or `PATH` / shell shim) to capture the passphrase and unlocked keys immediately after a real Touch ID unlock.
     2. **Read `<config>/vaults/personal.db` offline** (`0600` owned by the owner's user) for metadata inspection or offline attack.
     3. **Hit the macOS Login Keychain fallback** (`VaultPlatformDarwin/Darwin.swift:27-71`, `dev.vault.unlock-key`), which is unlocked for the user session without per-use Touch ID.
   - `README.md:400-410` explicitly puts same-user code execution out of scope ("there is no in-host confidentiality boundary from that user"). Enrolling `personal` on any box that executes autonomous or coding agents contradicts the vault's threat model and is prohibited by policy — no Touch ID or separate-directory workaround on a shared-user agent machine changes this boundary.
2. **Drop `defaultVault = "personal"` — `--vault` is always required:**
   - Remove `let defaultVault = "personal"` (`swift/Sources/VaultCommands/Paths.swift:7`) and every implicit fallback (`Paths.swift:33,58`, `Commands.swift:33,86`, `ProxyCommand.swift:11`, `Run.swift:19`).
   - Every vault-scoped CLI command (`init`, `add`, `get`, `list`, `edit`, `rm`, `totp`, `rotate`, `device-remove`, `sync`, `serve`, `auth`, `device-add`, `device-confirm`, `invite`, `share`, `join`, `recovery-enable`, `recover`, `keystore`, `proxy`, `run`, `pq-status`, `pq-upgrade`, `pq-cutover`, `compact`, `backup-export`, `backup-restore`, `import`, `audit`) requires an explicit `--vault <name>` (or `--db <path>`). Omitting both exits non-zero with a clear message listing local vaults from `vault vaults`.
   - Vault-agnostic commands (`vaults`, `relay`, `run-only`, `help`, `version`) remain exempt.
   - This eliminates accidental reads/writes against `personal` from bare `vault` invocations or agent scripts.

---

## 7. Moving Off Chrome's Password Manager (CSV Import)

**Current state:** **No import (or export) command exists today.** Verified in `swift/Sources/VaultCommands/Commands.swift`, `Extended.swift`, `VaultCore/Engine/VaultEngine.swift`, and `macos/` — items can only be created individually via `vault add` (`Commands.swift:208-226`).

### 7.1 Command & Operator Flow

```bash
vault --vault personal import --from chrome --file ~/Downloads/Chrome\ Passwords.csv [--dry-run] [--on-duplicate rename|skip|overwrite]
```

- **Owner-only execution:** The owner exports Chrome passwords locally on one of the owner's personal devices, runs `vault import` interactively in a local terminal (with Touch ID / Secure Keyboard Entry), inspects `--dry-run` first, imports, and immediately deletes the CSV file. Agents never see or touch the CSV.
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
vault --vault <name> audit [--hibp] [--min-length <N>] [--json]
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

Each PR stays small, independently testable, and mergeable on green CI across macOS, Linux (`x64`/`arm64` static), Windows, and Worker TypeScript tests. **Relay isolation and mandatory `--vault` (Phase 3) ship and pass security review sign-off before any `personal`-vault PR or creation (Phase 4).**

| Phase | PR          | Scope                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Required Tests                                                                                                                                                                                                                                                                                                          | Security Review Sign-Off Gate                                                                                                                                                                                                                                                                      |
| ----- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **0** | _(this PR)_ | Design doc `docs/design/pq-v2.md` incorporating the security review's 2026-12-06 required changes                                                                                                                                                                                                                                                                                                                                                                        | N/A                                                                                                                                                                                                                                                                                                                     | **Gate 0:** The security reviewer verifies the revised design & the owner resolves §10 open questions before product code PRs start.                                                                                                                                                               |
| **1** | **PR 1**    | Bump `swift-crypto` 3.15.1 → 5.2.0 (`Package.swift`, `Package.resolved`, macOS deployment target per §10, `CryptoExtras` imports)                                                                                                                                                                                                                                                                                                                                        | Full existing `swift test`, frozen v1 vectors, `ldd dist/vault` static Linux check, `macos/build.sh`                                                                                                                                                                                                                    | —                                                                                                                                                                                                                                                                                                  |
| **1** | **PR 2**    | `SealedBoxes.sealV2`/`unsealV2` with length-prefixed context-bound HKDF `info` (`SealContext`), `SealedGrant` v1/v2 codec in Swift (`Rotation.swift`) + Worker (`worker/src/core/rotation.ts`), `protocol/vectors/crypto-v2.json` (`draft-connolly-cfrg-xwing-kem-11` KATs + 5-purpose vectors)                                                                                                                                                                          | `CryptoV2VectorTests` (draft-11 KATs, all 5 `SealContext` purposes, cross-context substitution rejection, tamper/wrong-key tests), Worker `rotation` unit tests; assert `protocol/vectors/crypto.json` unchanged                                                                                                        | **Gate 1:** The security reviewer verifies v2 envelope, length-prefixed `SealContext` HKDF `info` + salt/AAD binding, untouched v1 vectors, and macOS↔Linux KAT interop in CI.                                                                                                                     |
| **2** | **PR 3**    | `devicePq` in `PrivKeys`/`encPrivKeys`, `devicePqPub` + `createdAtMs` on `add-device`, `set-device-pq` AuthLog entry (Swift + Worker), `TokenA`/`InviteToken` `pqPub` + self-sig + binary QR framing, `sasV2` binding all 3 keys + `deviceConfirm` key-match check, relay `protocolVersion`/`capabilities` on `/health` & `/sync`, `vault pq-status` / `vault pq-upgrade`                                                                                                | AuthLog DAG replay/authority/rejection tests (Swift + Worker), v1-client forward-compat replay test, `sasV2` strip/swap mismatch tests, QR encode/decode round-trip test, keystore re-wrap test                                                                                                                         | —                                                                                                                                                                                                                                                                                                  |
| **2** | **PR 4**    | One-way `pq-enforce` cutover (`vault pq-cutover`), relay version/capability precondition check, 7-day stale pending-device eviction (`device-prune-pending`), scoped/expiring owner-signed `allow-v1` + `revoke-allow-v1` + post-expiry refusal/eviction, v2 `TokenB`/`JoinToken` (`SealContext` `"grant"`/`"userPriv"`), recovery escrow `keyVersion = 1` (`SealContext` `"recovery"`)                                                                                  | Cutover fails closed on v1 relay / un-upgraded active device / unexpired pending device; stale pending eviction test; post-cutover v1 write & non-PQ `add-device` rejection; `allow-v1` scoping, expiry (post-expiry rotation refusal & eviction), anti-backdating, and revocation tests; v2 escrow recovery round-trip | —                                                                                                                                                                                                                                                                                                  |
| **2** | **PR 5**    | Owner-signed `compact` AuthLog entry, `minEpoch`/`minGrantVersion`/`seqFloor` deletion & anti-resurrection in `RelayStore`, `RelayDO`, `PeerStore`, `Store` + SQLite `VACUUM`, permanent post-compaction `rotate-v1` lock, `vault backup-export` / `backup-restore` (in-memory `sqlite3_serialize` → v2-encrypted `.v2bak` with enforced 14-day TTL, expired-restore refusal & CLI auto-delete with audit entry)                                                         | Compaction + anti-resurrection tests (offline v1 device re-push rejected, post-compaction `rotate-v1` rejected, contiguous sync succeeds, `VACUUM` leaves zero v1 grant bytes), `.v2bak` in-memory v2-seal/unseal, expired-restore refusal, and CLI auto-delete + audit tests                                           | **Gate 2:** The security reviewer audits `sasV2`, `pq-enforce`, `allow-v1`, `compact` anti-resurrection, and v2 backup lifecycle; signs off on live fleet rollout + v1 compaction.                                                                                                                 |
| **3** | **PR 6**    | **Relay isolation & `--vault` requirement (prerequisite to `personal`):** per-vault token scoping (`VAULT_RELAY_TOKEN_SCOPES`) on fleet Worker + Swift `vault relay`; device-signed `/sync` & `/push` (`X-Vault-Sig` + replay cache); dedicated `personal` Worker config (`wrangler.personal.toml`, `ALLOW_SERVICE_TOKENS=0`, identity-only Cloudflare Access JWT client support in `RelaySync.swift`); drop `defaultVault = "personal"` so `--vault` is always required | Cross-vault token returns `403` at Worker edge before DO instantiation; unsigned/revoked-device/replayed `/sync` & `/push` returns `403`; `personal` Worker rejects service tokens even if configured; bare `vault` without `--vault` fails cleanly; `FleetHardeningTests` updated                                      | **Gate 3 (Mandatory before `personal` creation):** The security reviewer audits dedicated `personal` Worker isolation, identity-only Access config, device-signed `/sync`/`/push`, fleet token scoping, and removal of `defaultVault`. **`personal` must not be initialized until Gate 3 passes.** |
| **4** | **PR 7**    | `vault --vault <name> import --from chrome --file <path>` (RFC 4180 CSV parser, `--dry-run`, `--on-duplicate`, `addItemsBatch`, symlink/permission checks)                                                                                                                                                                                                                                                                                                               | Quoted commas/newlines/BOM/duplicate-title tests, run-only refusal test, zero-secret-in-output/error assertions                                                                                                                                                                                                         | —                                                                                                                                                                                                                                                                                                  |
| **4** | **PR 8**    | `vault --vault <name> audit [--hibp]` (ephemeral HMAC-SHA256 reuse clustering, conflict/short checks, opt-in HIBP range client with `Add-Padding: true`)                                                                                                                                                                                                                                                                                                                 | Reuse clustering + conflict + length unit tests, stubbed HIBP range/padding/cap tests, run-only refusal test, assert zero passwords/hashes in stdout/stderr/JSON                                                                                                                                                        | **Gate 4:** The security reviewer audits CSV hygiene and HIBP privacy before the owner initializes `personal` on the owner's personal devices (never a shared-user agent machine) and imports Chrome passwords.                                                                                    |

---

## 10. Open Questions

### For the Owner (Product & Operations)

1. **macOS minimum version (14 → 26):** `CryptoKit.XWingMLKEM768X25519` requires `macOS 26.0+`. OK to raise `swift/Package.swift` and `macos/vault.xcodeproj` from macOS 14 to macOS 26 (matching CI `macos-26`), or do any Macs still run macOS 14/15?
2. **QR enrollment for PQ `TokenA`:** Base64-JSON `TokenA` with a 1216 B X-Wing public key (+ 64 B self-signature) overflows QR level M (2,331 B cap). Confirm binary QR framing (1,345 B, scannable at QR-M) in `Vault.app` vs. falling back to copy/paste for PQ tokens.
3. **iOS app timing:** There is no `ios/` target in this repo today (`macos/` only). Because `personal` is excluded from shared-user agent machines and all agent boxes (§6.3), a single personal macOS device + dedicated `personal` Worker is a single-device setup until iOS (or a second personal non-agent Mac) is enrolled. Should iOS (`VaultCore` + SwiftUI + Face ID Secure Enclave) be planned right after Phase 4, or before rolling out `personal`?
4. **Chrome import duplicate default:** Confirm `--on-duplicate rename` (e.g. `GitHub (user@example.com)`) as the Chrome import default.
5. **Cloudflare DO 30-day PITR on compacted fleet vaults:** After Stage C compaction deletes v1 rows from existing fleet DOs, is waiting out Cloudflare's 30-day PITR decay window acceptable, or should existing fleet vaults migrate to fresh `teamId`s/DOs for zero PITR exposure?

---

## 11. Security Review (2026-12-06)

Mapping of every required change from the 2026-12-06 security review (`GO WITH CHANGES`, followed by the 2026-12-06 final review granting Phase 1 `GO` with three final doc notes) to the section that resolves it:

| #                | Security Review Requirement                                                                                                                                                                                                                                                                                                            | Resolved In      | Summary of Resolution                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **1**            | Keep direct X-Wing → HKDF → AES-256-GCM (not HPKE); update draft `-06` → `-11` & check `swift-crypto 5.2`; length-prefixed context-bound HKDF `info` (noting `userPriv`/`recovery` lack `keyCommit`); update v2 vectors                                                                                                                | §2.1, §2.2, §2.4 | Kept direct X-Wing → HKDF-SHA256 → AES-256-GCM; updated to `draft-connolly-cfrg-xwing-kem-11`, documented zero wire/KAT changes since `-05` and verified byte-for-byte match with `swift-crypto 5.2.0`; defined length-prefixed `SealContext` `info` across all 5 purposes (`epoch`, `grant`, `userPriv`, `recovery`, `backup`); updated `crypto-v2.json` & `CryptoV2VectorTests` plan.                                                                                                                                                                                                                             |
| **2**            | Relay isolation: separate Worker + identity-only Access (no service tokens) + device-signed `/sync`/`/push` for `personal`; per-vault token scoping for fleet relay; reorder phases so this precedes `personal`                                                                                                                        | §6.2, §9         | Specified dedicated `vault-relay-personal` Worker (`ALLOW_SERVICE_TOKENS=0`, owner identity-only Access JWT, Ed25519 device-signed `/sync` & `/push` with timestamp+nonce replay protection), `VAULT_RELAY_TOKEN_SCOPES` edge+DO enforcement for fleet relay, hard ban on creating `personal` before Gate 3, and reordered Phase 3 ahead of Phase 4 (`import`/`audit`).                                                                                                                                                                                                                                             |
| **3**            | Policy: `personal` never enrolled on a shared-user agent machine or any agent box (state same-user binary swap, offline DB, Login Keychain fallback, README scope); drop `defaultVault = "personal"`                                                                                                                                   | §6, §6.3         | Prohibited `personal` on shared-user agent machines and all agent boxes with explicit threat-model rationale (`README.md:400-410`, binary swap, offline DB read, Login Keychain fallback); removed `defaultVault = "personal"` across all CLI paths so `--vault` (or `--db`) is always required.                                                                                                                                                                                                                                                                                                                    |
| **4**            | Make v2 one-way after cutover; reject v1 writes & non-PQ enrollment unless scoped, expiring owner-signed `allow-v1` exists; forbid `rotate --v1` after compaction                                                                                                                                                                      | §4.3             | Added owner-signed `pq-enforce` ratchet enforced in both Swift and Worker (no opt-in `--require-pq`); scoped (`enroll-device` / pre-compaction `rotate-v1`) owner-signed `allow-v1` with 7-day max TTL, HLC+wall-clock anti-backdating, and `revoke-allow-v1`; permanently barred `rotate-v1` post-compaction.                                                                                                                                                                                                                                                                                                      |
| **5**            | `TokenA` unsigned & 6-digit SAS covers only signing keys; bind pairing code to signing, encryption, and PQ public keys                                                                                                                                                                                                                 | §3.2, §3.3       | Defined `sasV2` hashing `(enrollerSignPub, newSignPub, newEncPub, newPqPub)` length-prefixed, required `deviceConfirm` to assert all 3 keys against local `store.meta`, and added device Ed25519 self-signatures to v2 `TokenA` / `InviteToken`.                                                                                                                                                                                                                                                                                                                                                                    |
| **6**            | Stuck pending device must not keep fleet on v1 forever; add timeout/eviction rule for cutover                                                                                                                                                                                                                                          | §4.2             | Added `createdAtMs` on `add-device`, a 7-day pending enrollment TTL, deterministic owner-signed `remove-device` eviction of stale/legacy non-PQ pending devices during `vault pq-cutover`, and `vault device-prune-pending`.                                                                                                                                                                                                                                                                                                                                                                                        |
| **7**            | Relay/Worker version must be part of the cutover condition                                                                                                                                                                                                                                                                             | §4.2             | Added `protocolVersion` / `capabilities` on `/health` and `relayProtocolVersion` / `relayCapabilities` on `/sync`, and made a live relay capability check (`>= 2` with `pq-v2`, `pq-enforce`, `compact`) a mandatory fail-closed precondition of `vault pq-cutover`.                                                                                                                                                                                                                                                                                                                                                |
| **8**            | Name ML-DSA deferral gap honestly and give a concrete Phase-2 trigger                                                                                                                                                                                                                                                                  | §1.1             | Documented static long-lived Ed25519 key exposure in cleartext `AuthLog` and active forgery risk under a CRQC, with 3 concrete Phase-2 triggers (Cloudflare Workers ML-DSA-65 availability — `swift-crypto 5.2.0` already ships `MLDSA65` — 2028 / 24-month pre-NIST-2030 & CFRG milestone, or CRQC/advisory signal).                                                                                                                                                                                                                                                                                               |
| **9**            | Encrypt pre-compaction backup to v2, with expiry and deletion step                                                                                                                                                                                                                                                                     | §4.4             | Specified `vault backup-export` wrapping an in-memory `sqlite3_serialize` snapshot via AES-256-GCM + `SealedBoxes.sealV2` (`purpose: "backup"`), 14-day default / 30-day max enforced TTL tracked in `meta["pendingBackupCleanup"]`, restore refusal + CLI auto-delete on expiry, and post-sync deletion + confirmation step.                                                                                                                                                                                                                                                                                       |
| **Final review** | Final review notes (2026-12-06 — Phase 1 `GO`): (1) post-expiry `allow-v1` rotation refusal/eviction & honest full-epoch HNDL risk; (2) enforced backup expiry (restore refusal + CLI auto-delete with audit) & in-memory `sqlite3_serialize` without plaintext temp files; (3) reflect `swift-crypto 5.2.0` `MLDSA65` support in §1.1 | §4.3, §4.4, §1.1 | (1) Defined first rotation after `allow-v1` expiry to fail closed (never silent v1) and evict via owner-signed `remove-device`, and stated plainly that any v1 grant exposes the entire shared epoch to HNDL until upgrade/removal so `allow-v1` must stay short. (2) Enforced expiry in `backup-restore` and next-run CLI auto-deletion with audit entry, and replaced the temp file with in-memory `sqlite3_serialize` (noting APFS/SSD scrub limits). (3) Verified `MLDSA65` in `swift-crypto 5.2.0` (`Sources/Crypto/Signatures/MLDSA.swift`) and narrowed Trigger 1's remaining blocker to Cloudflare Workers. |
| —                | Preserved sections & remaining open question                                                                                                                                                                                                                                                                                           | §7, §8, §10      | Kept Chrome CSV import (§7) and `vault audit` / HIBP k-anonymity (§8) intact; retained macOS 14 → 26 minimum version bump under Open Questions (§10) for the owner's decision.                                                                                                                                                                                                                                                                                                                                                                                                                                      |
