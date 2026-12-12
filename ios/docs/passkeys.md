# Passkeys on iPhone: design addition

Status: proposal, revised after council round 2. Nothing here is built. It extends
[autofill.md](autofill.md): it adds an entry kind and the outbox key to that index (both
listed under "Changes to autofill.md") and otherwise keeps its decisions.

## Goal

The AutoFill extension creates and uses passkeys (WebAuthn public-key credentials) for
websites and apps, alongside passwords and one-time codes. Passkeys live in the vault and sync
like any item. Out of scope for v1: using passkeys from the Mac or Linux apps (they only hide
and protect them, below), cross-device (hybrid/QR) sign-in, attestation other than `none`,
large-blob and PRF extensions, credential-update reports, and importing passkeys from other
managers.

## Preconditions

- **Item ids.** The open PR "Add item ID selector and TOTP expiry time to the CLI" (`847ce00`)
  is merged and the iPhone app selects items by id (autofill.md, "Edits by item id"). Several
  passkey items for one site share a title, and the engine resolves the first title match
  (`VaultEngine.swift:401`, `:421`, `:428`).
- **Desktop protection is released.** The Mac and Linux changes below ship in released builds
  before any iPhone build can create a passkey.

## Where a passkey lives: one atomic field

A passkey is stored on its own `login` item as **one** reserved field, `passkey`, whose value
is a JSON record:

```json
{
	"v": 1,
	"rpId": "example.com",
	"credentialId": "<base64url>",
	"userHandle": "<base64url>",
	"userName": "alice@example.com",
	"publicKey": "<base64 x9.63 P-256>",
	"privateKey": "<base64 raw P-256 scalar>",
	"createdAt": "2026-12-12T01:23:45Z"
}
```

Why one field: every non-password field is an independent last-writer-wins register with its
own HLC (`CRDT.swift:107-108`, `:166-175`), so separate fields could merge into a credential id
from one write and a private key from another, which no site would accept, silently. One value
cannot tear. The record is immutable: removing a passkey tombstones its item (tombstones are
never cleared, `CRDT.swift:137-139`). The stored public key is checked against the private key
before every signature; a mismatch or a record that fails to parse is treated as "no passkey",
never a crash.

No engine or storage change: fields are an opaque map, and the item's type stays `login`.
Title `<rpId>`, `username` = the record's `userName`, `url` = `https://<rpId>`. Passkey
eligibility keys on the record's `rpId`, not on `url`, and is independent of any password on
the same item.

### Protecting the key on every client

The record holds a private key, so no client may show, copy, hand-edit or address it by title:

- **CLI:** `get` redacts `passkey` in text and JSON (`passkey: <passkey for example.com>`);
  `edit` refuses to set it. Password-equivalent paths that do return it, named as such:
  `get --field passkey` (like `--field password`), and `autofill-export` (the app's own feed).
  `vault run` and `proxy` refuse a `vault://…/passkey` reference
  (`DotEnv.swift:68`, `Resolve.swift`), on every box.
- **iPhone app:** `passkey` is a reserved key like `totp` and `title`: hidden, not editable,
  shown as "Passkey for example.com · created 12 Dec 2026", with Delete Passkey acting on the
  item id.
- **Mac app and Linux app:** both still address items by title for detail, edit and delete
  (`macos/vault/AppState.swift:138`, `:177`, `:188`;
  `linux/vaultui/src/processvaultclient.cpp:304`, `:464`, `:502`). On any item with a
  `passkey` field they hide the field, show the item read-only ("Passkey for example.com, managed
  on iPhone"), and disable Edit and Delete. Moving them to ids is later work.

## Signing in (assertion)

`ProvidesPasskeys` is declared beside `ProvidesPasswords` and `ProvidesOneTimeCodes` in the
`ASCredentialProviderExtensionCapabilities` of both the extension and the containing app, as
Apple's registration documentation asks.

**Index entries.** Each index entry gains a `kind`: `password`, `otp` or `passkey`. A login
with a password and a passkey yields two entries: the password entry follows autofill.md's rules
(left out while its passwords conflict); the passkey entry is independent. A passkey entry has
cleartext `rpId` and `credentialId` (bound into both boxes' additional data); its display box
holds title, user name, user handle, `createdAt` and the `backedUp` bit; its secret box holds
the private and public keys.

**Suggestions.** One `ASPasskeyCredentialIdentity(relyingPartyIdentifier:userName:credentialID:userHandle:recordIdentifier:)`
per **current** passkey (below), record identifier = item id, in the same single
`replaceCredentialIdentities(_:)` call as passwords and codes.

**QuickType path,** `prepareInterfaceToProvideCredential(for:)` with an
`ASPasskeyCredentialRequest`: the autofill.md header, generation, expiry and Face ID checks;
the request's relying party must equal the entry's `rpId` exactly and its credential id must
match; `supportedAlgorithms` is not checked, because the SDK documents it as "empty for
assertion requests" (`ASPasskeyCredentialRequest.h:65`); the credential's own algorithm, ES256,
is used.

**Picker path,** `prepareCredentialList(for:requestParameters:)`: after Face ID and the header
checks, list current passkey entries whose `rpId` equals
`requestParameters.relyingPartyIdentifier` exactly and, when `allowedCredentials` is
non-empty, whose credential id is in it. On selection, recheck both, then sign over
`requestParameters.clientDataHash`.

**Both paths build the same bytes:**

- `authenticatorData` = SHA-256(UTF-8 rpId) (32) ‖ flags (1) ‖ signCount (4, big-endian, 0);
- flags = UP | UV | BE, plus BS when the entry's `backedUp` bit is set;
- signature = ES256 over `authenticatorData ‖ clientDataHash`, ASN.1 DER-encoded
  (`P256.Signing.PrivateKey.signature(for:).derRepresentation`), per WebAuthn §6.5.5;
- `completeAssertionRequest(using: ASPasskeyAssertionCredential(userHandle:relyingParty:signature:clientDataHash:authenticatorData:credentialID:))`,
  user handle and credential id base64url-decoded to raw bytes.

**User verification.** Every use and creation runs Face ID, so UV is always set, whatever the
request's `userVerificationPreference`. `provideCredentialWithoutUserInteraction` keeps
cancelling with `userInteractionRequired`.

**Backup state.** BE (backup eligible) is always set. The app computes `backedUp` at publish and
stores it in the entry: true only when the item was in the vault before the last successful sync
**and** the locally verified membership has another active device. A relay alone is not a
backup: it stores ciphertext and holds no keys, so a single-device vault that loses its phone
loses the passkey (WebAuthn §6.1.3). signCount is always 0, which WebAuthn allows and syncing
providers use.

**One current passkey per account.** WebAuthn §6.3.2 keys credentials by `(rpId, userHandle)`
and a new registration replaces the old one. The app does the same without deleting anything a
site might still rely on: among live passkey items with the same `(rpId, userHandle)`, the
newest `createdAt` is **current** and the only one suggested or listed; older ones stay as
items, shown in the app as "Replaced passkey for example.com · created …" for the user to delete.

## Creating a passkey (registration)

Entry point: `prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest)`,
cast to `ASPasskeyCredentialRequest`.

1. Face ID, and require a readable, unexpired index of the AutoFill vault. Without one, cancel
   with "Open Vault first".
2. Require ES256 (-7) in `supportedAlgorithms`; otherwise cancel.
3. **Excluded credentials** (iOS 18+; elements are `ASAuthorizationPlatformPublicKeyCredentialDescriptor`,
   compared by `credentialID`): if any matches a credential id for this `rpId` in the index or
   in a pending entry, cancel with `ASExtensionError.matchedExcludedCredential`. No other
   duplicate rule.
4. Take user name and user handle from the request's `credentialIdentity`.
5. Generate `P256.Signing.PrivateKey()` in memory (software, because it must sync; never the
   Secure Enclave) and a 32-byte random credential id.
6. Build the attestation object as canonical CBOR (a small encoder with known-answer tests
   against WebAuthn §16.2's `none`/ES256 example and an independent verifier):
   `{ "fmt": "none", "attStmt": {}, "authData": bytes }`, `authData` = SHA-256(rpId) ‖ flags
   (UP | UV | BE | AT) ‖ signCount 0 (4 bytes) ‖ AAGUID (16 zero bytes) ‖ credential-id length
   (2 bytes, big-endian) ‖ credential id ‖ COSE_Key `{1: 2, 3: -7, -1: 1, -2: x, -3: y}`
   (x and y 32 bytes each).
7. Under the **AutoFill lock** (below): recheck that the index generation read in step 1 is still
   current; write the outbox file and the pending entry; save the pending identity. Any failure,
   or a changed generation, cancels the registration: it is never completed unsaved.
8. `completeRegistrationRequest(using: ASPasskeyRegistrationCredential(relyingParty:clientDataHash:credentialID:attestationObject:))`.

## Getting a new passkey into the vault

The extension cannot write the vault: it does not run the engine (autofill.md, "the
constraint"). A new passkey reaches the vault through the app, and stays usable on this phone
until then.

### The AutoFill lock

One advisory file lock in the App Group (`autofill.lock`, `flock`) is the commit boundary
between the two processes. The app holds it for the whole of each publish and each invalidation;
the extension holds it for registration step 7. A publish therefore either sees a registration's
files and imports them, or runs entirely before step 7, in which case step 7 sees the new
generation and cancels. Tests cover registration racing publish, opt-out and vault switch.

### Keys

- **Index box key.** The app already draws it per generation (autofill.md). It also keeps a
  copy of the current and previous generation's box key as app-only keychain items
  (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, no access group), so it can verify what the
  extension wrote without a Face ID prompt.
- **Outbox key pair** (X25519), created when AutoFill is turned on. Its private key is an
  app-only keychain item named by key id (the first 16 bytes of SHA-256 of the raw public key);
  its public key and key id sit in the AutoFill index header, so the existing header tag
  authenticates them. Private keys are kept by key id until no outbox or quarantined file
  references them; a new pair is drawn only when AutoFill is turned on again or the AutoFill
  vault changes. Nothing is discarded while a file could still need it.

### Files

Every file the extension writes in `outbox/` and `pending/` is canonical CBOR, named by a
random UUID, written staged and renamed, with complete file protection.

Outbox file:

```
{ 1: version (1), 2: vault id, 3: outbox key id, 4: rpId, 5: credentialId (bytes),
  6: createdAt, 7: index generation,
  8: encapsulated key (bytes), 9: ciphertext (bytes), 10: origin tag (bytes) }
```

- `ciphertext` = HPKE base mode (X25519 / HKDF-SHA256 / AES-256-GCM,
  `HPKE.Sender.seal(_:authenticating:)`), info = `"vault/passkey-outbox/v1"`, associated data =
  the canonical CBOR of keys 1–7, plaintext = the whole passkey record.
- `origin tag` = HMAC-SHA256 over the canonical CBOR of keys 1–9, key =
  HKDF(box key of generation 7, `"vault/passkey-outbox/origin/v1"`). HPKE base mode does not
  authenticate the sender (RFC 9180 §5.1); the tag proves the file was written by an extension
  session that passed Face ID to read that generation's key. The extension's exclusion check
  verifies the tag before trusting keys 4–5.

Pending entry (`pending/<uuid>`), the same record sealed for the extension:
`{ 1: version, 2: vault id, 3: index generation, 4: rpId, 5: credentialId, 6: display box,
7: secret box }`, with boxes exactly as for an index passkey entry (AES-256-GCM under the
generation's box key, random 96-bit nonce per box, additional data binding generation, rpId and
credential id). Pending entries are readable only while their generation is current.

**Pending identity.** At step 7 the extension also calls
`ASCredentialIdentityStore.saveCredentialIdentities(_:)` with an `ASPasskeyCredentialIdentity`
whose record identifier is `pending:<uuid>`, so the QuickType path can reach the new passkey
before the app opens. The next publish replaces every identity, so the pending one is removed
when the passkey moves into the index.

### Import

At unlock of the AutoFill vault, under the AutoFill lock, before the post-unlock sync (so the
new item is pushed in that sync) and before the publish:

1. For each outbox file: verify the origin tag with the stored box key of its generation; open
   the HPKE ciphertext with the private key for its key id; parse the record. Any failure
   (unknown generation or key id, bad tag, failed open, unparseable record, vault id mismatch)
   moves the file to `outbox/quarantine/`, shown in Settings, never retried in a loop.
2. **Consumed credentials.** The app keeps every imported credential id in an app-only list
   that is never trimmed. A file whose credential id is on it is deleted unopened, which stops
   a replay or a post-crash retry from re-creating a passkey the user deleted. A live item with
   the same credential id (a crash between add and list update) is also treated as consumed.
3. Import only while `deviceActive` is true; otherwise leave the file for a later unlock.
4. `add --type login --field-stdin` with `title`, `username`, `url` and `passkey`, values off
   argv as today; record the credential id as consumed; delete the outbox and pending files.
5. The publish that follows puts the passkey in the index and its identity in the store.

Quarantined files for another vault are retried when that vault is unlocked as the AutoFill
vault, using its kept private key. A registration the site rejected after the extension
completed leaves a passkey the site does not know; it never matches an `allowedCredentials`
list or an identity the site requests, and the user can delete it.

Risk accepted for v1: if the app is deleted before it imports an outbox file, that passkey is
lost while the site keeps its public key.

## Changes to autofill.md

- Index entries gain `kind` (`password`, `otp`, `passkey`) and the passkey fields above.
- The index header gains the outbox public key and key id.
- The app keeps app-only copies of the current and previous box keys.
- Publish and invalidation take the AutoFill lock.

## Threat model change (beyond autofill.md)

| Asset                                | With passkeys                                                                                                              |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------- |
| Passkey private keys                 | In the vault and synced; in the index's secret box behind Face ID on this phone; hidden on every client                    |
| A passkey not yet imported           | In the App Group: sealed to an app-only key (outbox) and under the index box key (pending entry)                           |
| Forged or replayed outbox files      | Rejected: the origin tag needs a box key only a Face ID-gated session or the app holds; consumed ids are never re-imported |
| Relying party ids and credential ids | In iOS's identity store and the index's cleartext fields, like hostnames                                                   |
| User names and user handles          | In iOS's identity store (Apple requires them there); sealed in the index                                                   |
| Phishing                             | The relying party id comes from iOS (the browser's or app's verified domain), never from page content                      |

Software keys are less hardware-bound than Secure Enclave keys, the same trade every syncing
passkey provider makes.

## What changes where

- `swift/`: the export includes the `passkey` record; CLI `get` redacts it, `edit` refuses it,
  `run` and `proxy` refuse references to it.
- `macos/` and `linux/`: hide the field and make passkey items read-only.
- `ios/`: `ProvidesPasskeys` in the extension and app; the passkey identity, assertion and
  registration code and the CBOR encoder (with known-answer tests) in the extension; the
  AutoFill lock, outbox, pending entries and pending identities; the importer with its
  consumed-credential list; the reserved `passkey` field, "current" and "replaced" passkeys in
  the app.
- No engine, storage, auth-log, crypto-primitive, sync or test-vector change.

## Unverified

- That Safari on iOS 26 offers a third-party provider for passkey registration when the page
  asks for a platform authenticator, and discoverable (usernameless) sign-in, against two real
  relying parties on a TestFlight build.
- That the passkey sheet offers this provider for a pending passkey saved with
  `saveCredentialIdentities(_:)` right after registration.
- Acceptance of `none` attestation with a zero AAGUID by those sites.
- That the DER signature verifies in an independent WebAuthn verifier; this is a test in the
  build, not just a plan.
