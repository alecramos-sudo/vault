# Passkeys on iPhone: design addition

Status: proposal, final revision after three council rounds (see the end). Nothing here is built. It extends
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
  `add` and `edit` refuse to set it; `rm` and `edit` by title refuse any item with a `passkey`
  field and require `--id`. Password-equivalent paths that do return it, named as such:
  `get --field passkey` (like `--field password`) and `autofill-export` (the app's own feed).
  The one writer is a dedicated `passkey-import` command that reads the record from stdin and
  is used only by the iPhone importer. `vault run` and `proxy` refuse the field on **both**
  resolver paths, the explicit `vault://…/passkey` reference and the implicit by-name lookup
  (`Resolve.swift:17-32`), on every box.
- **iPhone app:** `passkey` is a reserved key like `totp` and `title`: hidden, not editable,
  shown as "Passkey for example.com · created 12 Dec 2026", with Delete Passkey acting on the
  item id.
- **Mac app and Linux app:** both still address items by title for detail, edit and delete
  (`macos/vault/AppState.swift:138`, `:177`, `:188`;
  `linux/vaultui/src/processvaultclient.cpp:304`, `:464`, `:502`). On any item with a
  `passkey` field they hide the field, show the item read-only ("Passkey for example.com, managed
  on iPhone"), and disable Edit and Delete. Every desktop mutation (edit, delete) passes the
  displayed item's id once the item-id PR lands, and until then refuses when the title matches
  more than one live item, so a sync that changes which item a title resolves to can never turn
  Delete on an ordinary login into deleting a passkey.

## Signing in (assertion)

`ProvidesPasskeys` is declared beside `ProvidesPasswords` and `ProvidesOneTimeCodes` in the
`ASCredentialProviderExtensionCapabilities` of both the extension and the containing app, as
Apple's registration documentation asks.

**Index entries.** Each index entry gains a `kind`: `password` (autofill.md's password
entry), `otp` (its one-time-code entry) or `passkey`, and `kind` joins the boxes' additional
data. A login with a password and a passkey yields separate entries: the password entry follows
autofill.md's rules (left out while its passwords conflict); the passkey entry is independent.
A passkey entry has cleartext `rpId` and `credentialId` (bound into both boxes' additional
data); its display box holds title, user name, user handle, `createdAt` and the `backedUp` bit;
its secret box holds the private and public keys.

**Suggestions.** One `ASPasskeyCredentialIdentity(relyingPartyIdentifier:userName:credentialID:userHandle:recordIdentifier:)`
per **current** passkey (below), record identifier = item id, in the same single
`replaceCredentialIdentities(_:)` call as passwords and codes.

**QuickType path,** `prepareInterfaceToProvideCredential(for:)` with an
`ASPasskeyCredentialRequest`: the autofill.md header, generation, expiry and Face ID checks;
a record identifier `pending:<uuid>` opens that pending entry (below) instead of an index entry,
with the same checks plus its generation;
the request's relying party must equal the entry's `rpId` exactly and its credential id must
match; `supportedAlgorithms` is not checked, because the SDK documents it as "empty for
assertion requests" (`ASPasskeyCredentialRequest.h:65`); the credential's own algorithm, ES256,
is used.

**Picker path,** `prepareCredentialList(for:requestParameters:)`: after Face ID and the header
checks, list passkey entries (index and pending) whose `rpId` equals
`requestParameters.relyingPartyIdentifier` exactly. With an empty `allowedCredentials`, list
only **current** passkeys; with a non-empty one, list every live passkey whose credential id is
in it, current or replaced, because the site has named the credential it accepts (WebAuthn
§6.3.3 step 3). On selection, recheck both, then sign over `requestParameters.clientDataHash`.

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
**and** another active device holds a key grant for the epoch the item was written under (the
export reports this from the locally verified grants; rotation may skip a device it cannot
grant to, `VaultEngine.swift:449-458`). When the export cannot tell, the bit stays clear. A
relay alone is not a backup: it stores ciphertext and holds no keys, so a single-device vault that loses its phone
loses the passkey (WebAuthn §6.1.3). signCount is always 0, which WebAuthn allows and syncing
providers use.

**One current passkey per account.** WebAuthn §6.3.2 keys credentials by `(rpId, userHandle)`
and a new registration replaces the old one. The app does the same without deleting anything a
site might still rely on: among live and pending passkeys with the same `(rpId, userHandle)`,
the one with the newest `createdAt` (ties broken by the larger credential id, bytewise) is
**current**; it alone gets a suggestion and appears in the empty-allow-list picker. Older ones
stay as items, shown in the app as "Replaced passkey for example.com · created …" for the user
to delete, and still sign when a site names them in `allowedCredentials`.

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
   current; write the outbox file and the pending entry under names ending `.incomplete`; save
   the pending identity; then rename both files to their final names. Any failure, or a changed
   generation, deletes the `.incomplete` files and cancels the registration: it is never
   completed unsaved, and a cancelled one never reaches the vault. The importer ignores and
   deletes `.incomplete` files, which only a crash inside step 7 leaves behind.
8. `completeRegistrationRequest(using: ASPasskeyRegistrationCredential(relyingParty:clientDataHash:credentialID:attestationObject:))`.

## Getting a new passkey into the vault

The extension cannot write the vault: it does not run the engine (autofill.md, "the
constraint"). A new passkey reaches the vault through the app, and stays usable on this phone
until then.

### The AutoFill lock

One advisory file lock in the App Group (`autofill.lock`, `flock`) is the commit boundary
between the two processes. The app holds it for each import-and-publish and each invalidation,
never across a sync or a KDF it can do before taking it; the extension holds it for registration
step 7, through the completion of `saveCredentialIdentities`. Every publish that has the
passphrase **drains the outbox first** (Import, below), under the same lock hold. A publish
therefore either imports a registration's files or runs entirely before step 7, in which case
step 7 sees the new generation and cancels.

Holding a file lock in a shared container while suspended gets the process terminated
(`0xdead10cc`, TN2408). The app wraps every hold in a background-task assertion and releases
before it ends; the extension takes the lock non-blocking, retries for at most two seconds, then
cancels the registration with "Try again". Tests cover registration racing publish, opt-out,
vault switch and an app backgrounded mid-publish.

### Keys

- **Origin keys, not box keys.** For each generation the app derives the **origin key** =
  HKDF(box key, `"vault/passkey-outbox/origin/v1"`) when it publishes, and keeps it as an
  app-only keychain item named by vault id and generation
  (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, no access group). An origin key verifies tags
  and opens nothing, so the Face ID gate on the index is unchanged; the app never keeps a copy of
  a box key. Origin keys are kept until no outbox, pending or quarantined file names their
  generation.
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
{ 1: version (uint, 1), 2: vault id (text), 3: outbox key id (bytes, 16), 4: rpId (text),
  5: credentialId (bytes), 6: createdAt (text, RFC 3339), 7: index generation (uint),
  8: encapsulated key (bytes, 32), 9: ciphertext (bytes), 10: origin tag (bytes, 32) }
```

Readers reject any file over 16 KB before reading it, and stop after 256 files per directory.
A fixture test pins the exact bytes of a sample outbox and pending file.

- `ciphertext` = HPKE base mode (X25519 / HKDF-SHA256 / AES-256-GCM,
  `HPKE.Sender.seal(_:authenticating:)`), info = `"vault/passkey-outbox/v1"`, associated data =
  the canonical CBOR of keys 1–7, plaintext = the whole passkey record.
- `origin tag` = HMAC-SHA256 over the canonical CBOR of keys 1–9, key = the origin key of
  generation 7. HPKE base mode does not
  authenticate the sender (RFC 9180 §5.1); the tag proves the file was written by an extension
  session that passed Face ID to read that generation's key. The extension's exclusion check
  reads credential ids from pending entries, whose boxes it opens with the current box key, and
  from outbox files only after verifying their tag.

Pending entry (`pending/<uuid>`), the same record sealed for the extension:
`{ 1: version, 2: vault id, 3: index generation, 4: rpId, 5: credentialId, 6: display box,
7: secret box }`, with boxes exactly as for an index passkey entry (AES-256-GCM under the
generation's box key, random 96-bit nonce per box, additional data binding generation, rpId and
credential id). Pending entries are readable only while their generation is current.

**Pending identity.** When `ASCredentialIdentityStore.getState` reports
`supportsIncrementalUpdates`, step 7 also calls `saveCredentialIdentities(_:)` with an
`ASPasskeyCredentialIdentity` whose record identifier is `pending:<uuid>`, and
`removeCredentialIdentities(_:)` for the identity of the passkey it replaces as current, so the
one-current rule holds before the next publish. Without incremental updates it saves nothing
and the new passkey is reachable from the picker only until the next publish; Apple asks for the
whole set in that case, which only the app has. The next publish replaces every identity.

### Import

At the start of every publish that has the AutoFill vault's passphrase (unlock, add, edit,
delete, sync attempt), under the AutoFill lock. At unlock this runs before the post-unlock sync,
so the new item is pushed in that sync.

1. **Consumed credentials first.** The app keeps every imported credential id in an app-only
   list that is never trimmed. A file whose tagged credential id (key 5, after the tag check) is
   on it, or matches a live item's credential id (a crash between add and list update), is
   deleted with its pending entry, which stops a replay or a post-crash retry from re-creating a
   passkey the user deleted.
2. For each remaining outbox file: verify the origin tag with the origin key of its generation;
   open the HPKE ciphertext with the private key for its key id; parse the record. Any failure
   (unknown generation or key id, bad tag, failed open, unparseable record) moves the file to
   `outbox/quarantine/`, shown in Settings. A file for another vault is moved to quarantine
   without being opened.
3. Import only while `deviceActive` is true; otherwise leave the file for a later publish.
4. `passkey-import` with `title`, `username`, `url` and the record on stdin; record the
   credential id as consumed; delete the outbox and pending files.
5. The publish continues and puts the passkey in the index and its identity in the store.

**Quarantine retry rule.** At each unlock of a vault as the AutoFill vault, files in quarantine
whose vault id (key 2) names it are moved back once and imported by the steps above, using the
kept private and origin keys for their key id and generation. A file that fails again stays in
quarantine until the user deletes it in Settings. A registration the site rejected after the extension
completed leaves a passkey the site does not know; it never matches an `allowedCredentials`
list or an identity the site requests, and the user can delete it.

Risk accepted for v1: if the app is deleted before it imports an outbox file, that passkey is
lost while the site keeps its public key.

## Changes to autofill.md

- Index entries gain `kind` (`password`, `otp`, `passkey`) and the passkey fields above.
- The index header gains the outbox public key and key id.
- The app keeps app-only origin keys per generation (never box keys).
- Every publish with the passphrase drains the outbox first; publish and invalidation take
  the AutoFill lock under a background-task assertion.

## Threat model change (beyond autofill.md)

| Asset                                | With passkeys                                                                                                                      |
| ------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------- |
| Passkey private keys                 | In the vault and synced; in the index's secret box behind Face ID on this phone; hidden on every client                            |
| A passkey not yet imported           | In the App Group: sealed to an app-only key (outbox) and under the index box key (pending entry)                                   |
| Forged or replayed outbox files      | Rejected: the origin tag needs a key derived from a box key only a Face ID-gated session reads; consumed ids are never re-imported |
| Relying party ids and credential ids | In iOS's identity store and the index's cleartext fields, like hostnames                                                           |
| User names and user handles          | In iOS's identity store (Apple requires them there); sealed in the index                                                           |
| Phishing                             | The relying party id comes from iOS (the browser's or app's verified domain), never from page content                              |

Software keys are less hardware-bound than Secure Enclave keys, the same trade every syncing
passkey provider makes.

## What changes where

- `swift/`: the export includes the `passkey` record and the grant facts for `backedUp`; CLI
  `get` redacts it, `add` and `edit` refuse it, `rm`/`edit` by title refuse passkey items, `run`
  and `proxy` refuse it on both resolver paths; a `passkey-import` command for the importer.
- `macos/` and `linux/`: hide the field, make passkey items read-only, and mutate by id or refuse
  ambiguous titles.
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

## Council review

Three read-only rounds, three seats each.

| Seat                     | Round 1  | Round 2    | Round 3  |
| ------------------------ | -------- | ---------- | -------- |
| Muse (muse-wonder-1.0)   | 5/10 FIX | 7/10 FIX   | 8/10 FIX |
| Astra (gpt-6.2-astra)    | 5/10 FIX | 6.5/10 FIX | 7/10 FIX |
| Fable (claude-fable-5-2) | 6/10 FIX | 7.5/10 FIX | 8/10 FIX |

Round 3's findings are folded into this revision without a fourth round. Still to prove on a
device: Safari offering this provider for registration and discoverable sign-in, the pending
identity being offered right after registration, real sites accepting `none` attestation, and
the DER signature in an independent verifier.
