# Passkeys on iPhone: design addition

Status: proposal, revised after council round 1. Nothing here is built. It extends
[autofill.md](autofill.md) (the AutoFill index, its keys, publish order and extension flows)
and changes none of its decisions.

## Goal

The AutoFill extension creates and uses passkeys (WebAuthn public-key credentials) for
websites and apps, alongside passwords and one-time codes. Passkeys live in the vault and sync
like any item. Out of scope for v1: using passkeys from the Mac or Linux apps (they only hide
them, below), cross-device (hybrid/QR) sign-in, attestation other than `none`, large-blob and
PRF extensions, credential-update reports, and importing passkeys from other managers.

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
own HLC (`CRDT.swift:107-108`, `:166-175`), so six separate fields could merge into a credential
id from one write and a private key from another, which no site would accept, silently. One
value cannot tear. The record is immutable: re-registering creates a new item, and removing a
passkey tombstones its item (tombstones are never cleared, `CRDT.swift:137-139`). The stored
public key is checked against the private key before every signature; a mismatch or a record
that fails to parse is treated as "no passkey", never a crash.

No engine or storage change: fields are an opaque map, and the item's type stays `login`.
The item's `title` is `<rpId>` and its `username` is the record's `userName`; `url` is
`https://<rpId>`. Passkey eligibility in AutoFill keys on the record's `rpId`, not on `url`,
and does not depend on the item having a password or on password conflicts.

### Hiding the key on every client (ships first)

The record holds a private key, so no client may show, copy or hand-edit it. Before any build
can create a passkey:

- **CLI:** `get` redacts the `passkey` field in text and JSON (`passkey: <passkey for
example.com>`); `edit` refuses to set `passkey`. `get --field passkey` is the explicit
  password-equivalent path, as `--field password` is today.
- **iPhone app:** `passkey` is a reserved key like `totp` and `title`: hidden from plain fields,
  not editable, shown as "Passkey for example.com" with a Delete Passkey action (which deletes
  the item).
- **Mac app:** the detail view hides `passkey` and its editor never writes it back
  (`macos/vault/VaultMainView.swift` renders every field and saves every row today).
- **Linux app:** the same in `linux/vaultui/src/backend.cpp` (it masks only `totp` today).

Clients already installed before this ships would show the raw field. Passkeys can only be
created from the iPhone, so the iPhone build that creates them requires the hiding changes to
be merged first; the README tells anyone running older desktop builds to update.

## Signing in (assertion)

Declared with `ProvidesPasskeys` beside `ProvidesPasswords` and `ProvidesOneTimeCodes`.

- The export (autofill.md) includes the `passkey` record of passkey items.
- Index entry for a passkey item: cleartext `rpId` and `credentialId` (bound into both boxes'
  additional data, as hostname and username are for passwords); the display box holds title,
  user name and user handle; the secret box holds the private and public keys. The user handle
  stays sealed in the index (iOS's identity store still receives it, because
  `ASPasskeyCredentialIdentity` requires it).
- One `ASPasskeyCredentialIdentity(relyingPartyIdentifier:userName:credentialID:userHandle:recordIdentifier:)`
  per passkey item, in the same single `replaceCredentialIdentities(_:)` call.
- **QuickType path,** `prepareInterfaceToProvideCredential(for:)` with an
  `ASPasskeyCredentialRequest`: the autofill.md header, generation, expiry and Face ID checks;
  verify the request's relying party equals the entry's `rpId` exactly and its credential id
  matches; do **not** check `supportedAlgorithms`, which the SDK documents as "empty for
  assertion requests" (`ASPasskeyCredentialRequest.h:65`); use ES256, the algorithm the
  credential was created with.
- **Picker path,** `prepareCredentialList(for:requestParameters:)`: after Face ID and the header
  checks, list only entries whose `rpId` equals `requestParameters.relyingPartyIdentifier`
  exactly and, when `allowedCredentials` is non-empty, whose credential id is in it. On
  selection, recheck both, then sign over `requestParameters.clientDataHash`.
- **Both paths build the same bytes:**
  - `authenticatorData` = SHA-256(UTF-8 rpId) (32) ‖ flags (1) ‖ signCount (4, big-endian, 0);
  - flags = UP | UV | BE, plus BS when the credential is known to be backed up (below);
  - signature = ES256 over `authenticatorData ‖ clientDataHash`, ASN.1 DER-encoded
    (`P256.Signing.PrivateKey.signature(for:).derRepresentation`), as WebAuthn §6.5.6 requires
    for ES256;
  - `completeAssertionRequest(using: ASPasskeyAssertionCredential(userHandle:relyingParty:signature:clientDataHash:authenticatorData:credentialID:))`,
    with the user handle and credential id base64url-decoded to raw bytes.
- `provideCredentialWithoutUserInteraction` keeps cancelling with `userInteractionRequired`:
  no passkey is ever created or used without Face ID.

**Backup state.** BE (backup eligible) is always set: the key is a syncing credential. BS
(backed up) is set only once the passkey is known to exist off this phone: the item was in the
vault before the last successful sync **and** the vault has another active device or a relay.
A freshly created passkey reports BS clear until then. signCount is always 0, which WebAuthn
allows and syncing providers use.

## Creating a passkey (registration)

Entry point: `prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest)`,
cast to `ASPasskeyCredentialRequest`.

1. Face ID, and require a readable, unexpired index of the AutoFill vault (autofill.md header
   checks). Without one, cancel with "Open Vault first".
2. Require ES256 (-7) in `supportedAlgorithms` (non-empty for registration); otherwise cancel.
3. **Excluded credentials** (iOS 18+): if any id in `excludedCredentials` matches a credential id
   for this `rpId` in the index or in a pending outbox entry, cancel with
   `ASExtensionError.matchedExcludedCredential`. There is no other duplicate rule: a new
   registration for the same account is allowed, as WebAuthn §6.3.2 does.
4. Take user name and user handle from the request's `credentialIdentity`.
5. Generate `P256.Signing.PrivateKey()` in memory (software, because it must sync; never the
   Secure Enclave) and a 32-byte random credential id.
6. Build the attestation object, encoded as canonical CBOR by a small encoder with known-answer
   tests against the WebAuthn spec's examples and an independent verifier:
   `{ "fmt": "none", "attStmt": {}, "authData": bytes }`, where `authData` = SHA-256(rpId) ‖
   flags (UP | UV | BE | AT) ‖ signCount 0 (4 bytes, big-endian) ‖ AAGUID (16 zero bytes) ‖
   credential-id length (2 bytes, big-endian) ‖ credential id ‖ COSE_Key
   `{1: 2, 3: -7, -1: 1, -2: x (32 bytes), -3: y (32 bytes)}`.
7. Write the passkey to the outbox and the pending index (below). Any failure there cancels the
   registration; it is never completed unsaved.
8. `completeRegistrationRequest(using: ASPasskeyRegistrationCredential(relyingParty:clientDataHash:credentialID:attestationObject:))`.

## Getting a new passkey into the vault: the outbox

The extension cannot write the vault: it does not run the engine (autofill.md, "the
constraint"). A new passkey reaches the vault through the app, and stays usable on this phone
until then.

### Keys

- The app creates an **outbox key pair** (X25519) when AutoFill is turned on: the private key
  as an app-only keychain item (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, no access group;
  the extension has a different app id and cannot read it), the public key carried in the
  AutoFill index **header**, so the existing header tag authenticates it. A key in a
  tamperable file would let anyone who can write the App Group read new passkeys.
- The pair is never rotated while the outbox is non-empty. It is replaced only when AutoFill is
  turned off and on again or the AutoFill vault changes, after the outbox has been drained or
  quarantined.

### Files

One file per passkey in `outbox/`, named by a random UUID, written staged and renamed, with
complete file protection:

```
plain, authenticated:  format version, vault id, outbox key id, rpId, credentialId, createdAt
sealed (HPKE base mode, X25519 / HKDF-SHA256 / AES-256-GCM, info = "vault/passkey-outbox/v1",
        aad = the plain part):  encapsulated key ‖ ciphertext of the whole passkey record
```

The plain part lets the extension's excluded-credential check (step 3) and its "Open Vault to
finish saving the passkey for example.com" notice see pending passkeys without decrypting them.

### Usable before import

Alongside the outbox file, the extension writes a **pending entry**: the same record sealed into
display and secret boxes under the current index's box key (the extension already holds the
index key after Face ID), with additional data that binds it to the current index generation.
Pending entries are listed and signed exactly like index entries, so `create()` followed at once
by `get()` works with the app closed. They are readable only while that generation is current;
the next publish imports the outbox first, so the passkey moves into the index in the same step.

### Import

At unlock of the AutoFill vault, before the post-unlock sync (so the new item is pushed in that
same sync), and before the publish:

1. Skip files whose vault id or outbox key id doesn't match; move them to `outbox/quarantine/`
   and show them in Settings instead of retrying forever.
2. Open each file. If the vault already holds an item whose `passkey` record has the same
   `credentialId`, the file is a replay or a retry after a crash: delete it and continue. This
   makes import idempotent; `add` alone always mints a new item id (`VaultEngine.swift:415`).
3. Import only while `deviceActive` (autofill.md) is true; otherwise quarantine.
4. `add --type login --field-stdin` with `title`, `username`, `url` and `passkey`, values off
   argv as today.
5. Delete the outbox file and its pending entry only after the add returns, then let the publish
   put the passkey in the index.

A registration the site rejected after the extension completed leaves a passkey the site does
not know; it is harmless (it never matches an `allowedCredentials` list or a QuickType identity
the site requests) and the user can delete it. Passkeys pending when AutoFill is turned off or
the vault changes are imported first if the app is unlocked; otherwise they are quarantined and
shown.

Risk accepted for v1: if the app is deleted before it imports an outbox file, that passkey is
lost while the site keeps its public key. Pending keys sit under the index's Face ID gate (the
pending entry) and the device lock (the outbox file).

## Threat model change (beyond autofill.md)

| Asset                                | With passkeys                                                                                             |
| ------------------------------------ | --------------------------------------------------------------------------------------------------------- |
| Passkey private keys                 | In the vault and synced; in the index's secret box behind Face ID on this phone; redacted on every client |
| A passkey not yet imported           | In the App Group: sealed to an app-only key (outbox) and under the index key (pending entry)              |
| Relying party ids and credential ids | In iOS's identity store and the index's cleartext fields, like hostnames                                  |
| User names and user handles          | In iOS's identity store (Apple requires them there); sealed in the index                                  |
| Phishing                             | The relying party id comes from iOS (the browser's or app's verified domain), never from page content     |

Software keys are less hardware-bound than Secure Enclave keys, the same trade every syncing
passkey provider makes (iCloud Keychain, 1Password, Bitwarden).

## What changes where

- `swift/`: the export includes the `passkey` record; CLI `get` redacts it and `edit` refuses it.
- `macos/` and `linux/`: hide and never write back the `passkey` field.
- `ios/`: `ProvidesPasskeys`; the passkey identity, assertion and registration code and the CBOR
  encoder (with tests) in the extension; the outbox, pending entries and the importer; the
  reserved `passkey` field and "Passkey for …" in the app.
- No engine, storage, auth-log, crypto-primitive, sync or test-vector change.

## Unverified

- That Safari on iOS 26 offers a third-party provider for passkey registration when the page
  asks for a platform authenticator, and discoverable (usernameless) sign-in, against two real
  relying parties on a TestFlight build.
- Acceptance of `none` attestation with a zero AAGUID by those sites.
- That the DER signature verifies in an independent WebAuthn verifier (planned as a test).
