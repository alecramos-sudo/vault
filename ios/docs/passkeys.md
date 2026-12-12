# Passkeys on iPhone: design addition

Status: proposal for council review. Nothing here is built. It extends
[autofill.md](autofill.md) (the AutoFill index, its keys, publish order and extension flows)
and changes none of its decisions.

## Goal

The AutoFill extension creates and uses passkeys (WebAuthn public-key credentials) for
websites and apps, alongside passwords and one-time codes. Passkeys live in the vault and sync
like any item. Out of scope for v1: passkeys on the Mac app, cross-device (hybrid/QR) sign-in
initiated from another device, attestation other than `none`, large-blob and PRF extensions,
and importing passkeys from other managers.

## Where a passkey lives

A passkey is stored on a `login` item as reserved fields. No new item type, no engine or
storage change: the engine stores fields as an opaque map, and an unknown or absent type
already reads as `login` (`CRDT.swift:142`).

| Field                  | Value                                                                         |
| ---------------------- | ----------------------------------------------------------------------------- |
| `passkey.rpId`         | relying party id, e.g. `example.com`                                          |
| `passkey.credentialId` | base64url, 32 random bytes                                                    |
| `passkey.userHandle`   | base64url, as given by the site                                               |
| `passkey.userName`     | the account name the site gave                                                |
| `passkey.key`          | base64 of the P-256 private key (`P256.Signing.PrivateKey.rawRepresentation`) |
| `passkey.createdAt`    | ISO 8601                                                                      |

`url` is set to `https://<rpId>` when empty, and `username` to `passkey.userName` when
empty, so the item behaves like any login. One item holds at most one passkey; a second
passkey for the same site is a second item. An item can carry a password and a passkey.

`passkey.key` is a secret on a par with a password: the app never shows it, `get` and `edit`
in the app hide every `passkey.*` field, and the CLI prints it only where it prints passwords
today. The Mac app ignores the fields until it supports passkeys.

## Signing in (assertion)

Declared with `ProvidesPasskeys` beside `ProvidesPasswords` and `ProvidesOneTimeCodes`.

- The export (autofill.md) adds the five passkey fields of eligible items. A passkey item is
  eligible even without a password.
- The index entry's secret box gains `passkey.key`; the cleartext suggested fields gain
  `rpId`, `credentialId` and `userHandle`, which iOS's identity store also holds. They are
  bound into both boxes' additional data like hostname and username.
- One `ASPasskeyCredentialIdentity(relyingPartyIdentifier:userName:credentialID:userHandle:recordIdentifier:)`
  per passkey item, in the same single `replaceCredentialIdentities(_:)` call.
- `prepareInterfaceToProvideCredential(for:)` with an `ASPasskeyCredentialRequest`: the
  same header, generation, expiry and Face ID checks as a password fill; verify the request's
  relying party and credential id match the entry and that ES256 (-7) is in
  `supportedAlgorithms`; then build
  - `authenticatorData` = SHA-256(rpId) ‖ flags ‖ signCount, with flags UP | UV | BE | BS
    (user present; user verified by Face ID; backup-eligible and backed up, because the key
    syncs) and signCount 0, as synced passkeys use;
  - signature = ES256 over `authenticatorData ‖ clientDataHash`, DER-encoded
    (`P256.Signing.PrivateKey.signature(for:).derRepresentation`);
  - `completeAssertionRequest(using: ASPasskeyAssertionCredential(userHandle:relyingParty:signature:clientDataHash:authenticatorData:credentialID:))`.
- `prepareCredentialList(for:requestParameters:)` (the picker with passkey parameters):
  list matching passkey entries from display boxes after Face ID, as for passwords.
- `provideCredentialWithoutUserInteraction` keeps cancelling with `userInteractionRequired`.

Signing uses CryptoKit's P-256 (OS crypto). The extension links no engine code for this.

## Creating a passkey (registration)

`prepareInterfaceForPasskeyRegistration(_:)` with an `ASPasskeyCredentialRequest`:

1. Face ID, and require ES256 in `supportedAlgorithms`; otherwise cancel.
2. Refuse when this vault already holds a passkey for the same relying party and user handle
   (from the index), so a site cannot silently gain a second credential.
3. Generate `P256.Signing.PrivateKey()` in memory (a software key, because it must sync; never
   the Secure Enclave), and 32 random bytes as the credential id.
4. Build the attestation object with format `none`: `authData` = SHA-256(rpId) ‖ flags (UP |
   UV | BE | BS | AT) ‖ signCount 0 ‖ attested credential data (AAGUID of 16 zero bytes,
   credential id length and id, COSE EC2 public key: kty 2, alg -7, crv 1, x, y), CBOR-encoded.
5. Put the new passkey in the **outbox** (below), then
   `completeRegistrationRequest(using: ASPasskeyRegistrationCredential(relyingParty:clientDataHash:credentialID:attestationObject:))`.

The extension cannot write the vault: it does not run the engine (autofill.md, "the
constraint"). So the new passkey reaches the vault through the app:

### The outbox

- The app holds an **outbox key pair**: an X25519 private key as an app-only keychain item
  (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, no access group, so the extension cannot
  read it), and its public key in the App Group container, tagged with the AutoFill vault id.
- The extension seals each new passkey (all six fields) to that public key with HPKE
  (CryptoKit `HPKE.Sender`, ciphersuite X25519 / HKDF-SHA256 / AES-GCM-256, info =
  `"vault/passkey-outbox/v1" ‖ vault id`) and writes it as one file per passkey in
  `outbox/` (complete file protection, staged write and rename). It never writes the index.
- At every unlock of the AutoFill vault, before the post-sync publish, the app opens each
  outbox file, checks its vault id, adds the passkey with `add --field-stdin` (values off
  argv, as today), deletes the file only after the add succeeds, then publishes, which puts the
  passkey in the index and the identity store.
- A passkey therefore signs in from AutoFill once the app has opened after it was created.
  The site already has a signed-in session from registration, so this matters only if you sign
  out before opening the app. The extension says "Open Vault to finish saving this passkey"
  when an outbox file is waiting.

Risk accepted for v1: if the app is deleted before it imports an outbox file, that passkey is
lost while the site keeps its public key. The extension's confirmation screen says the passkey
is saved to Vault on next open.

## Threat model change (beyond autofill.md)

| Asset                         | With passkeys                                                                                                                                 |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Passkey private keys          | Same as passwords: in the vault, synced, and in the index's secret box behind Face ID on this phone                                           |
| A passkey not yet imported    | In the App Group, sealed to a key only the app can read; lost if the app is deleted first                                                     |
| Relying party ids, user names | In iOS's identity store and the index's cleartext suggested fields, like hostnames and usernames                                              |
| Phishing                      | The relying party id comes from iOS (the browser or app's verified domain), never from page content, so a passkey only signs for its own site |

Software keys are less hardware-bound than Secure Enclave keys, the same trade every syncing
passkey provider makes (iCloud Keychain, 1Password, Bitwarden).

## What changes where

- `ios/`: `ProvidesPasskeys` in the extension's Info.plist; the passkey identity, assertion
  and registration code in the extension; the outbox writer (extension) and importer (app);
  the app hides `passkey.*` fields and shows "Passkey for <rpId>" on the item instead.
- `swift/`: the export command includes the `passkey.*` fields. No engine, storage, auth-log,
  crypto-primitive, sync or test-vector change.

## Unverified

- That Safari on iOS 26 offers a third-party provider for passkey registration when the page
  asks for a platform authenticator (expected, per Apple's provider docs).
- Whether iOS supplies the site's `excludeCredentials` list to the provider; step 2 covers the
  same-account case from the index either way.
- Interoperability of the `none` attestation and zero AAGUID with a few real sites, tested
  with a TestFlight build.
