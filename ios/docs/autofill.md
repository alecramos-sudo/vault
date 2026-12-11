# Password AutoFill on iPhone: design

Status: proposal, revised after council round 1. Nothing here is built.

## Goal

Make the iPhone app a password AutoFill provider. It appears in the password bar above the
keyboard in Safari and in other apps' login fields, fills a username and password, and fills
one-time codes on iOS 18+. Saving new passwords from AutoFill, passkeys, more than one
AutoFill vault, and iPad or Mac AutoFill are out of scope for v1.

## The constraint that decides the design

An AutoFill provider is an app extension (`ASCredentialProviderViewController`). iOS gives it
far less memory than the app and terminates it silently when it goes over.

| Measurement                                                           | Value                                                                                              | Source                                                                                                                                                     |
| --------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| One vault-unlock KDF at the engine defaults (scrypt N=2^17, r=8, p=1) | **136.5 MB** peak physical footprint, 141.3 MB max RSS, 0.18 s; the formula 128·N·r gives 134.2 MB | measured on an Apple-silicon Mac, 3 identical runs (`/usr/bin/time -l` on a probe linked to VaultCore)                                                     |
| AutoFill extension memory cap, everything included                    | **about 120 MB**, device-dependent, undocumented by Apple                                          | KeePassium support article; Strongbox issue #99 ("roughly 100–120 MB"); KeePassXC issue #3550; Bitwarden mobile issue #2389 (Argon2id at 64 MB unreliable) |

So the extension **cannot run the passphrase KDF**. TestFlight build 2 carries a probe
extension that reports this phone's real headroom ("Measuring on the phone", below). The
design must not depend on the exact cap.

Other constraints:

- The extension cannot read the app's container: anything it reads lives in the App Group
  container or a keychain item in the App Group access group.
- Each engine command unlocks the vault and runs the KDF, so anything built from one command
  per item costs one KDF per item.
- The engine has no signal for "this device was removed": unlock and session rebuild fall
  back to the `member` role when the device has no active membership
  (`VaultEngine.swift:305`, `:336`), and `sync --json` reports only counts.
- Item titles are not unique and `get` returns the first title match
  (`VaultEngine.swift:401`), so nothing here may look items up by title.

## Options considered

| Option                                                                                      | How the extension gets secrets            | Verdict                                                                                                                                                              |
| ------------------------------------------------------------------------------------------- | ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A. Run the engine in the extension with the passphrase                                      | KDF in the extension                      | Impossible: 136.5 MB > ~120 MB.                                                                                                                                      |
| B. Lighter KDF for this phone's device passphrase (e.g. scrypt N=2^15, 32 MiB)              | KDF in the extension, then the engine     | Weakens the phone's at-rest wrap, changes vault crypto parameters, and needs the replica moved out of the app container and replayed inside the extension. Rejected. |
| C. Passphrase in the keychain behind Face ID; the extension reads it                        | Face ID, then the KDF                     | Still runs the KDF in the extension. Rejected here; it is the right shape for "Unlock with Face ID" in the app, a separate decision.                                 |
| D. Cache the post-KDF account key behind Face ID; new engine "unlock with a key" path       | Face ID, then the engine without the KDF  | A new unlock path needs crypto review, puts the whole vault behind Face ID in the extension, and needs the replica moved and replayed there. Rejected for v1.        |
| E′. Like E, but seal the index key to the existing Secure Enclave key (`SecureEnclaveSeal`) | Face ID or passcode unwraps the index key | Reuses tested code, but its `.userPresence` control accepts the device passcode, which E deliberately refuses. Rejected.                                             |
| **E. An AutoFill index the app maintains**                                                  | Face ID unwraps one sealed entry          | **Recommended.** Only fillable fields leave the engine; tiny memory; no storage or crypto change.                                                                    |

## Recommended design: an AutoFill index

### Source of the index: one read-only command

A new command, `autofill-export --json`, in the command layer (`VaultCommands`), not in
VaultCore storage or crypto. It unlocks once and walks the existing `VaultEngine.listItems()`,
which already materializes every live item with its id, fields and live password values. It
returns, keyed by **item id**:

- id, title, type, username, the single live password, the `totp` value, and the hostnames
  derived from the item's `url` field (spec §ItemPayload);
- whether the item has conflicting live passwords (such items are left out of the index and
  out of the suggestions until resolved in the app);
- `deviceActive`: whether this device is an active member in the locally verified auth log
  (`AuthLog.activeDeviceMember`), and the vault id.

It is read-only, adds no stored state, and never prints anything the app's `get` doesn't
already return. Only `login` items with a password are indexed; notes, cards and identities
are not. Items with no usable website are still offered in the manual picker after Face ID,
but never suggested; Settings shows how many items are indexed, unsuggested (no website) and
held back (conflicting passwords).

Hostnames: only `http`/`https` URLs, host only (no user info, path, query or fragment),
lower-cased, IDNA-normalized, at most a fixed number per item. Anything else yields no
service identifier. The iPhone editor gains a "Website" row that writes `url`.

### What is stored

`autofill.index` in the App Group container (`group.media.peakperspective.vault`), written
with `.completeFileProtection` to a staged file in the same directory and renamed into place:

```
header (authenticated):  format version, vault id, generation, key id, built-at,
                         last successful sync, expires-at
entries:                 one AES-256-GCM box per item, additional data = header digest ‖ item id
  sealed entry body:     title, service hostnames, username, password, totp value
  cleartext per entry:   item id, hostnames, username  (the same facts iOS's identity store holds)
```

Each entry is sealed on its own, so a fill decrypts only the chosen credential. The index is
capped (entry count and file size) and the reader checks the cap before allocating.

The **index key** is a random 256-bit key, drawn per generation, stored as a keychain generic
password:

- access group: the App Group (`group.media.peakperspective.vault`), set explicitly. The
  app does **not** add a `keychain-access-groups` entitlement, so the app's default keychain
  group, where the engine's Keychain-tier unlock key lands
  (`DarwinKeychainKeyStore.put`), stays app-only;
- `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` with access control `.biometryCurrentSet`:
  this phone only, never in backups or iCloud Keychain; reading needs a Face ID (or Touch ID)
  match from the currently enrolled set; a passcode alone cannot read it; enrolling a new face
  invalidates it and the app rebuilds at its next unlock;
- account name = key id, so a new key is added beside the old one, never updated in place.

In Security-framework terms: `SecAccessControlCreateWithFlags(nil,
kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, …)` goes in
`kSecAttrAccessControl`, and every add, read and delete names `kSecAttrAccessGroup` = the App
Group id, which both targets already hold through `com.apple.security.application-groups`.
Using the App Group rather than a `keychain-access-groups` entry is deliberate: Apple's rule is
that the first `keychain-access-groups` entry becomes the default group, and an App Group never
does, so no existing keychain write changes place.

AutoFill can only be turned on when biometrics are enrolled.

### Publishing and invalidating, in order

One app-side actor serializes every publish and invalidation, each tagged with a generation;
a publish that finishes after a newer generation, or after opt-out, is discarded.

Publish (after unlock, add, edit, delete, and after **every** sync attempt, success or not):

1. Run `autofill-export`. If `deviceActive` is false, run **invalidate** instead and stop.
2. Draw a key and key id; add the keychain item.
3. Write the staged file; rename it over `autofill.index`.
4. Replace the identities in `ASCredentialIdentityStore` (passwords and one-time codes).
5. Delete older key ids.

Invalidate (opt-out in the app, AutoFill turned off in iOS Settings, vault switched, device
removed, or expiry reached):

1. Delete every index key (the index becomes unreadable at once).
2. Delete the file.
3. Remove all identities.

A crash between steps fails closed: a file with no key is unreadable, and a stale identity is
rejected at fill time (below). The app checks `ASCredentialIdentityStore.getState` at each
unlock: if the provider was turned off in iOS Settings (which clears the store), it
invalidates; if turned back on, it republishes.

**Expiry.** `expires-at` is 14 days after the last successful sync or unlock. The extension
refuses an expired index and tells the user to open the app. This bounds how long a lost or
removed phone keeps a working index.

### Suggestions in the password bar

One `ASPasswordCredentialIdentity` per distinct (hostname, username) and one
`ASOneTimeCodeCredentialIdentity` per hostname with a TOTP secret, with record identifier =
item id. The one-time-code label is a fixed non-secret string ("One-time code"), never the
item title. iOS stores these identities itself: they reveal **hostnames and usernames,
never titles, passwords or seeds**. The README says so.

### Extension flows

- `provideCredentialWithoutUserInteraction(for:)`: always cancels with
  `userInteractionRequired`, so no fill is ever silent.
- `prepareInterfaceToProvideCredential(for:)` (the QuickType tap): read the index key (Face
  ID), check the header (vault id, generation, expiry), open only the entry for the record
  identifier, verify its hostname, username and credential type still match the request, then
  `completeRequest`. A missing or changed entry returns `credentialIdentityNotFound`.
- `prepareCredentialList(for:)` (the manual picker): Face ID first, then show matching
  entries by title, decrypting only what is shown. No titles appear before Face ID.
- Unreadable states: phone locked (file or key unavailable), biometrics changed (the key is
  gone), index expired, or vault id mismatch. Each shows a specific message ("Unlock your
  iPhone", "Open Vault to turn AutoFill back on") and cancels; never an empty list.
- One-time codes (`ProvidesOneTimeCodes`): `prepareOneTimeCodeCredentialList(for:)` and the
  same verified path, completing with `completeOneTimeCodeRequest(using:)`. Codes come from
  the full `totp` value (base32 or `otpauth://` with algorithm, digits and period).

**TOTP without the engine.** TOTP lives in VaultCore next to the KDF and engine
(`TOTP.swift` takes its default clock from `HLCCodec`). It moves, unchanged and with its RFC
6238 vectors, into a small `VaultTOTP` target that VaultCore depends on, and the extension links
only `VaultTOTP`. That is a code move with no behavior change; its tests stay green.

Plaintext lifetime: decrypted buffers are scrubbed where they are `Data`, but Swift `String`
and `ASPasswordCredential` values cannot be reliably wiped (spec §15.7), so this is best
effort, limited by decrypting one entry per fill.

### Threat model change

| Asset                                                   | Today (app only)                                                                      | With AutoFill on                                                                             |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Passwords and TOTP seeds of indexed items, on the phone | Need the device passphrase **and** (if enabled) the Secure Enclave with user presence | Also readable by anyone who passes **Face ID on this phone**, for up to 14 days without sync |
| Item titles                                             | Inside the encrypted replica                                                          | Also inside the sealed index entries                                                         |
| Hostnames and usernames                                 | Inside the encrypted replica                                                          | Also in iOS's credential identity store and in the index's cleartext entry fields            |
| A removed device                                        | Locked out of new data after rotation                                                 | Invalidated at its next sync attempt or unlock; otherwise unusable after expiry              |

This is the trade every iOS AutoFill password manager makes, which is why AutoFill is opt-in.
A passcode alone never opens the index.

### What changes where

- `ios/`: the AutoFill extension target (`media.peakperspective.vault.autofill`) with an
  Info.plist declaring `com.apple.authentication-services-credential-provider-ui`,
  `ProvidesPasswords` and `ProvidesOneTimeCodes`, and `NSFaceIDUsageDescription`; the App
  Group on both targets, the AutoFill entitlement on both, the index writer (app) and reader
  (extension) in a small shared folder, a Settings switch that also calls
  `ASSettingsHelper.requestToTurnOnCredentialProviderExtension`, and a Website row in the
  editor.
- `swift/`: the read-only `autofill-export` command, and the `VaultTOTP` target split. No
  change to storage, the auth log, crypto primitives, sync or test vectors.
- Apple setup: the App Group through the `asc` web session; the AutoFill capability and the
  extension ID through automatic signing (already registered by build 2).

## Measuring on the phone

TestFlight build 2 (branch `ios-autofill-probe`) adds a bare AutoFill extension. Picked from
Safari's password bar, it shows `os_proc_available_memory()` and its own footprint at launch
(their sum is the cap), and runs one KDF at the engine default and one at 32 MiB with a
made-up passphrase, recording whether the extension survived. That gives this phone's number
instead of the third-party figure; the design holds either way.

## Related: Unlock with Face ID in the app

Option C, without the extension: after one passphrase unlock, the app can keep the passphrase
in its own keychain group behind `.biometryCurrentSet`, so the lock screen asks for Face ID
first, with the passphrase as the fallback. It is independent of AutoFill.
