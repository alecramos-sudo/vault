# Password AutoFill on iPhone: design

Status: proposal, revised after council round 2. Nothing here is built.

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

### Which vault

Settings → AutoFill names one vault. Only an unlock of that vault publishes; unlocking or
syncing another vault never touches the index. Changing the AutoFill vault invalidates first.

### Source of the index: one export command

A new command, `autofill-export --json`, in the command layer (`VaultCommands`), not in
VaultCore storage or crypto. It unlocks once and walks the existing `VaultEngine.listItems()`,
which already materializes every live item with its id, fields and live password values. It
returns, keyed by **item id**:

- id, title, type, username, the single live password, the `totp` value, and the hostname
  derived from the item's `url` field (spec §ItemPayload; one `url`, so at most one hostname);
- whether the item has conflicting live passwords (such items are left out of the index and
  the suggestions until resolved in the app);
- `deviceActive`: whether this device is an active member in the locally verified auth log
  (`AuthLog.activeDeviceMember`), the vault id, and each item's last-changed time.

It adds no AutoFill state and prints nothing the app's `get` doesn't already return. Like
every command it unlocks the vault, and unlock can already persist a recovery grant
(`contributeRecovery()`), so it is "no new writes", not "no writes". Only `login` items with
a password are indexed; notes, cards and identities are not. Items with no usable website are
offered in the manual picker after Face ID but never suggested; Settings shows how many items
are indexed, unsuggested (no website) and held back (conflicting passwords).

Hostnames: only `http`/`https` URLs, host only (no user info, path, query or fragment),
lower-cased, IDNA-normalized. Anything else yields no service identifier.

**Edits by item id.** The iPhone editor gains a "Website" row that writes `url`. Because titles
are not unique and the engine's `get`, `edit` and `rm` resolve the first title match
(`VaultEngine.swift:401`, `:421`, `:428`), the app moves to item-id selection: `get`, `edit`
and `rm` gain `--id <itemId>` in the command layer, backed by an id lookup over the same
materialized state. Same ops, same storage; only the selector changes.

### What is stored

`autofill.index` in the App Group container (`group.media.peakperspective.vault`), written
with `.completeFileProtection` to a staged file in the same directory (also complete
protection) and renamed into place:

```
header:          format version, vault id, generation, key id, built-at,
                 last verified sync, expires-at
header tag:      HMAC-SHA256 over the header, key = HKDF(index key, "autofill/header/v1")
per entry:       item id, and — only for suggested entries — hostname and username
                 display box:  AES-256-GCM(title, username), AD = header digest ‖ item id ‖ "display"
                 secret box:   AES-256-GCM(password, totp value), AD = header digest ‖ item id ‖ "secret"
```

The extension verifies the header tag before trusting any header field, then the boxes'
additional data binds each box to that header and item. The picker opens only display boxes;
a fill opens the one secret box it fills. Usernames of unsuggested items exist only inside
display boxes; the cleartext fields of suggested entries are exactly what iOS's identity
store already holds. The index is capped (entry count and file size) and the reader checks the
cap before allocating.

The **index key** is a random 256-bit key, drawn per generation, stored as a keychain generic
password:

- service `media.peakperspective.vault.autofill-index`, account = key id, access group =
  the App Group (`group.media.peakperspective.vault`); every add, read and delete is scoped by
  service and group, and keys are only ever added or deleted, never updated;
- access control from `SecAccessControlCreateWithFlags(nil,
kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, …)` in
  `kSecAttrAccessControl`: this phone only, never in backups or iCloud Keychain; reading
  needs a Face ID (or Touch ID) match from the currently enrolled set; a passcode alone cannot
  read it; enrolling a new face invalidates it and the app rebuilds at its next unlock.

Using the App Group as the access group, with no `keychain-access-groups` entitlement, is
deliberate: Apple's rule is that the first `keychain-access-groups` entry becomes the default
group and an App Group never does, so the engine's Keychain-tier unlock key
(`DarwinKeychainKeyStore.put`, no explicit group) stays in the app-only group.

AutoFill can only be turned on when biometrics are enrolled.

### Freshness and removal

A phone learns it was removed only from a **successful** sync: a refused or failed sync throws
before anything is imported (`RelaySync.swift:156`, before `importAuth` at `:194`), and unlock
reads only the local log. So:

- For a vault with a relay, `last verified sync` is the time of the last successful sync,
  and `expires-at` is 14 days after it. Unlocks and failed syncs **do not** extend it. With
  AutoFill on, the app attempts a sync at every unlock of the AutoFill vault.
- When AutoFill is first turned on and no sync has succeeded yet, `expires-at` is 14 days
  after turning it on, not renewed.
- For a vault with no relay (no other device can remove this one), each unlock extends it.
- When a successful sync imports this device's removal, `deviceActive` is false and the app
  invalidates at once.
- Expiry uses the wall clock, which whoever holds the unlocked phone can move: it is a
  best-effort bound, not a guarantee.

### Publishing and invalidating, in order

One app-side actor serializes every publish and invalidation, each tagged with a generation;
a publish that finishes after a newer generation, or after opt-out, is discarded.

Publish triggers: unlock of the AutoFill vault, add, edit, delete, every sync attempt (to
refresh content; only a successful one refreshes `last verified sync`), and the
`requestToTurnOnCredentialProviderExtension` callback confirming AutoFill was turned on.

1. Run `autofill-export`. If `deviceActive` is false, run **invalidate** instead and stop.
2. If the new set **withdraws** anything the current index holds (an item deleted, its
   hostname or username changed, it became conflicted, or it lost its password or TOTP
   value), run **invalidate** first. Until the new generation lands, nothing fills.
3. Draw a key and key id; add the keychain item.
4. Write the staged file; rename it over `autofill.index`.
5. Replace every identity in one call, passwords and one-time codes together
   (`replaceCredentialIdentities(_:)` with `[ASCredentialIdentity]`, iOS 17+; the
   password-only variant would drop the one-time-code identities).
6. Delete older key ids.

Invalidate (opt-out in the app, AutoFill turned off in iOS Settings, AutoFill vault changed,
device removed, expiry reached, or a withdrawing publish):

1. Delete every index key (the index becomes unreadable at once).
2. Delete the file.
3. Remove all identities.

A crash between steps fails closed: a file with no key is unreadable, a withdrawn credential
was made unreadable before anything else changed, and a stale identity is rejected at fill time
(below). The app checks `ASCredentialIdentityStore.getState` at each unlock: if the provider
was turned off in iOS Settings (which clears the store), it invalidates; if turned back on, it
republishes.

### Suggestions in the password bar

- Passwords: one `ASPasswordCredentialIdentity` per suggested item (hostname, username,
  record identifier = item id). Two items with the same hostname and username both appear;
  `rank` puts the most recently changed first.
- One-time codes: one `ASOneTimeCodeCredentialIdentity` per suggested item with a TOTP value
  (hostname, record identifier = item id), labelled with the item's username, or "One-time
  code" when it has none. Never the title.

iOS stores these identities itself: they reveal **hostnames and usernames, never titles,
passwords or seeds**. The README says so.

### Extension flows

- `provideCredentialWithoutUserInteraction(for:)`: always cancels with
  `userInteractionRequired`, so no fill is ever silent.
- `prepareInterfaceToProvideCredential(for:)` (the QuickType tap): read the index key (Face
  ID); verify the header tag, the vault id against the AutoFill vault the app recorded in the
  App Group, and expiry; open only the entry's secret box for the record identifier; then
  - password request: verify hostname, username and type match, and finish with
    `completeRequest(withSelectedCredential:)`;
  - one-time-code request: verify item id, hostname, request type and that a TOTP value is
    present, and finish with `completeOneTimeCodeRequest(using:)`.

  A missing or changed entry cancels with `credentialIdentityNotFound`.

- `prepareCredentialList(for:)` and `prepareOneTimeCodeCredentialList(for:)` (the manual
  picker): Face ID first, then list matching entries by opening display boxes only. On
  selection, re-check that the key id still exists in the keychain (an attribute-only query,
  no second prompt) before opening that entry's secret box, so a picker left open across an
  invalidation cannot fill.
- Unreadable states: phone locked (file or key unavailable), biometrics changed (the key is
  gone), index expired, or vault id mismatch. Each shows a specific message ("Unlock your
  iPhone", "Open Vault to turn AutoFill back on") and cancels; never an empty list.
- Codes come from the full `totp` value (base32 or `otpauth://` with algorithm, digits and
  period).

**TOTP without the engine.** TOTP lives in VaultCore next to the KDF and engine. It moves
into a `VaultTOTP` target with its own library product: the RFC 6238/4226 code, base32 and
`otpauth://` parsing move unchanged; the one line that takes the default clock from
`HLCCodec` (`TOTP.swift:95`) takes it from `Date` in milliseconds instead (the same value
`HLCCodec.nowMillis()` returns). VaultCore depends on `VaultTOTP`; `Commands.swift` and
`CryptoTests.swift` import it; the vectors stay in `crypto.json`, unchanged and green. The
extension links only `VaultTOTP`.

Plaintext lifetime: decrypted `Data` buffers are scrubbed, but Swift `String` and
`ASPasswordCredential` values cannot be reliably wiped (spec §15.7), so this is best effort,
limited by opening one secret box per fill.

### Threat model change

| Asset                                                   | Today (app only)                                                                      | With AutoFill on                                                                                                                     |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| Passwords and TOTP seeds of indexed items, on the phone | Need the device passphrase **and** (if enabled) the Secure Enclave with user presence | Also readable by anyone who passes **Face ID on this phone**, until 14 days after the last successful sync (best effort, wall clock) |
| Item titles, and usernames of unsuggested items         | Inside the encrypted replica                                                          | Also inside sealed display boxes                                                                                                     |
| Hostnames and usernames of suggested items              | Inside the encrypted replica                                                          | Also in iOS's credential identity store and in the index's cleartext entry fields                                                    |
| A removed device                                        | Locked out of new data after rotation                                                 | Invalidated at its first successful sync after the removal; otherwise unusable after expiry                                          |

This is the trade every iOS AutoFill password manager makes, which is why AutoFill is opt-in.
A passcode alone never opens the index.

### What changes where

- `ios/`: the AutoFill extension target (`media.peakperspective.vault.autofill`) with an
  Info.plist declaring `com.apple.authentication-services-credential-provider-ui`,
  `ProvidesPasswords` and `ProvidesOneTimeCodes`, and `NSFaceIDUsageDescription`; the App
  Group on both targets, the AutoFill entitlement on both, the index writer (app) and reader
  (extension) in a small shared folder, Settings → AutoFill (switch, vault choice, counts)
  calling `ASSettingsHelper.requestToTurnOnCredentialProviderExtension`, a Website row in
  the editor, and item-id selection for detail, edit and delete.
- `swift/`: the `autofill-export` command, `--id` selectors for `get`, `edit` and `rm`,
  and the `VaultTOTP` target split. No change to storage, the auth log, crypto primitives,
  sync or test vectors.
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
