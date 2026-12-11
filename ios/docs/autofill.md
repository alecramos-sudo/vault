# Password AutoFill on iPhone: design

Status: proposal for review. Nothing here is built.

## Goal

Make the iPhone app a password AutoFill provider: it appears in the password bar above
the keyboard in Safari and in other apps' login fields, fills a username and password,
and (iOS 18+) fills one-time codes. Saving new passwords from AutoFill and passkeys are
out of scope for the first version.

## The constraint that decides the design

An AutoFill provider is an app extension (`ASCredentialProviderViewController`). iOS gives
it far less memory than the app, and terminates it silently when it goes over.

| Measurement                                                           | Value                                                          | Source                                                                                                                                                                      |
| --------------------------------------------------------------------- | -------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| One vault unlock KDF at the engine defaults (scrypt N=2^17, r=8, p=1) | **136.5 MB** peak physical footprint, 141.3 MB max RSS, 0.18 s | measured on an M-series Mac, 3 runs, identical (`/usr/bin/time -l` on a probe linked to VaultCore)                                                                          |
| AutoFill extension memory cap, everything included                    | **about 120 MB**, device-dependent, undocumented by Apple      | KeePassium support article; Strongbox issue #99 ("roughly 100–120 MB"); KeePassXC issue #3550; Bitwarden mobile issue #2389 (Argon2id at 64 MB "doesn't work consistently") |

So the extension **cannot run the passphrase KDF**, even before counting the extension's own
code, UI and the replica. On-device confirmation is planned below ("Measuring on the
phone"); the design must not depend on the exact cap, because it varies by device and by
what else is in memory.

Two smaller constraints:

- The extension cannot read the app's container. Anything it reads lives in a shared App
  Group container or a shared keychain access group.
- The engine is stateless per command and derives the key on every command. That is fine
  in the app and impossible in the extension.

## Options considered

| Option                                                                                         | How the extension gets secrets          | Verdict                                                                                                                                                                                                                                                                                     |
| ---------------------------------------------------------------------------------------------- | --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A. Run the engine in the extension with the passphrase                                         | KDF in the extension                    | Impossible: 136.5 MB > ~120 MB.                                                                                                                                                                                                                                                             |
| B. Lighter KDF for this phone's device passphrase (e.g. scrypt N=2^15, 32 MiB)                 | KDF in the extension, then the engine   | Possible with the existing per-device `kdf` parameter, but it weakens the phone's at-rest wrap, changes vault crypto parameters (out of bounds without a crypto review), still asks for the passphrase in every AutoFill, and the engine's replay of the op log still has to fit. Rejected. |
| C. Store the passphrase in the keychain behind Face ID; the extension reads it                 | Face ID, then the KDF                   | Still runs the KDF. Rejected for the extension. (It is the right shape for "Unlock with Face ID" in the app, which is a separate decision.)                                                                                                                                                 |
| D. Cache the post-KDF account key behind Face ID; add an engine "unlock with derived key" path | Face ID, then the engine without a KDF  | Keeps one source of truth, but needs a new engine unlock path (crypto and key-handling change) and loads the whole replica in the extension. Rejected for v1.                                                                                                                               |
| **E. An AutoFill index the app maintains**                                                     | Face ID unwraps a small, separate index | **Recommended.** No engine change, tiny memory, fast. Costs a second encrypted copy of the fillable fields.                                                                                                                                                                                 |

## Recommended design: an AutoFill index

### What is stored

The app, while unlocked, writes `autofill.index` in the App Group container
(`group.media.peakperspective.vault`), with `NSFileProtectionComplete`:

```
header:   version (1), vault name, vault id, built-at timestamp
entries:  item id, title, service identifiers (domains or URLs from the item's url/website
          fields), username, password (the single live value; items with conflicting
          passwords are skipped), totp secret (optional)
```

The entries are serialized, then sealed with AES-256-GCM under a random 256-bit **index key**.
A new index key is drawn every time the index is rebuilt.

The index key is stored as a keychain generic password in a shared access group
(`<team>.media.peakperspective.vault.shared`), `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`,
with access control `.biometryCurrentSet`. That means:

- only this phone, only while it has a passcode, never in backups or iCloud Keychain;
- reading it needs a Face ID (or Touch ID) match from the currently enrolled faces or
  fingers; a passcode alone cannot read it; enrolling a new face invalidates it, and the
  app rebuilds the index at its next unlock.

No passphrase, no account key and no op-log key leave the engine. The extension never
links the engine.

### Suggestions in the password bar

`ASCredentialIdentityStore` gets one `ASPasswordCredentialIdentity` per entry (service
identifier, username, record identifier = item id), plus `ASOneTimeCodeCredentialIdentity`
for entries with a TOTP secret (iOS 18+). iOS stores these identities itself, unencrypted
by us: they reveal **domains and usernames, never passwords**. The README must say so.

### When the index changes

- Built when AutoFill is turned on in the app's Settings (opt-in, off by default).
- Rebuilt after every unlock, add, edit, delete and sync, while AutoFill is on.
- Deleted, with the identity store cleared and the keychain item removed, when AutoFill is
  turned off, when the user switches the AutoFill vault, or when the engine reports this
  device was removed from the vault.
- One vault feeds AutoFill (chosen in Settings). Multi-vault AutoFill is a later version.

Staleness: an item changed on another device reaches AutoFill only after this app next
syncs. The extension shows the index's built-at time.

### Extension flow

1. `prepareCredentialList(for:)`: read the identity list (no secrets), show matching items
   for the requested domain plus search. Reading the list needs no Face ID; it holds only
   titles, domains and usernames, which the identity store already exposes.
   _Open question for review: keep titles inside the sealed index instead, at the cost of a
   Face ID prompt before the list appears._
2. On selection: read the index key from the keychain (Face ID prompt), open the index,
   take the one entry, zero the buffers, `completeRequest` with the credential.
3. `provideCredentialWithoutUserInteraction(for:)`: always returns
   `ASExtensionError.userInteractionRequired`, so every fill shows Face ID. No silent fills.
4. One-time codes: same as 2, generating the code from the entry's secret with the same
   RFC 6238 code as the app (VaultCore `TOTP`, a small pure-Swift dependency, no KDF).

Memory: the index for hundreds of items is a few hundred KB.

### Threat model change

| Asset                                                             | Today (app only)                                                                               | With AutoFill on                                                                  |
| ----------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| Passwords and TOTP secrets of indexed items, at rest on the phone | Need the device passphrase **and** (if enabled) this phone's Secure Enclave plus user presence | Also readable by anyone who passes **Face ID on this phone** while it is unlocked |
| Domains and usernames                                             | Inside the encrypted replica                                                                   | Also in iOS's credential identity store                                           |
| A removed device                                                  | Loses new data after rotation                                                                  | Keeps the last index until the app next runs and learns it was removed            |

This is the same trade every AutoFill password manager on iOS makes, and it is why AutoFill
is opt-in. A passcode alone is not enough (`.biometryCurrentSet`), which keeps a
shoulder-surfed passcode from opening the index.

### What changes where

- `ios/`: an AutoFill extension target (`media.peakperspective.vault.autofill`), the App
  Group and shared keychain group on the app and the extension, the index writer (app side)
  and reader (extension side) in a small shared source folder, a Settings switch.
- Engine: no change. The index is built from the same `get --json` output the app shows.
- Apple setup: the App Group is created through the `asc` web session; the AutoFill
  capability and the extension's bundle ID are registered by automatic signing.

## Measuring on the phone

Before building the index, a TestFlight probe build adds a bare AutoFill extension that, when
picked from Safari's password bar, shows:

- `os_proc_available_memory()` at launch (the headroom iOS reports for this process);
- a button that runs one KDF at the engine defaults with a made-up passphrase and reports
  whether the extension survived and its headroom afterwards; a second button at 32 MiB.

This replaces the third-party ~120 MB figure with this phone's number. The design holds
either way; the result only decides whether option B is worth revisiting later.

## Related: Unlock with Face ID in the app

Option C, without the extension: after one passphrase unlock, the app can keep the
passphrase in the keychain behind `.biometryCurrentSet`, so the lock screen asks for Face ID
first, with the passphrase as the fallback. It shares the keychain pattern above and is
independent of AutoFill.

## Out of scope for v1

Saving passwords from AutoFill, passkeys, more than one AutoFill vault, iPad and Mac
AutoFill.
