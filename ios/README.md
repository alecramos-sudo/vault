# iPhone app

```
ios/
  vault.xcodeproj   Vault for iPhone: a SwiftUI shell over the linked Swift engine
                    (local package ../swift: VaultCommands, VaultCore, VaultPlatformDarwin)
    vault/            app sources (auto-included; PBXFileSystemSynchronizedRootGroup)
    vaultTests/       Swift Testing suite, hosted by the app, run in the Simulator
```

iOS 26.0 or later (CryptoKit's X-Wing needs it). iPhone only, portrait.

## How it fits together

Like the Mac app, every action is a `--json` command run in-process through
`VaultCommands.execute`: no subprocess, no passphrase IPC. Secrets are handed to the engine
as values. The engine keeps its replicas in the app container under
`Library/Application Support/vault`.

- **Storage.** The app's default data protection is `NSFileProtectionComplete`
  (entitlement), and the replica directory is set to the same class at launch, so replicas
  are unreadable while the phone is locked.
- **Face ID.** "Protect with Face ID / keychain" uses the engine's existing Secure Enclave
  tier: the device unlock key is sealed to a non-exportable enclave key gated by user
  presence. Unlocking asks for Face ID once, and that verified `LAContext` covers every
  command until the app locks (`SecureEnclaveSession`). Where the enclave cannot mint a
  key, the engine falls back to the Keychain tier (this device only).
- **Locking.** The app locks when it enters the background and after 5 minutes without a
  touch, and covers its UI whenever the scene is not active (app switcher, Face ID sheet).
- **Clipboard.** Copied secrets and codes are local-only (no Universal Clipboard) and expire
  after 30 seconds. Enrollment tokens expire after 2 minutes and may use Universal
  Clipboard, so a token too dense to scan can still reach the Mac.
- **Pairing.** "Set up this device for an existing vault…" runs `auth` and shows Token A as a
  QR for the Mac app's _Authorize a new device…_ to scan. The phone then scans (or pastes)
  Token B, runs `device-confirm`, shows the SAS to compare, and syncs through the relay
  that Token B carries. The phone can also authorize another device.
- **Not on iOS.** `run` and `proxy` launch child processes, which iOS forbids. They return an
  error there. Sharing with other people (`invite` / `share` / `join`) is not in the app yet.

## Build and test

```sh
# Simulator build (no signing needed)
xcodebuild -project vault.xcodeproj -scheme vault -destination 'generic/platform=iOS Simulator' build

# Tests: pairing and relay sync between two simulated phones, lock, edit
xcodebuild test -project vault.xcodeproj -scheme vault -parallel-testing-enabled NO \
  -destination 'platform=iOS Simulator,name=iPhone 17'
```

The tests give each simulated device its own `VAULT_HOME` and run a Swift relay in-process on
loopback. The camera path cannot run in the Simulator, which has no camera; the paste
fallback is what runs there.

Debug-only launch arguments:

- `-VaultDemoSeed <passphrase>` creates a throwaway `demo` vault with made-up items when
  the phone has no vaults, then leaves it locked.
- `-VaultIdleTimeout <seconds>` shortens the idle lock.

## Running on a phone

The project uses automatic signing with no team set. To run on a device, choose your team
in Xcode (Signing & Capabilities). The Data Protection entitlement then needs that team's
provisioning profile. Face ID, the Secure Enclave key and the camera scanner only run on a
real phone.
