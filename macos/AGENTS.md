# Mac app: agent notes

`vault.app` is a menu bar app (`LSUIElement`) that links the Swift engine in `../swift`.
These notes cover building, releasing and the identity that must not change.

## Floors and architectures

- **macOS 26 minimum, not 15.** The engine uses CryptoKit's X-Wing through swift-crypto 5.2,
  so `../swift/Package.swift` requires `.macOS(.v26)` (commit "Bump swift-crypto to 5.2 and
  require macOS 26"). `LSMinimumSystemVersion` follows `MACOSX_DEPLOYMENT_TARGET` (26.0).
- **Universal** (arm64 + x86_64) for releases. On Apple platforms `CSQLite` links the SDK's
  `/usr/lib/libsqlite3.dylib`; pkg-config is asked only on Linux. Before that, a Mac with
  Homebrew's sqlite linked `/opt/homebrew/opt/sqlite/lib/libsqlite3.dylib` (arm64 only), which
  breaks the x86_64 link and any Mac without that keg. `release.sh` refuses a Homebrew link.

## Identity (fixed since build 1; never change)

| What              | Value                                                                                                                                                    |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Bundle ID         | `media.peakperspective.vault`                                                                                                                            |
| Sparkle feed      | `https://alecramos-sudo.github.io/vault-releases/appcast.xml`                                                                                            |
| Sparkle EdDSA key | Keychain account `vault-sparkle`; backup `~/Library/Application Support/VaultReleaseAuth/vault-sparkle.key` (mode 600); public key in `vault/Info.plist` |
| Keychain services | `dev.vault.relay` (relay credentials, app), `dev.vault.unlock-key` (engine, shared with the CLI)                                                         |
| Feedback app id   | `alecramos-sudo/vault` (the repo carries the `feedback-kit` topic)                                                                                       |

Installed copies accept updates signed by the original key only. Never rotate it;
`./sparkle-key.sh` checks it and refuses to create a second one.

## Build and test

```sh
xcodebuild -project vault.xcodeproj -scheme vault -configuration Debug build   # dev, ad-hoc
./build.sh                                                                      # what CI runs
(cd ../swift && VAULT_HOME="$(mktemp -d)" swift test)                           # engine tests
```

Tests and manual runs use a temporary `VAULT_HOME` and made-up passphrases, never a real vault.

## Updates and feedback

- `VaultMacSupport/` holds the update and feedback plumbing. `AppUpdater` starts Sparkle from
  `applicationDidFinishLaunching`, only in Release builds whose plist has an https feed and a
  32-byte key. "Check for Updates…", the automatic-checks toggle and the three feedback items
  sit at the end of both the locked "Set up…" menu and the unlocked "…" menu (`AppMenuItems`).
- FeedbackKit is a private package and this repo is public, so it is not a normal dependency.
  `VaultMacSupport/Package.swift` adds it only when `VAULT_FEEDBACK_KIT_PATH` is set, and
  `release.sh` sets it to an export of feedback-kit's `origin/main`. Everything else (CI, Xcode,
  `build.sh`) builds without it and hides the feedback items. Feedback files issues in this
  public repo; the form's optional email field is printed in the issue (feedback-kit has no
  option to hide it yet).

## Release

1. Bump `CURRENT_PROJECT_VERSION` (and `MARKETING_VERSION` for user-visible changes) in
   `vault.xcodeproj`, commit.
2. `VAULT_TEAM_ID=<team> VAULT_NOTARY_PROFILE=<profile> ./release.sh` archives, exports with
   `developer-id`, runs apple-ship-check, notarizes and staples the app and the DMG, and writes
   `build/dist/<version>-<build>/` with the zip, DMG and SHA256SUMS. It publishes nothing.
3. `gh release create v<version>-<build> --repo alecramos-sudo/vault-releases` with those three
   files; download them again anonymously and compare bytes.
4. `./appcast.sh build/dist/<version>-<build> <vault-releases checkout>`, then commit and push
   `appcast.xml`. The releases repo tracks only `README.md`, `.nojekyll` and `appcast.xml`.

Publishing (steps 3 and 4) needs the owner's approval each time. A real update install
(build N to N+1) shows only on an installed copy, so check it by hand after the second release.
