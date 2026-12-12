# Vault (`vaultui`)

![Vault desktop app](screenshot.png)

A native C++ and Qt Quick desktop client for the `vault` password manager CLI on Linux (built for Omarchy).

`vaultui` delegates every cryptographic and vault storage operation to the `vault` command-line binary using `--json` and stdin secret passing (`--passphrase-stdin`, `--field-stdin`, `--password`). It never reimplements crypto and never passes passphrases or item secrets through command-line arguments or environment variables.

## Features

- Passphrase unlock with vault selection
- Type-to-search item list across logins, notes, cards, and identities, sorted A to Z
- Item detail view with masked password reveal, one-time code (TOTP) countdown, and copy actions for username, password, TOTP, and custom fields
- Add, edit (including renaming), and remove items in one shared form where Enter saves, Escape cancels, the password and TOTP secret stay masked until revealed, and a generator fills a random 24-character password from the system's secure random source
- Manual lock (`Ctrl+L`) and automatic idle lock after 5 minutes, wiping the in-memory passphrase and cached secrets
- Secret clipboard copies offer `x-kde-passwordManagerHint=secret` so clipboard-history tools skip them, and automatically clear the clipboard after 30 seconds only if it still holds the same value
- Follows the desktop theme (dark and light), Hyprland window rounding, and desktop language live (including RTL mirroring)

Vault creation, relay configuration, sharing, and device enrollment are handled through the `vault` CLI.

## Requirements

- The `vault` CLI binary built from this repository, available on `PATH` or pointed to by `VAULT_BIN`
- Build dependencies: `cmake`, a C++17 compiler, and Qt 6.5 or later (`qt6-base`, `qt6-declarative`, `qt6-svg`, `qt6-wayland`)

## Build, test, and install

```bash
cd linux/vaultui
./bin/build
./bin/test
cmake --install build --prefix ~/.local
```

Installing to `~/.local` places `vaultui`, its desktop entry, and its icon under `~/.local` so it appears in the application launcher.

To also build and run the optional real-CLI integration test against a locally built `vault` binary (using an isolated temporary directory and throwaway passphrase):

```bash
cmake -S . -B build -DVAULT_BIN=/path/to/vault
cmake --build build -j"$(nproc)"
QT_QPA_PLATFORM=offscreen ctest --test-dir build -R vaultui_cli_tests --no-tests=error --output-on-failure
```

## Keyboard shortcuts

| Shortcut         | Action                       |
| ---------------- | ---------------------------- |
| `Ctrl+L`         | Lock vault                   |
| `Ctrl+N`         | New item                     |
| `Ctrl+E`         | Edit selected item           |
| `Ctrl+F`         | Focus search                 |
| `Ctrl+R`         | Reveal or hide password      |
| `Ctrl+U`         | Copy username                |
| `Ctrl+P`         | Copy password                |
| `Ctrl+T`         | Copy one-time code           |
| `Ctrl+Backspace` | Remove selected item         |
| `Up` / `Down`    | Select previous or next item |
| `Escape`         | Clear search or close dialog |
| `F1` / `Ctrl+?`  | Show or hide shortcuts       |
| `Ctrl+Q`         | Quit                         |
