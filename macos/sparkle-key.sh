#!/usr/bin/env bash
#
# Checks (and, once, creates) Vault.app's Sparkle EdDSA signing key.
#
#   ./sparkle-key.sh           verify: the Keychain key and the backup file match SUPublicEDKey in vault/Info.plist
#   ./sparkle-key.sh --create  first-time only: generate the key and write the mode-600 backup
#
# Never rotates a key. Installed copies accept updates signed by the original key only, so a
# mismatch stops here instead of being "fixed". The private key never goes to stdout or argv.
#
set -euo pipefail
cd "$(dirname "$0")"
source ./sparkle-tools.sh

ACCOUNT=vault-sparkle
BACKUP_DIR="$HOME/Library/Application Support/VaultReleaseAuth"
BACKUP="$BACKUP_DIR/vault-sparkle.key"
EXPECTED="$(/usr/libexec/PlistBuddy -c 'Print :SUPublicEDKey' vault/Info.plist 2>/dev/null || true)"

# generate_keys prints its "no key" error on stdout, so trust only its exit status.
keychain_public_key() {
	local out
	out="$("$SPARKLE_BIN/generate_keys" --account "$ACCOUNT" -p 2>/dev/null)" && printf '%s' "$out"
	return 0
}

public="$(keychain_public_key)"

if [[ "${1:-}" == --create ]]; then
	if [[ -n "$public" || -f "$BACKUP" ]]; then
		echo "A Vault Sparkle key already exists; refusing to create another." >&2
		exit 1
	fi
	"$SPARKLE_BIN/generate_keys" --account "$ACCOUNT" >/dev/null
	mkdir -p "$BACKUP_DIR"
	chmod 700 "$BACKUP_DIR"
	"$SPARKLE_BIN/generate_keys" --account "$ACCOUNT" -x "$BACKUP"
	chmod 600 "$BACKUP"
	echo "Created. Put this public key in vault/Info.plist (SUPublicEDKey): $(keychain_public_key)"
	exit 0
fi

status=0
if [[ -f "$BACKUP" ]]; then
	mode="$(stat -f %Lp "$BACKUP")"
	[[ "$mode" == 600 ]] || { echo "Backup key mode is $mode, expected 600: $BACKUP" >&2; status=1; }
	echo "Backup key: present"
else
	echo "Backup key: missing ($BACKUP)" >&2
	status=1
fi

if [[ -z "$public" ]]; then
	echo "Keychain key ($ACCOUNT): not found. Releases sign with the backup file."
elif [[ "$public" != "$EXPECTED" ]]; then
	echo "Keychain public key does not match SUPublicEDKey. Do not rotate; find the original key." >&2
	status=1
else
	echo "Keychain key ($ACCOUNT): matches SUPublicEDKey"
fi
exit "$status"
