#!/usr/bin/env bash
#
# Writes the signed Sparkle appcast for a release that is already uploaded.
#
#   ./appcast.sh build/dist/<version>-<build> <vault-releases checkout>
#
# It copies the live appcast.xml from the releases checkout (keeping the history), runs
# generate_appcast from the Sparkle version the app links with the backup key file, checks
# the signature, and writes the result back into the checkout for review and commit.
# Never hand-edit the signed file.
#
set -euo pipefail
cd "$(dirname "$0")"
source ./sparkle-tools.sh

DIST="${1:?usage: ./appcast.sh build/dist/<version>-<build> <releases checkout>}"
FEED_REPO="${2:?usage: ./appcast.sh build/dist/<version>-<build> <releases checkout>}"
KEY="$HOME/Library/Application Support/VaultReleaseAuth/vault-sparkle.key"
[[ -f "$KEY" ]] || { echo "Missing the Sparkle key backup ($KEY); run ./sparkle-key.sh." >&2; exit 1; }

ZIP="$(cd "$DIST" && ls Vault-*.zip)"
[[ "$(wc -l <<<"$ZIP")" -eq 1 ]] || { echo "Expected one Vault-*.zip in $DIST" >&2; exit 1; }
STEM="${ZIP%.zip}"
TAG="v${STEM#Vault-}"

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/vault-appcast.XXXXXX")"
cp "$DIST/$ZIP" "$STAGE/"
[[ -f "$FEED_REPO/appcast.xml" ]] && cp "$FEED_REPO/appcast.xml" "$STAGE/appcast.xml"

"$SPARKLE_BIN/generate_appcast" --ed-key-file "$KEY" \
	--download-url-prefix "https://github.com/alecramos-sudo/vault-releases/releases/download/$TAG/" \
	-o "$STAGE/appcast.xml" "$STAGE"
"$SPARKLE_BIN/sign_update" --verify --ed-key-file "$KEY" "$STAGE/appcast.xml"

cp "$STAGE/appcast.xml" "$FEED_REPO/appcast.xml"
echo "Wrote $FEED_REPO/appcast.xml for $TAG; review, commit and push it."
