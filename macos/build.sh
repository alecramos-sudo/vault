#!/usr/bin/env bash
#
# Build, assemble, and code-sign Vault.app. arm64-only.
#
# The .app is built by vault.xcodeproj. It links the Swift engine (VaultCommands ->
# VaultCore, ../swift) DIRECTLY: there is no Node SEA subprocess to inject and no
# passphrase IPC, and the Secure Enclave keystore runs in-process (no helper binary).
# This script signs the bundle.
#
# Usage:
#   CODESIGN_ID="Developer ID Application: You (TEAMID)" ./build.sh
# With no CODESIGN_ID it ad-hoc signs ("-") so you can run locally; ad-hoc builds
# can be launched on the build machine but CANNOT be notarized or distributed.
#
set -euo pipefail

cd "$(dirname "$0")"
SIGN_ID="${CODESIGN_ID:--}"
DERIVED="build"
APP_NAME="vault.app"
PRODUCT="$DERIVED/Build/Products/Release/$APP_NAME"

echo "==> Building $APP_NAME via xcodebuild (Release, arm64); signing deferred"
# CODE_SIGNING_ALLOWED=NO: let this script sign the finished bundle below in one pass.
xcodebuild \
	-project vault.xcodeproj \
	-scheme vault \
	-configuration Release \
	-derivedDataPath "$DERIVED" \
	ARCHS=arm64 ONLY_ACTIVE_ARCH=NO \
	CODE_SIGNING_ALLOWED=NO \
	build

# Sign the bundle (Sparkle.framework is its only nested code). Real identities get
# the hardened runtime and a secure --timestamp. Ad-hoc ("-") gets neither: it has no
# cert to timestamp, and the runtime's library validation refuses an ad-hoc framework
# (no Team ID to match), so the app would not launch.
sign() {
	local opts=()
	[[ "$SIGN_ID" != "-" ]] && opts=(--options runtime --timestamp)
	codesign --force ${opts[@]+"${opts[@]}"} --sign "$SIGN_ID" "$@"
}

echo "==> Signing (identity: $SIGN_ID)"
# Inside-out. With signing deferred, Xcode strips Sparkle.framework's headers when it
# embeds it but keeps Sparkle's own signature, which still seals them; re-sign the
# framework's helpers and the framework before the app.
SPARKLE="$PRODUCT/Contents/Frameworks/Sparkle.framework"
if [[ -d "$SPARKLE" ]]; then
	for helper in \
		"$SPARKLE/Versions/B/XPCServices/Downloader.xpc" \
		"$SPARKLE/Versions/B/XPCServices/Installer.xpc" \
		"$SPARKLE/Versions/B/Updater.app" \
		"$SPARKLE/Versions/B/Autoupdate"; do
		[[ -e "$helper" ]] && sign --preserve-metadata=entitlements "$helper"
	done
	sign "$SPARKLE"
fi
sign --entitlements vault/Vault.entitlements "$PRODUCT"

echo "==> Verifying"
codesign --verify --deep --strict --verbose=2 "$PRODUCT"

echo "==> Copying to ./$APP_NAME"
rm -rf "$APP_NAME"
ditto "$PRODUCT" "$APP_NAME"

cat <<EOF

Built ./$APP_NAME (arm64).

To notarize for distribution (needs a Developer ID identity + an App Store
Connect API key or app-specific password):

  ditto -c -k --keepParent "$APP_NAME" vault.zip
  xcrun notarytool submit vault.zip --keychain-profile "VAULT_NOTARY" --wait
  xcrun stapler staple "$APP_NAME"

(Set up the keychain profile once with:
  xcrun notarytool store-credentials VAULT_NOTARY --apple-id you@example.com \\
    --team-id TEAMID --password <app-specific-password>)
EOF
