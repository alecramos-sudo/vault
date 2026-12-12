#!/usr/bin/env bash
#
# Builds a Developer ID release of Vault.app: a notarized, stapled Universal app as a
# Sparkle zip, plus a signed, notarized and stapled DMG, and SHA256SUMS. It publishes
# nothing; uploading the release and the appcast (appcast.sh) are separate steps.
#
#   VAULT_TEAM_ID=<team> VAULT_NOTARY_PROFILE=<notarytool keychain profile> ./release.sh
#
# Optional:
#   FEEDBACK_KIT_DIR   feedback-kit checkout (default ~/Projects/feedback-kit)
#   FEEDBACK_KIT_REF   the commit to build it from (default origin/main)
#   APPLE_SHIP_CHECK   path to apple-ship-check.mjs (default ~/.agents/bin/apple-ship-check.mjs)
#
# Output: build/dist/<version>-<build>/ (refused if it exists). Bump CURRENT_PROJECT_VERSION
# in vault.xcodeproj above every shipped build first.
#
set -euo pipefail
cd "$(dirname "$0")"

: "${VAULT_TEAM_ID:?Set VAULT_TEAM_ID to the Developer ID team}"
: "${VAULT_NOTARY_PROFILE:?Set VAULT_NOTARY_PROFILE to a notarytool Keychain profile}"
IDENTITY="Developer ID Application"
BUNDLE_ID=media.peakperspective.vault
FEEDBACK_KIT_DIR="${FEEDBACK_KIT_DIR:-$HOME/Projects/feedback-kit}"
FEEDBACK_KIT_REF="${FEEDBACK_KIT_REF:-origin/main}"
APPLE_SHIP_CHECK="${APPLE_SHIP_CHECK:-$HOME/.agents/bin/apple-ship-check.mjs}"
DMGBUILD=(uvx --from "dmgbuild==1.6.5" dmgbuild)

[[ -z "$(git status --porcelain -- . ../swift)" ]] || { echo "Commit or stash changes under macos/ and swift/ first." >&2; exit 1; }
[[ -f "$APPLE_SHIP_CHECK" ]] || { echo "apple-ship-check not found at $APPLE_SHIP_CHECK" >&2; exit 1; }

WORK=build/release
/bin/rm -rf "$PWD/$WORK"
mkdir -p "$WORK"

# FeedbackKit is private: export the pinned ref into the build folder and let
# VaultMacSupport/Package.swift pick it up. Nothing outside build/ changes.
git -C "$FEEDBACK_KIT_DIR" rev-parse --verify --quiet "$FEEDBACK_KIT_REF^{commit}" >/dev/null \
	|| { echo "feedback-kit ref $FEEDBACK_KIT_REF not found in $FEEDBACK_KIT_DIR" >&2; exit 1; }
FEEDBACK_KIT_COMMIT="$(git -C "$FEEDBACK_KIT_DIR" rev-parse "$FEEDBACK_KIT_REF^{commit}")"
mkdir -p "$WORK/deps"
git -C "$FEEDBACK_KIT_DIR" archive --prefix=feedback-kit/ "$FEEDBACK_KIT_COMMIT" Package.swift Sources | tar -x -C "$WORK/deps"
export VAULT_FEEDBACK_KIT_PATH="$PWD/$WORK/deps/feedback-kit"

echo "==> Archiving (Universal, Developer ID, feedback-kit $FEEDBACK_KIT_COMMIT)"
xcodebuild archive \
	-project vault.xcodeproj -scheme vault -configuration Release \
	-destination "generic/platform=macOS" \
	-derivedDataPath "$WORK/DerivedData" \
	-clonedSourcePackagesDirPath "$WORK/SourcePackages" \
	-archivePath "$WORK/vault.xcarchive" \
	ARCHS="arm64 x86_64" ONLY_ACTIVE_ARCH=NO \
	CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM="$VAULT_TEAM_ID" CODE_SIGN_IDENTITY="$IDENTITY" \
	ENABLE_HARDENED_RUNTIME=YES OTHER_CODE_SIGN_FLAGS=--timestamp \
	> "$WORK/archive.log" 2>&1 || { tail -40 "$WORK/archive.log" >&2; exit 1; }

# Export, never ship the raw archive: export re-signs Sparkle's nested helpers.
cat > "$WORK/ExportOptions.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>method</key><string>developer-id</string>
	<key>signingStyle</key><string>manual</string>
	<key>signingCertificate</key><string>$IDENTITY</string>
	<key>teamID</key><string>$VAULT_TEAM_ID</string>
</dict>
</plist>
EOF
echo "==> Exporting (developer-id)"
xcodebuild -exportArchive -archivePath "$WORK/vault.xcarchive" \
	-exportOptionsPlist "$WORK/ExportOptions.plist" -exportPath "$WORK/export" \
	> "$WORK/export.log" 2>&1 || { tail -40 "$WORK/export.log" >&2; exit 1; }

APP="$WORK/export/vault.app"
PLIST="$APP/Contents/Info.plist"
plist() { /usr/libexec/PlistBuddy -c "Print :$1" "$PLIST"; }
VERSION="$(plist CFBundleShortVersionString)"
BUILD="$(plist CFBundleVersion)"
[[ "$(plist CFBundleIdentifier)" == "$BUNDLE_ID" ]] || { echo "Bundle ID is $(plist CFBundleIdentifier), expected $BUNDLE_ID" >&2; exit 1; }
# SURequireSignedFeed without SUVerifyUpdateBeforeExtraction fails at startup (Sparkle error 5).
if [[ "$(plist SURequireSignedFeed)" == true && "$(plist SUVerifyUpdateBeforeExtraction 2>/dev/null)" != true ]]; then
	echo "SURequireSignedFeed needs SUVerifyUpdateBeforeExtraction" >&2
	exit 1
fi
[[ "$(lipo -archs "$APP/Contents/MacOS/vault")" == *x86_64*arm64* || "$(lipo -archs "$APP/Contents/MacOS/vault")" == *arm64*x86_64* ]] \
	|| { echo "Expected a Universal binary" >&2; exit 1; }
if otool -L "$APP/Contents/MacOS/vault" | grep -q /opt/homebrew; then
	echo "The app links a Homebrew library; it would not launch on other Macs." >&2
	exit 1
fi

OUT="build/dist/$VERSION-$BUILD"
[[ ! -e "$OUT" ]] || { echo "$OUT already exists; bump CURRENT_PROJECT_VERSION." >&2; exit 1; }
mkdir -p "$OUT"

codesign --verify --deep --strict --verbose=2 "$APP"
node "$APPLE_SHIP_CHECK" "$APP"

notarize() {
	local file="$1" log
	log="$OUT/notary-$(basename "$file").json"
	xcrun notarytool submit "$file" --keychain-profile "$VAULT_NOTARY_PROFILE" --wait --output-format json > "$log"
	grep -q '"status" *: *"Accepted"' "$log" || { echo "Notarization was not accepted for $file (see $log)." >&2; exit 1; }
}

echo "==> Notarizing the app"
ditto -c -k --sequesterRsrc --keepParent "$APP" "$WORK/vault-notarize.zip"
notarize "$WORK/vault-notarize.zip"
xcrun stapler staple "$APP"
xcrun stapler validate "$APP"
spctl --assess --type execute --verbose=2 "$APP"

# Sparkle zip: ditto keeps Sparkle.framework's symlinks, which plain zip breaks.
ZIP="$OUT/Vault-$VERSION-$BUILD.zip"
ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"

echo "==> Building the DMG"
DMG="$OUT/Vault-$VERSION-$BUILD.dmg"
"${DMGBUILD[@]}" -s dmg-settings.py -D app="$APP" "Vault" "$DMG"
codesign --force --timestamp --sign "$IDENTITY" "$DMG"
codesign --verify --strict --verbose=2 "$DMG"
notarize "$DMG"
xcrun stapler staple "$DMG"
xcrun stapler validate "$DMG"
spctl --assess --type open --context context:primary-signature --verbose=2 "$DMG"
hdiutil verify "$DMG"

# Check what people download: the zip and the DMG, each unpacked fresh.
CHECK="$(mktemp -d "${TMPDIR:-/tmp}/vault-release.XXXXXX")"
ditto -x -k "$ZIP" "$CHECK/zip"
MOUNT="$CHECK/dmg"
mkdir -p "$MOUNT"
hdiutil attach -nobrowse -readonly -mountpoint "$MOUNT" "$DMG" >/dev/null
for app in "$CHECK/zip/vault.app" "$MOUNT/vault.app"; do
	codesign --verify --deep --strict --verbose=2 "$app"
	spctl --assess --type execute --verbose=2 "$app"
	xcrun stapler validate "$app"
done
hdiutil detach "$MOUNT" >/dev/null

(cd "$OUT" && shasum -a 256 "$(basename "$ZIP")" "$(basename "$DMG")" > SHA256SUMS)
echo "$FEEDBACK_KIT_COMMIT" > "$OUT/feedback-kit-commit"
echo
echo "Built $OUT (Vault $VERSION ($BUILD), Universal):"
cat "$OUT/SHA256SUMS"
echo "Next: upload the zip, DMG and SHA256SUMS as release v$VERSION-$BUILD, then run ./appcast.sh $OUT."
