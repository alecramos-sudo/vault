#!/usr/bin/env bash
#
# TestFlight release steps for the iPhone app. Each step is separate; validation and
# upload stay apart so a person can approve the exact IPA before it leaves the machine.
#
#   TEAM_ID=<team> ./release.sh archive    # FeedbackKit-linked Release archive, automatic signing
#   TEAM_ID=<team> ./release.sh export     # app-store-connect IPA (registers the bundle ID and profile)
#   ./release.sh inspect                   # signature, profile, entitlements and versions of the IPA
#   ./release.sh validate                  # Apple's validation (needs the App Store Connect record)
#   ASC_APP_ID=<id> ./release.sh upload    # upload that IPA
#   ASC_APP_ID=<id> GROUP_ID=<id> ./release.sh testflight   # add this build to the internal group
#
# FeedbackKit is private, so the committed project doesn't reference it. `archive` exports
# feedback-kit's FEEDBACK_KIT_REF (default origin/main) from FEEDBACK_KIT_DIR into
# build/feedback-kit and links it through a generated VaultRelease.xcodeproj.
# Signing identities, the team and App Store Connect credentials come from this machine:
# Xcode's signed-in account for signing, and the `asc` CLI's stored key profile for
# validation and upload. Nothing secret is passed on a command line.
#
set -euo pipefail
cd "$(dirname "$0")"

FEEDBACK_KIT_DIR="${FEEDBACK_KIT_DIR:-$HOME/Projects/feedback-kit}"
FEEDBACK_KIT_REF="${FEEDBACK_KIT_REF:-origin/main}"
BUILD=build/release
VERSION=$(sed -n 's/.*MARKETING_VERSION = \(.*\);/\1/p' vault.xcodeproj/project.pbxproj | sort -u)
NUMBER=$(sed -n 's/.*CURRENT_PROJECT_VERSION = \(.*\);/\1/p' vault.xcodeproj/project.pbxproj | sort -u)
ARCHIVE="$BUILD/Vault-$VERSION-$NUMBER.xcarchive"
EXPORT="$BUILD/Vault-$VERSION-$NUMBER"
IPA="$EXPORT/vault.ipa"

need_team() { [[ -n "${TEAM_ID:-}" ]] || { echo "set TEAM_ID to the signing team" >&2; exit 2; }; }

case "${1:-}" in
archive)
	need_team
	[[ "$(echo "$VERSION" | wc -l)" -eq 1 && "$(echo "$NUMBER" | wc -l)" -eq 1 ]] || {
		echo "targets disagree on MARKETING_VERSION or CURRENT_PROJECT_VERSION" >&2
		exit 1
	}
	[[ ! -e "$ARCHIVE" ]] || { echo "$ARCHIVE exists: bump CURRENT_PROJECT_VERSION for a new build" >&2; exit 1; }
	git -C "$FEEDBACK_KIT_DIR" fetch -q origin
	rm -rf build/feedback-kit && mkdir -p build/feedback-kit "$BUILD"
	git -C "$FEEDBACK_KIT_DIR" archive "$FEEDBACK_KIT_REF" | tar -x -C build/feedback-kit
	echo "FeedbackKit $(git -C "$FEEDBACK_KIT_DIR" rev-parse --short "$FEEDBACK_KIT_REF")"
	python3 scripts/with-feedback-kit.py . build/feedback-kit
	xcodebuild archive \
		-project VaultRelease.xcodeproj -scheme vault -configuration Release \
		-destination 'generic/platform=iOS' -archivePath "$ARCHIVE" \
		-derivedDataPath "$BUILD/dd" -allowProvisioningUpdates \
		CODE_SIGN_STYLE=Automatic DEVELOPMENT_TEAM="$TEAM_ID"
	;;
export)
	need_team
	plist="$BUILD/ExportOptions.plist"
	cat >"$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>method</key><string>app-store-connect</string>
	<key>destination</key><string>export</string>
	<key>signingStyle</key><string>automatic</string>
	<key>signingCertificate</key><string>Apple Distribution</string>
	<key>teamID</key><string>$TEAM_ID</string>
	<key>manageAppVersionAndBuildNumber</key><false/>
	<key>uploadSymbols</key><true/>
</dict>
</plist>
EOF
	rm -rf "$EXPORT"
	xcodebuild -exportArchive -archivePath "$ARCHIVE" -exportPath "$EXPORT" \
		-exportOptionsPlist "$plist" -allowProvisioningUpdates
	shasum -a 256 "$IPA"
	;;
inspect)
	work=$(mktemp -d)
	trap 'rm -r "$work"' EXIT
	unzip -q "$IPA" -d "$work"
	app="$work/Payload/vault.app"
	codesign --verify --strict --verbose=2 "$app"
	codesign -dvv "$app" 2>&1 | grep -E '^(Authority|TeamIdentifier|Identifier)=' | head -4
	codesign -d --entitlements - --xml "$app" | plutil -p -
	security cms -D -i "$app/embedded.mobileprovision" >"$work/profile.plist"
	plutil -extract Entitlements.application-identifier raw "$work/profile.plist"
	plutil -extract ExpirationDate raw "$work/profile.plist"
	echo "devices in profile: $(plutil -extract ProvisionedDevices raw "$work/profile.plist" 2>/dev/null || echo none)"
	plutil -p "$app/Info.plist" | grep -E 'CFBundleIdentifier|CFBundleShortVersionString|CFBundleVersion|ITSAppUsesNonExemptEncryption|MinimumOSVersion'
	[[ -d "$app/PrivacyInfo.xcprivacy" || -f "$app/PrivacyInfo.xcprivacy" ]] && echo "privacy manifest: present"
	shasum -a 256 "$IPA"
	;;
validate)
	asc xcode validate --ipa "$IPA"
	;;
upload)
	[[ -n "${ASC_APP_ID:-}" ]] || { echo "set ASC_APP_ID" >&2; exit 2; }
	shasum -a 256 "$IPA"
	asc builds upload --app "$ASC_APP_ID" --ipa "$IPA" --verify-timeout 60s
	;;
testflight)
	[[ -n "${ASC_APP_ID:-}" && -n "${GROUP_ID:-}" ]] || { echo "set ASC_APP_ID and GROUP_ID" >&2; exit 2; }
	build_id=$(asc builds info --app "$ASC_APP_ID" --build-number "$NUMBER" --version "$VERSION" --platform IOS --output json |
		python3 -c 'import json, sys; print(json.load(sys.stdin)["data"]["id"])')
	asc builds add-groups --build-id "$build_id" --group "$GROUP_ID"
	asc builds info --build-id "$build_id" --output json |
		python3 -c 'import json, sys; a = json.load(sys.stdin)["data"]["attributes"]; print(a.get("version"), a.get("processingState"))'
	;;
*)
	sed -n '3,19p' "$0"
	exit 2
	;;
esac
