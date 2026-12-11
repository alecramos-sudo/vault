# Sourced by the release scripts. Fetches Sparkle's command-line tools (generate_keys,
# sign_update, generate_appcast) for the exact version the app links, verifies the
# tarball's SHA-256, and exports SPARKLE_BIN. They live under the git-ignored build/.
#
# Keep SPARKLE_VERSION in step with the exactVersion pin in vault.xcodeproj.

SPARKLE_VERSION=2.10.1
SPARKLE_SHA256=1a856d2a9edb8e628de88121d7be04cf0e2167f8641650b78fca00b14244cf27

_sparkle_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/build/tools/sparkle-$SPARKLE_VERSION"
if [[ ! -x "$_sparkle_dir/bin/sign_update" ]]; then
	_sparkle_tar="$(dirname "$_sparkle_dir")/Sparkle-$SPARKLE_VERSION.tar.xz"
	mkdir -p "$(dirname "$_sparkle_dir")"
	curl -fsSL -o "$_sparkle_tar" \
		"https://github.com/sparkle-project/Sparkle/releases/download/$SPARKLE_VERSION/Sparkle-$SPARKLE_VERSION.tar.xz"
	echo "$SPARKLE_SHA256  $_sparkle_tar" | shasum -a 256 -c - >/dev/null \
		|| { echo "Sparkle $SPARKLE_VERSION tarball checksum mismatch" >&2; return 1; }
	mkdir -p "$_sparkle_dir"
	tar -xf "$_sparkle_tar" -C "$_sparkle_dir"
fi
export SPARKLE_BIN="$_sparkle_dir/bin"
