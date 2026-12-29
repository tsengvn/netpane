#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ROOT_DIR="$(cd "$APP_DIR/../.." && pwd)"

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    *)
      echo "Unknown argument: $arg" >&2
      echo "Usage: $0 [--dry-run]" >&2
      exit 2
      ;;
  esac
done

export PATH="$HOME/.cargo/bin:$PATH"
export MACOSX_DEPLOYMENT_TARGET="15.0"

if [[ "$DRY_RUN" != "1" && -n "${NETPANE_DEVELOPER_ID:-}" && -z "${NETPANE_TEAM_ID:-}" ]]; then
  echo "ERROR: NETPANE_TEAM_ID must be set when signing with Developer ID (e.g. NETPANE_TEAM_ID=<TEAM_ID> NETPANE_DEVELOPER_ID=... $0)." >&2
  exit 1
fi

echo "==> Building pure-Rust libnetpane_ffi.a (release)..."
cargo build -p netpane-ffi --release

echo "==> Building NetpaneDirect via Xcode..."
DERIVED_DIR="$ROOT_DIR/dist/DerivedData-Direct"
rm -rf "$DERIVED_DIR"
xcodebuild \
  -project "$ROOT_DIR/macos/Netpane.xcodeproj" \
  -scheme NetpaneDirect \
  -configuration Release \
  -derivedDataPath "$DERIVED_DIR" \
  ARCHS="$(uname -m)" \
  CODE_SIGN_IDENTITY="-" \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGNING_ALLOWED=NO \
  build

BUILT_APP="$DERIVED_DIR/Build/Products/Release/Netpane.app"
test -x "$BUILT_APP/Contents/MacOS/Netpane"

DMG_PATH="$ROOT_DIR/dist/Netpane-Direct.dmg"
STAGING_DIR="$(mktemp -d /tmp/netpane-dmg-XXXXXX)"
trap 'rm -rf "$STAGING_DIR"' EXIT

cp -R "$BUILT_APP" "$STAGING_DIR/Netpane.app"
ln -s /Applications "$STAGING_DIR/Applications"

if [[ "$DRY_RUN" == "1" || -z "${NETPANE_DEVELOPER_ID:-}" ]]; then
  echo "==> Creating unsigned dry-run DMG..."
  rm -f "$DMG_PATH"
  hdiutil create -volname "Netpane" -srcfolder "$STAGING_DIR" -ov -format UDZO "$DMG_PATH"
  echo "✓ Dry-run Direct DMG created at $DMG_PATH (skipped Developer ID signing & notarization)"
  exit 0
fi

echo "==> Signing Netpane.app with Developer ID Application..."
codesign --force --deep --options runtime --timestamp \
  --entitlements "$APP_DIR/Entitlements/NetpaneDirect.entitlements" \
  --sign "$NETPANE_DEVELOPER_ID" \
  "$STAGING_DIR/Netpane.app"

codesign --verify --deep --strict --verbose=2 "$STAGING_DIR/Netpane.app"
spctl --assess --type execute --verbose=2 "$STAGING_DIR/Netpane.app"

echo "==> Creating signed compressed DMG..."
rm -f "$DMG_PATH"
hdiutil create -volname "Netpane" -srcfolder "$STAGING_DIR" -ov -format UDZO "$DMG_PATH"
codesign --force --timestamp --sign "$NETPANE_DEVELOPER_ID" "$DMG_PATH"

if [[ -n "${NETPANE_NOTARY_PROFILE:-}" ]]; then
  echo "==> Submitting DMG for Apple notarization..."
  xcrun notarytool submit "$DMG_PATH" --keychain-profile "$NETPANE_NOTARY_PROFILE" --wait
  xcrun stapler staple "$DMG_PATH"
  echo "✓ Signed & notarized Direct DMG ready at $DMG_PATH"
else
  echo "✓ Signed Direct DMG ready at $DMG_PATH (set NETPANE_NOTARY_PROFILE to notarize)"
fi
