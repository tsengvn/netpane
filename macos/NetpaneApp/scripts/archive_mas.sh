#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ROOT_DIR="$(cd "$APP_DIR/../.." && pwd)"

MODE="auto"
for arg in "$@"; do
  case "$arg" in
    --verify-only) MODE="verify-only" ;;
    --signed) MODE="signed" ;;
    *)
      echo "Unknown argument: $arg" >&2
      echo "Usage: $0 [--verify-only|--signed]" >&2
      exit 2
      ;;
  esac
done

TEAM_ID="${NETPANE_TEAM_ID:-}"
UNIVERSAL="${NETPANE_UNIVERSAL:-0}"
ARCHIVE_PATH="$ROOT_DIR/dist/NetpaneMAS.xcarchive"
PKG_PATH="$ROOT_DIR/dist/NetpaneMAS.pkg"

export PATH="$HOME/.cargo/bin:$PATH"
export MACOSX_DEPLOYMENT_TARGET="15.0"

has_mas_signing() {
  security find-identity -v -p codesigning 2>/dev/null | grep -q "Apple Distribution" && \
    security find-identity -v -p basic 2>/dev/null | grep -Eq "3rd Party Mac Developer Installer|Mac Installer Distribution"
}

if [[ "$MODE" == "auto" ]]; then
  if has_mas_signing; then
    MODE="signed"
  else
    echo "Notice: Apple Distribution / Mac Installer Distribution identities not found; running --verify-only."
    MODE="verify-only"
  fi
fi

if [[ "$MODE" == "signed" && -z "$TEAM_ID" ]]; then
  echo "ERROR: NETPANE_TEAM_ID must be set when running --signed (e.g. NETPANE_TEAM_ID=<TEAM_ID> $0 --signed)." >&2
  exit 1
fi

echo "==> Building pure-Rust libnetpane_ffi.a (release, universal=$UNIVERSAL)..."
if [[ "$UNIVERSAL" == "1" ]]; then
  cargo build -p netpane-ffi --release --target aarch64-apple-darwin
  cargo build -p netpane-ffi --release --target x86_64-apple-darwin
  mkdir -p "$ROOT_DIR/target/release"
  lipo -create \
    "$ROOT_DIR/target/aarch64-apple-darwin/release/libnetpane_ffi.a" \
    "$ROOT_DIR/target/x86_64-apple-darwin/release/libnetpane_ffi.a" \
    -output "$ROOT_DIR/target/release/libnetpane_ffi.a"
else
  cargo build -p netpane-ffi --release
fi

echo "==> Checking deterministic Netpane.xcodeproj..."
python3 "$APP_DIR/scripts/generate_xcodeproj.py" --check

mkdir -p "$ROOT_DIR/dist"
rm -rf "$ARCHIVE_PATH"

if [[ "$UNIVERSAL" == "1" ]]; then
  ARCH_ARGS=(ARCHS="arm64 x86_64")
else
  ARCH_ARGS=(ARCHS="$(uname -m)")
fi

if [[ "$MODE" == "verify-only" ]]; then
  echo "==> Archiving NetpaneMAS (verify-only, unsigned)..."
  xcodebuild \
    -project "$ROOT_DIR/macos/Netpane.xcodeproj" \
    -scheme NetpaneMAS \
    -configuration Release \
    -archivePath "$ARCHIVE_PATH" \
    "${ARCH_ARGS[@]}" \
    CODE_SIGN_IDENTITY="-" \
    CODE_SIGNING_REQUIRED=NO \
    CODE_SIGNING_ALLOWED=NO \
    archive

  APP_BUNDLE="$ARCHIVE_PATH/Products/Applications/Netpane.app"
  APPEX_BUNDLE="$APP_BUNDLE/Contents/PlugIns/NetpaneProxyExtension.appex"

  echo "==> Validating MAS archive bundle integrity..."
  test -x "$APP_BUNDLE/Contents/MacOS/Netpane"
  test -x "$APPEX_BUNDLE/Contents/MacOS/NetpaneProxyExtension"
  plutil -lint "$APP_BUNDLE/Contents/Info.plist"
  plutil -lint "$APPEX_BUNDLE/Contents/Info.plist"
  plutil -lint "$APP_BUNDLE/Contents/Resources/PrivacyInfo.xcprivacy"
  plutil -lint "$APPEX_BUNDLE/Contents/Resources/PrivacyInfo.xcprivacy"
  plutil -lint "$APP_DIR/Entitlements/NetpaneMAS.entitlements"
  plutil -lint "$APP_DIR/Entitlements/NetpaneProxyExtension.entitlements"

  EXT_POINT="$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionPointIdentifier' "$APPEX_BUNDLE/Contents/Info.plist")"
  if [[ "$EXT_POINT" != "com.apple.networkextension.app-proxy" ]]; then
    echo "ERROR: Invalid NSExtensionPointIdentifier: $EXT_POINT" >&2
    exit 1
  fi

  for ent in "$APP_DIR/Entitlements/NetpaneMAS.entitlements" "$APP_DIR/Entitlements/NetpaneProxyExtension.entitlements"; do
    if grep -q "systemextension" "$ent"; then
      echo "ERROR: Forbidden -systemextension entitlement in $ent (violates TN3134)" >&2
      exit 1
    fi
    if ! grep -q "<string>app-proxy-provider</string>" "$ent"; then
      echo "ERROR: Missing app-proxy-provider entitlement in $ent" >&2
      exit 1
    fi
  done

  echo "✓ MAS verify-only archive validated at $ARCHIVE_PATH"
  exit 0
fi

echo "==> Archiving NetpaneMAS (signed)..."
CODE_SIGN_STYLE="${NETPANE_CODE_SIGN_STYLE:-Automatic}"
xcodebuild \
  -project "$ROOT_DIR/macos/Netpane.xcodeproj" \
  -scheme NetpaneMAS \
  -configuration Release \
  -archivePath "$ARCHIVE_PATH" \
  "${ARCH_ARGS[@]}" \
  DEVELOPMENT_TEAM="$TEAM_ID" \
  CODE_SIGN_STYLE="$CODE_SIGN_STYLE" \
  -allowProvisioningUpdates \
  archive

APP_BUNDLE="$ARCHIVE_PATH/Products/Applications/Netpane.app"
APPEX_BUNDLE="$APP_BUNDLE/Contents/PlugIns/NetpaneProxyExtension.appex"
codesign --verify --deep --strict "$APPEX_BUNDLE"
codesign --verify --deep --strict "$APP_BUNDLE"

EXPORT_OPTS="$(mktemp /tmp/netpane-export-mas-XXXXXX.plist)"
trap 'rm -f "$EXPORT_OPTS"' EXIT
cat > "$EXPORT_OPTS" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>
    <string>app-store-connect</string>
    <key>teamID</key>
    <string>${TEAM_ID}</string>
    <key>uploadSymbols</key>
    <true/>
</dict>
</plist>
EOF

rm -rf "$ROOT_DIR/dist/mas-export"
xcodebuild -exportArchive \
  -archivePath "$ARCHIVE_PATH" \
  -exportOptionsPlist "$EXPORT_OPTS" \
  -exportPath "$ROOT_DIR/dist/mas-export" \
  -allowProvisioningUpdates

EXPORTED_PKG="$(find "$ROOT_DIR/dist/mas-export" -name '*.pkg' | head -n 1 || true)"
if [[ -n "$EXPORTED_PKG" ]]; then
  cp -f "$EXPORTED_PKG" "$PKG_PATH"
  pkgutil --check-signature "$PKG_PATH"
  echo "✓ Signed MAS installer exported to $PKG_PATH"
  echo "Validate/Upload via Transporter or:"
  echo "  xcrun altool --validate-app -f $PKG_PATH -t macos -u <apple-id> -p <app-specific-password>"
else
  echo "Export completed in $ROOT_DIR/dist/mas-export"
fi
