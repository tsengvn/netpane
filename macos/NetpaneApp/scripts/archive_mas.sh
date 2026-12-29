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

# Scrub local filesystem paths from Rust release artifacts (general prefix first, specific after).
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
REMAP_FLAGS=(
  "--remap-path-prefix=${HOME}=/home"
  "--remap-path-prefix=${CARGO_HOME_DIR}=/cargo"
  "--remap-path-prefix=${CARGO_HOME_DIR}/registry/src=/cargo/registry/src"
  "--remap-path-prefix=${RUSTUP_HOME_DIR}=/rustup"
  "--remap-path-prefix=${ROOT_DIR}=/workspace"
)
UNIT_SEP=$'\x1f'
ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS:-}"
if [[ -z "$ENCODED_RUSTFLAGS" && -n "${RUSTFLAGS:-}" ]]; then
  read -r -a _existing_rustflags <<< "$RUSTFLAGS"
  if (( ${#_existing_rustflags[@]} > 0 )); then
    for _f in "${_existing_rustflags[@]}"; do
      ENCODED_RUSTFLAGS="${ENCODED_RUSTFLAGS:+${ENCODED_RUSTFLAGS}${UNIT_SEP}}${_f}"
    done
  fi
fi
for _f in "${REMAP_FLAGS[@]}"; do
  ENCODED_RUSTFLAGS="${ENCODED_RUSTFLAGS:+${ENCODED_RUSTFLAGS}${UNIT_SEP}}${_f}"
done
export CARGO_ENCODED_RUSTFLAGS="$ENCODED_RUSTFLAGS"

C_REMAP_FLAGS="-ffile-prefix-map=${HOME}=/home -ffile-prefix-map=${CARGO_HOME_DIR}=/cargo -ffile-prefix-map=${CARGO_HOME_DIR}/registry/src=/cargo/registry/src -ffile-prefix-map=${RUSTUP_HOME_DIR}=/rustup -ffile-prefix-map=${ROOT_DIR}=/workspace"
export CFLAGS="${CFLAGS:+${CFLAGS} }${C_REMAP_FLAGS}"
export ASMFLAGS="${ASMFLAGS:+${ASMFLAGS} }-fdebug-prefix-map=${HOME}=/home -fdebug-prefix-map=${CARGO_HOME_DIR}=/cargo -fdebug-prefix-map=${CARGO_HOME_DIR}/registry/src=/cargo/registry/src -fdebug-prefix-map=${RUSTUP_HOME_DIR}=/rustup -fdebug-prefix-map=${ROOT_DIR}=/workspace"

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
CODE_SIGN_STYLE="${NETPANE_CODE_SIGN_STYLE:-Manual}"
APP_BUNDLE="$ARCHIVE_PATH/Products/Applications/Netpane.app"
APPEX_BUNDLE="$APP_BUNDLE/Contents/PlugIns/NetpaneProxyExtension.appex"

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/netpane-mas-sign-XXXXXX")"
trap 'rm -rf "$WORK_TMP"' EXIT
EXPORT_OPTS="$WORK_TMP/ExportOptions.plist"
SIGNING_XCCONFIG="$WORK_TMP/mas-signing.xcconfig"

if [[ "$CODE_SIGN_STYLE" == "Manual" ]]; then
  INSTALLER_CERT="3rd Party Mac Developer Installer"
  if ! security find-identity -v -p basic 2>/dev/null | grep -q "3rd Party Mac Developer Installer"; then
    if security find-identity -v -p basic 2>/dev/null | grep -q "Mac Installer Distribution"; then
      INSTALLER_CERT="Mac Installer Distribution"
    else
      echo "ERROR: No Mac App Store installer signing certificate found in Keychain." >&2
      exit 1
    fi
  fi

  APP_BUNDLE_ID="dev.hino.netpane"
  EXT_BUNDLE_ID="dev.hino.netpane.proxy-extension"

  python3 - "$TEAM_ID" "$APP_BUNDLE_ID" "$EXT_BUNDLE_ID" "$INSTALLER_CERT" "$SIGNING_XCCONFIG" "$EXPORT_OPTS" <<'PY'
from __future__ import annotations

import datetime
import os
import pathlib
import plistlib
import subprocess
import sys

team_id, app_bid, ext_bid, installer_cert, xcconfig_path, export_opts_path = sys.argv[1:7]

search_dirs = [
    pathlib.Path.home() / "Library/Developer/Xcode/UserData/Provisioning Profiles",
    pathlib.Path.home() / "Library/MobileDevice/Provisioning Profiles",
]

def decode_profile(path: pathlib.Path) -> dict | None:
    try:
        raw = subprocess.check_output(
            ["security", "cms", "-D", "-i", str(path)],
            stderr=subprocess.DEVNULL,
        )
        return plistlib.loads(raw)
    except Exception:
        return None

def normalize_dt(dt: datetime.datetime) -> datetime.datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)

def validate_mas_profile(pl: dict, expected_bid: str) -> tuple[bool, str]:
    teams = pl.get("TeamIdentifier") or []
    if team_id not in teams:
        return False, "TeamIdentifier mismatch"
    if "ProvisionedDevices" in pl:
        return False, "Contains ProvisionedDevices (not a MAS distribution profile)"
    exp = pl.get("ExpirationDate")
    if not isinstance(exp, datetime.datetime):
        return False, "Missing ExpirationDate"
    now = datetime.datetime.now(datetime.timezone.utc)
    if normalize_dt(exp) <= now:
        return False, f"Expired on {normalize_dt(exp).date().isoformat()}"
    ents = pl.get("Entitlements") or {}
    expected_app_id = f"{team_id}.{expected_bid}"
    if ents.get("com.apple.application-identifier") != expected_app_id:
        return False, "application-identifier mismatch"
    ne = ents.get("com.apple.developer.networking.networkextension") or []
    if "app-proxy-provider" not in ne:
        return False, "Missing app-proxy-provider in networkextension entitlement"
    if not pl.get("UUID"):
        return False, "Missing UUID"
    return True, "ok"

def find_profile(expected_bid: str, override: str) -> tuple[str, datetime.datetime]:
    candidates: list[tuple[datetime.datetime, str]] = []
    if override:
        ov_path = pathlib.Path(override).expanduser()
        if ov_path.is_file():
            pl = decode_profile(ov_path)
            if not pl:
                raise SystemExit(f"ERROR: Could not decode override profile for {expected_bid}.")
            ok, reason = validate_mas_profile(pl, expected_bid)
            if not ok:
                raise SystemExit(f"ERROR: Override profile for {expected_bid} invalid: {reason}")
            return pl["UUID"], normalize_dt(pl["ExpirationDate"])
        # Treat override as UUID.
        for d in search_dirs:
            for ext in (".provisionprofile", ".mobileprovision"):
                p = d / f"{override}{ext}"
                if p.is_file():
                    pl = decode_profile(p)
                    if pl:
                        ok, reason = validate_mas_profile(pl, expected_bid)
                        if not ok:
                            raise SystemExit(f"ERROR: Override profile UUID for {expected_bid} invalid: {reason}")
                        return pl["UUID"], normalize_dt(pl["ExpirationDate"])
        raise SystemExit(f"ERROR: Override profile for {expected_bid} not found.")

    seen_uuids: set[str] = set()
    for d in search_dirs:
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.provisionprofile")):
            pl = decode_profile(p)
            if not pl:
                continue
            uid = pl.get("UUID")
            if not uid or uid in seen_uuids:
                continue
            ok, _ = validate_mas_profile(pl, expected_bid)
            if ok:
                seen_uuids.add(uid)
                candidates.append((normalize_dt(pl["ExpirationDate"]), uid))

    if not candidates:
        raise SystemExit(
            f"ERROR: No non-expired MAS distribution provisioning profile found for {expected_bid}. "
            "Install it in ~/Library/Developer/Xcode/UserData/Provisioning Profiles/ or pass NETPANE_APP_PROFILE / NETPANE_EXT_PROFILE."
        )
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1], candidates[0][0]

app_uuid, app_exp = find_profile(app_bid, os.environ.get("NETPANE_APP_PROFILE", "").strip())
ext_uuid, ext_exp = find_profile(ext_bid, os.environ.get("NETPANE_EXT_PROFILE", "").strip())

print(f"Matched MAS distribution profile for {app_bid} (expires {app_exp.date().isoformat()})")
print(f"Matched MAS distribution profile for {ext_bid} (expires {ext_exp.date().isoformat()})")

xcconfig = "\n".join([
    f"DEVELOPMENT_TEAM = {team_id}",
    "CODE_SIGN_STYLE = Manual",
    "CODE_SIGN_IDENTITY = Apple Distribution",
    f"PROFILE_SPEC_FOR_NetpaneMAS = {app_uuid}",
    f"PROFILE_SPEC_FOR_NetpaneProxyExtension = {ext_uuid}",
    "PROVISIONING_PROFILE_SPECIFIER = $(PROFILE_SPEC_FOR_$(TARGET_NAME))",
    "",
])
pathlib.Path(xcconfig_path).write_text(xcconfig, encoding="utf-8")

export_opts = {
    "method": "app-store-connect",
    "signingStyle": "manual",
    "teamID": team_id,
    "signingCertificate": "Apple Distribution",
    "installerSigningCertificate": installer_cert,
    "uploadSymbols": True,
    "provisioningProfiles": {
        app_bid: app_uuid,
        ext_bid: ext_uuid,
    },
}
with open(export_opts_path, "wb") as f:
    plistlib.dump(export_opts, f)
PY

  xcodebuild \
    -project "$ROOT_DIR/macos/Netpane.xcodeproj" \
    -scheme NetpaneMAS \
    -configuration Release \
    -archivePath "$ARCHIVE_PATH" \
    -xcconfig "$SIGNING_XCCONFIG" \
    "${ARCH_ARGS[@]}" \
    archive

  codesign --verify --deep --strict "$APPEX_BUNDLE"
  codesign --verify --deep --strict "$APP_BUNDLE"

  rm -rf "$ROOT_DIR/dist/mas-export"
  if xcodebuild -exportArchive \
    -archivePath "$ARCHIVE_PATH" \
    -exportOptionsPlist "$EXPORT_OPTS" \
    -exportPath "$ROOT_DIR/dist/mas-export"; then
    EXPORTED_PKG="$(find "$ROOT_DIR/dist/mas-export" -name '*.pkg' | head -n 1 || true)"
    if [[ -n "$EXPORTED_PKG" ]]; then
      cp -f "$EXPORTED_PKG" "$PKG_PATH"
      echo "Export path used: xcodebuild -exportArchive"
    else
      echo "ERROR: xcodebuild -exportArchive completed without producing a .pkg" >&2
      exit 1
    fi
  else
    echo "Notice: xcodebuild -exportArchive failed for manual MAS export; falling back to productbuild."
    productbuild \
      --component "$APP_BUNDLE" /Applications \
      --sign "$INSTALLER_CERT" \
      "$PKG_PATH"
    echo "Export path used: productbuild fallback"
  fi
else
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

  codesign --verify --deep --strict "$APPEX_BUNDLE"
  codesign --verify --deep --strict "$APP_BUNDLE"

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
    echo "Export path used: xcodebuild -exportArchive"
  else
    echo "Export completed in $ROOT_DIR/dist/mas-export"
  fi
fi

if [[ -f "$PKG_PATH" ]]; then
  pkgutil --check-signature "$PKG_PATH"
  echo "✓ Signed MAS installer exported to $PKG_PATH"
  echo "Validate/Upload via Transporter or:"
  echo "  xcrun altool --validate-app -f $PKG_PATH -t macos -u <apple-id> -p <app-specific-password>"
fi
