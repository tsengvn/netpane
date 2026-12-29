#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"
APP_DIR="$ROOT_DIR/macos/NetpaneApp"
DIST_APP="$ROOT_DIR/dist/Netpane.app"

export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-15.0}"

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

echo "==> [1/4] Building slim pure-Rust C-ABI static library (netpane-ffi release, macOS ${MACOSX_DEPLOYMENT_TARGET}+)..."
cd "$ROOT_DIR"
cargo build -p netpane-ffi --release

echo "==> [2/4] Ensuring AppIcon.icns & Menu Bar template icons exist..."
if [[ ! -f "$APP_DIR/Resources/AppIcon.icns" ]]; then
    if [[ -z "${NETPANE_ICON_SRC:-}" || ! -f "$NETPANE_ICON_SRC" ]]; then
        echo "ERROR: $APP_DIR/Resources/AppIcon.icns is missing. Set NETPANE_ICON_SRC=/path/to/icon.jpg to regenerate it." >&2
        exit 1
    fi
    mkdir -p "$APP_DIR/Resources"
    swift "$APP_DIR/scripts/build_app_icon.swift" "$NETPANE_ICON_SRC" "$APP_DIR/Resources"
fi

echo "==> [3/4] Building native Swift 6 / SwiftUI + AppKit binary..."
cd "$APP_DIR"
swift build -c release

SWIFT_BIN="$APP_DIR/.build/release/Netpane"
if [[ ! -f "$SWIFT_BIN" ]]; then
    echo "ERROR: Expected Swift binary not found at $SWIFT_BIN" >&2
    exit 1
fi

echo "==> [4/4] Packaging self-contained $DIST_APP..."
rm -rf "$DIST_APP"
mkdir -p "$DIST_APP/Contents/MacOS" "$DIST_APP/Contents/Resources"
cp "$SWIFT_BIN" "$DIST_APP/Contents/MacOS/Netpane"
chmod +x "$DIST_APP/Contents/MacOS/Netpane"
sed \
    -e 's/\$(EXECUTABLE_NAME)/Netpane/g' \
    -e 's/\$(PRODUCT_BUNDLE_IDENTIFIER)/dev.hino.netpane.direct/g' \
    -e 's/\$(PRODUCT_NAME)/Netpane/g' \
    -e 's/\$(MARKETING_VERSION)/1.0.1/g' \
    -e 's/\$(CURRENT_PROJECT_VERSION)/101/g' \
    "$APP_DIR/Info-Direct.plist" > "$DIST_APP/Contents/Info.plist"
plutil -lint "$DIST_APP/Contents/Info.plist" >/dev/null
find "$APP_DIR/Resources" -maxdepth 1 -type f -exec cp {} "$DIST_APP/Contents/Resources/" \;

# Ad-hoc sign cleanly (or use NETPANE_CODESIGN_IDENTITY if provided).
SIGN_ID="${NETPANE_CODESIGN_IDENTITY:--}"
codesign --force --deep --sign "$SIGN_ID" "$DIST_APP"

echo "Done! Built $DIST_APP"
ls -lh "$DIST_APP/Contents/MacOS/Netpane" "$DIST_APP/Contents/Resources/"
