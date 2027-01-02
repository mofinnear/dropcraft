#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRCS=("$ROOT/Sources"/*.swift)
VERSION="${DROPCRAFT_VERSION:-1.2.2}"
MODE="install"
DIST_DIR="$ROOT/dist"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dist) MODE="dist"; shift ;;
    --release)
      MODE="release"
      if [[ $# -gt 1 && "${2:-}" != --* ]]; then
        VERSION="$2"; shift 2
      else
        shift
      fi
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

if [[ -d "/Volumes/LQ1000" ]]; then
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/Volumes/LQ1000/dropcraft-target.noindex}"
  BUILD_TMP="${BUILD_TMP:-/Volumes/LQ1000/build-cache.noindex/dropcraft-build}"
else
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/.build/cargo-target}"
  BUILD_TMP="${BUILD_TMP:-$ROOT/.build/dropcraft-build}"
fi
mkdir -p "$BUILD_TMP" "$CARGO_TARGET_DIR"

if [[ "$MODE" == "install" ]]; then
  APP_BUNDLE="${APP_BUNDLE:-/Applications/DropCraft.app}"
else
  mkdir -p "$DIST_DIR"
  APP_BUNDLE="$BUILD_TMP/DropCraft.app"
fi

echo "[1/5] Building Universal Rust dropcraft-agent (arm64 + x86_64)..."
(
  cd "$ROOT/agent-rs"
  cargo build --release --target aarch64-apple-darwin
  cargo build --release --target x86_64-apple-darwin
)
lipo -create -output "$BUILD_TMP/dropcraft-agent" \
  "$CARGO_TARGET_DIR/aarch64-apple-darwin/release/dropcraft-agent" \
  "$CARGO_TARGET_DIR/x86_64-apple-darwin/release/dropcraft-agent"
chmod +x "$BUILD_TMP/dropcraft-agent"

echo "[2/5] Compiling DropCraft v${VERSION} Universal SwiftUI binary (arm64 + x86_64, minos 13.0)..."
FRAMEWORKS=(
  -framework SwiftUI -framework AppKit -framework Foundation -framework UniformTypeIdentifiers
)

swiftc -O -target arm64-apple-macos13.0 -parse-as-library \
  "${FRAMEWORKS[@]}" "${SRCS[@]}" -o "$BUILD_TMP/DropCraft-arm64"

swiftc -O -target x86_64-apple-macos13.0 -parse-as-library \
  "${FRAMEWORKS[@]}" "${SRCS[@]}" -o "$BUILD_TMP/DropCraft-x86_64"

lipo -create -output "$BUILD_TMP/DropCraft" "$BUILD_TMP/DropCraft-arm64" "$BUILD_TMP/DropCraft-x86_64"

echo "[3/5] Assembling $APP_BUNDLE ..."
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"
cp "$BUILD_TMP/DropCraft" "$APP_BUNDLE/Contents/MacOS/DropCraft"
cp "$BUILD_TMP/dropcraft-agent" "$APP_BUNDLE/Contents/MacOS/dropcraft-agent"
chmod +x "$APP_BUNDLE/Contents/MacOS/DropCraft" "$APP_BUNDLE/Contents/MacOS/dropcraft-agent"

if [[ -f "$ROOT/assets/DropCraft.icns" ]]; then
  cp "$ROOT/assets/DropCraft.icns" "$APP_BUNDLE/Contents/Resources/DropCraft.icns"
fi

cat > "$APP_BUNDLE/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>DropCraft</string>
  <key>CFBundleName</key>
  <string>DropCraft</string>
  <key>CFBundleExecutable</key>
  <string>DropCraft</string>
  <key>CFBundleIdentifier</key>
  <string>io.github.mofinnear.dropcraft</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>CFBundleIconFile</key>
  <string>DropCraft</string>
  <key>LSApplicationCategoryType</key>
  <string>public.app-category.utilities</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsArbitraryLoads</key>
    <true/>
  </dict>
  <key>NSLocalNetworkUsageDescription</key>
  <string>DropCraft uses the local network and Tailscale to mount shared folders via WebDAV and sync messages.</string>
  <key>NSHumanReadableCopyright</key>
  <string>AEL-1.0 License — DropCraft Contributors</string>
  <key>NSPrincipalClass</key>
  <string>NSApplication</string>
</dict>
</plist>
PLIST

plutil -lint "$APP_BUNDLE/Contents/Info.plist"

echo "[4/5] Ad-hoc signing & strictly verifying..."
xattr -cr "$APP_BUNDLE" 2>/dev/null || true
codesign --force --deep --sign - "$APP_BUNDLE"
codesign --verify --deep --strict "$APP_BUNDLE"
CS_INFO="$(codesign -dvv "$APP_BUNDLE" 2>&1)"
grep -q "Identifier=io.github.mofinnear.dropcraft" <<< "$CS_INFO"
grep -q "Info.plist entries=" <<< "$CS_INFO"

echo "[5/5] Running headless self-test..."
"$APP_BUNDLE/Contents/MacOS/DropCraft" --version
"$APP_BUNDLE/Contents/MacOS/DropCraft" --self-test
file "$APP_BUNDLE/Contents/MacOS/DropCraft"
file "$APP_BUNDLE/Contents/MacOS/dropcraft-agent"

if [[ "$MODE" == "install" ]]; then
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f -R -trusted "$APP_BUNDLE" >/dev/null 2>&1 || true
  echo "[DONE] Installed $APP_BUNDLE"
else
  DMG_NAME="dropcraft-${VERSION}-macos-universal.dmg"
  DMG_PATH="$DIST_DIR/$DMG_NAME"
  STAGING="$BUILD_TMP/dmg-staging"
  mkdir -p "$STAGING"
  cp -R "$APP_BUNDLE" "$STAGING/DropCraft.app"
  ln -sfn /Applications "$STAGING/Applications"
  hdiutil create -volname "DropCraft ${VERSION}" -srcfolder "$STAGING" -ov -format UDZO "$DMG_PATH"
  (cd "$DIST_DIR" && shasum -a 256 "$DMG_NAME" > SHA256SUMS.txt)
  echo "[DONE] Packaged $DMG_PATH"
  cat "$DIST_DIR/SHA256SUMS.txt"
fi
