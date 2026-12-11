#!/bin/bash
set -euo pipefail

rm -rf build/
mkdir -p build

echo "Build Started!"
echo

set +e
xcodebuild \
  -project lara.xcodeproj \
  -scheme lara \
  -configuration Debug \
  -sdk iphoneos \
  -arch arm64e \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGN_ENTITLEMENTS="Config/lara.entitlements" \
  OTHER_LDFLAGS='$(inherited) -framework Metal -framework IOSurface' \
  archive \
  -archivePath "$PWD/build/lara.xcarchive" > "$PWD/build/xcodebuild.log" 2>&1
XCODE_RC=$?
set -e
if [ $XCODE_RC -ne 0 ]; then
  echo "xcodebuild failed ($XCODE_RC); last 300 lines:"
  tail -n 300 "$PWD/build/xcodebuild.log"
  exit $XCODE_RC
fi

APP_PATH="$PWD/build/lara.xcarchive/Products/Applications/lara.app"
if [ ! -d "$APP_PATH" ]; then
  echo "Missing app at $APP_PATH"
  exit 1
fi
rm -rf "$PWD/build/Payload"
mkdir -p "$PWD/build/Payload"
cp -R "$APP_PATH" "$PWD/build/Payload/"

# GPU/UAT probe helper: a standalone executable in the app bundle.  iOS blocks
# fork() and posix_spawn() of the app binary itself for app processes, so the
# probe spawns this helper instead and lets it exit while the GPU is running.
mkdir -p "$PWD/build/Payload/lara.app/Frameworks"
HELPER_OUT="$PWD/build/Payload/lara.app/Frameworks/gpuworker"
xcrun --sdk iphoneos clang -arch arm64e -miphoneos-version-min=16.0 -fobjc-arc -fmodules \
  -isysroot "$(xcrun --sdk iphoneos --show-sdk-path)" \
  -framework Foundation -framework Metal \
  -o "$HELPER_OUT" "$PWD/scripts/gpuworker.m"
if [ ! -x "$HELPER_OUT" ]; then
  echo "ERROR: gpuworker helper was not built" >&2
  exit 1
fi
ldid -SConfig/lara.entitlements "$HELPER_OUT"

plutil -replace UIFileSharingEnabled -bool YES "$PWD/build/Payload/lara.app/Info.plist"

# GPU/UAT appex: a separate task for the task-death race.  The host app stays
# in the foreground; the extension submits the kernel and is torn down by the
# system when its request completes.
APPEX_DIR="$PWD/build/Payload/lara.app/PlugIns/LaraGPUHelper.appex"
mkdir -p "$APPEX_DIR"
xcrun --sdk iphoneos clang -arch arm64e -miphoneos-version-min=16.0 -fobjc-arc -fmodules \
  -isysroot "$(xcrun --sdk iphoneos --show-sdk-path)" \
  -framework Foundation -framework Metal -framework UIKit -framework IOSurface \
  -Wl,-e,_NSExtensionMain \
  -o "$APPEX_DIR/LaraGPUHelper" "$PWD/scripts/gpuappex.m"
if [ ! -x "$APPEX_DIR/LaraGPUHelper" ]; then
  echo "ERROR: GPU appex was not built" >&2
  exit 1
fi
if ! LC_ALL=C grep -aqF "lara-appex: submitted" "$APPEX_DIR/LaraGPUHelper"; then
  echo "ERROR: appex binary is missing its submit path" >&2
  exit 1
fi
cat > "$APPEX_DIR/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleDisplayName</key><string>LARA GPU</string>
  <key>CFBundleExecutable</key><string>LaraGPUHelper</string>
  <key>CFBundleIdentifier</key><string>com.roooot.lara.gpuhelper</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>LaraGPUHelper</string>
  <key>CFBundlePackageType</key><string>XPC!</string>
  <key>CFBundleShortVersionString</key><string>0.2</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>NSExtension</key>
  <dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.share-services</string>
    <key>NSExtensionPrincipalClass</key><string>LaraGPUViewController</string>
    <key>NSExtensionAttributes</key>
    <dict>
      <key>NSExtensionActivationRule</key><string>TRUEPREDICATE</string>
    </dict>
  </dict>
</dict>
</plist>
PLIST
ldid -SConfig/lara.entitlements "$APPEX_DIR/LaraGPUHelper"

if ! command -v ldid >/dev/null 2>&1; then
  echo "ERROR: ldid not installed. Install with: brew install ldid" >&2
  exit 1
fi
ldid -SConfig/lara.entitlements "$PWD/build/Payload/lara.app/lara"

# Self-check: the UAT test must be wired into this binary. A build that was never wired up
# must not reach the phone, so fail here instead of after a round trip.
BIN="$PWD/build/Payload/lara.app/lara"
need=(
  "Code-sign test (Route 1)"
  "GPU/UAT probe v13"
  "control fill: rc="
  "control spin: rc="
  "race: starting"
  "HIT round="
)
for s in "${need[@]}"; do
  if ! LC_ALL=C grep -aqF "$s" "$BIN"; then
    echo "ERROR: '$s' is not in the built binary; the tap is not wired up" >&2
    exit 1
  fi
done
echo "self-check: UAT tap strings present in the binary"

(cd "$PWD/build" && /usr/bin/zip -qry lara.ipa Payload)

echo
echo "build successful!"
echo "ipa at: build/lara.ipa"
exit 0
