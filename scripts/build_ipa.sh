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
  OTHER_LDFLAGS='$(inherited) -framework Metal' \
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

plutil -replace UIFileSharingEnabled -bool YES "$PWD/build/Payload/lara.app/Info.plist"

if ! command -v ldid >/dev/null 2>&1; then
  echo "ERROR: ldid not installed. Install with: brew install ldid" >&2
  exit 1
fi
ldid -SConfig/lara.entitlements "$PWD/build/Payload/lara.app/lara"

# Self-check: the UAT test must be wired into this binary. A build that was never wired up
# must not reach the phone, so fail here instead of after a round trip.
BIN="$PWD/build/Payload/lara.app/lara"
need=(
  "uat stress run v12 tap"
  "CONTROL HIT ok"
  "CONTROL FAIL: detector blind"
  "control=ok"
  "run started: %d s, %d threads"
  "gap: heartbeat took %.1f s"
  "PAUSED: the app lost time, so this run is not a result"
  "UAT stress test"
  "UAT dump"
  "Code-sign test (Route 1)"
  "GPU/UAT probe v13"
  "control fill: rc="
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
