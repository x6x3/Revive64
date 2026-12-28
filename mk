#!/bin/sh
set -e
app=$1 ipa=$2 to=${3:-ios}
if [ ! -f "$ipa" ]; then
  echo "use: ./mk app game.ipa [sim]"
  exit 1
fi
ipa=$(cd "$(dirname "$ipa")" && pwd)/$(basename "$ipa")
cd "$(dirname "$0")"
dir=app/$app out=out/$app-$to
rm -rf "$out"
mkdir -p "$out/ipa" "$out/gen" "$out/obj" "$out/Payload/$app.app"
unzip -q "$ipa" -d "$out/ipa"
src=$(ls -d "$out"/ipa/Payload/*.app)
exe=$(plutil -extract CFBundleExecutable raw "$src/Info.plist")

python3 src/gen.py "$dir" "$src/$exe" "$out/gen"

if [ "$to" = sim ]; then
  sdk=iphonesimulator tgt=arm64-apple-ios16.0-simulator
else
  sdk=iphoneos tgt=arm64-apple-ios16.0
fi
CC="$(xcrun --sdk $sdk -f clang) -target $tgt -isysroot $(xcrun --sdk $sdk --show-sdk-path)"
CC="$CC -O2 -w -fno-strict-aliasing -fwrapv -ffp-contract=off -Irt -I$out/gen"
OBJ=$out/obj
export CC OBJ
ls "$out"/gen/*.c rt/*.m rt/*.mm "$dir"/*.c | xargs -P8 -n1 sh -c '
  case $0 in *.mm) x=-std=c++17 ;; esac
  $CC $x -c "$0" -o "$OBJ/$(basename "$0").o"'

lib=
for f in Foundation UIKit OpenGLES QuartzCore CoreGraphics CoreText CoreMedia \
  AVFoundation AudioToolbox StoreKit GameKit MediaPlayer MessageUI EventKit \
  EventKitUI Social AdSupport CoreTelephony SystemConfiguration Security; do
  lib="$lib -framework $f"
done
pkg=$out/Payload/$app.app
$CC -o "$pkg/app" "$OBJ"/*.o -lc++ -lz $lib
python3 src/pack.py "$dir" "$src" "$pkg" "$to"
codesign -f -s - "$pkg" 2>/dev/null
if [ "$to" = sim ]; then
  echo "$pkg"
else
  (cd "$out" && rm -f "../$app.ipa" && zip -qr "../$app.ipa" Payload)
  echo "out/$app.ipa"
fi
