#!/usr/bin/env bash
# Builds "Key Manager.app" for Intel and Apple processors, and a disk image
# with it. Runs on macOS with both Rust targets installed:
#
#   rustup target add aarch64-apple-darwin x86_64-apple-darwin
#   packaging/macos/build.sh
#
# Set CODESIGN_IDENTITY to sign with a certificate from Apple. Otherwise the
# signature is an ad-hoc one, and macOS asks before it opens the program.
# shellcheck source=packaging/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

app="$target/macos/Key Manager.app"
contents=$app/Contents
universal=$target/macos/bin
targets=(aarch64-apple-darwin x86_64-apple-darwin)
export MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-11.0}

for triple in "${targets[@]}"; do
  build --target "$triple"
done

rm -rf "$target/macos"
mkdir -p "$universal" "$contents/MacOS" "$contents/Resources"
for file in "$target/${targets[0]}/release/keymanager" "$target/${targets[0]}"/release/km-*; do
  if [ -f "$file" ] && [ -x "$file" ]; then
    name=$(basename "$file")
    lipo -create -output "$universal/$name" "$file" "$target/${targets[1]}/release/$name"
  fi
done

"$root/packaging/stage.sh" "$universal" "$target/macos/stage"
cp "$target/macos/stage/bin/"* "$contents/MacOS/"
cp -R "$target/macos/stage/share" "$contents/Resources/share"
cp "$root/packaging/macos/io.github.redfox0x20.keymanager.agent.plist" "$contents/Resources/"
sed "s/@VERSION@/$version/g" "$root/packaging/macos/Info.plist" > "$contents/Info.plist"

iconset=$target/macos/keymanager.iconset
mkdir -p "$iconset"
for size in 16 32 128 256 512; do
  cp "$root/packaging/icons/$size.png" "$iconset/icon_${size}x$size.png"
  cp "$root/packaging/icons/$((size * 2)).png" "$iconset/icon_${size}x$size@2x.png"
done
iconutil --convert icns --output "$contents/Resources/keymanager.icns" "$iconset"

identity=${CODESIGN_IDENTITY:--}
options=()
[ "$identity" = - ] || options=(--options runtime --timestamp)
for file in "$contents/MacOS"/km-* "$app"; do
  # bash 3.2 of macOS stops at an empty array without the condition.
  codesign --force --sign "$identity" ${options[@]+"${options[@]}"} "$file"
done
codesign --verify --strict "$app"

image=$target/macos/image
mkdir -p "$image"
cp -R "$app" "$image/"
ln -s /Applications "$image/Applications"
hdiutil create -volname "Key Manager" -srcfolder "$image" -format UDZO -ov \
  "$output/keymanager-$version-macos-universal.dmg"
ls -l "$output"
