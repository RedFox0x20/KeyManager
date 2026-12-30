#!/usr/bin/env bash
# Draws the icon in every size and colour after a change to keymanager.svg.
# Needs rsvg-convert (librsvg) and icotool (icoutils).
set -euo pipefail
cd "$(dirname "$0")"

for size in 16 32 48 64 128 256 512 1024; do
  rsvg-convert --width "$size" --height "$size" --output "$size.png" keymanager.svg
done
icotool --create --output keymanager.ico 16.png 32.png 48.png 64.png --raw=256.png

# Name, background, first key, second key. The same colours are in
# apps/keymanager/src/gui/logo.rs, where a test compares them.
# The program shows the pictures in its window, so they are in its own folder.
pictures=../../apps/keymanager/assets/icons
mkdir -p colours "$pictures"
while read -r name tile first second; do
  sed -e "s/#22283c/#$tile/; s/#ffffff/#$first/; s/#5e81f4/#$second/" \
    keymanager.svg > "colours/keymanager-$name.svg"
  rsvg-convert --width 128 --height 128 --output "$pictures/$name.png" \
    "colours/keymanager-$name.svg"
done << 'COLOURS'
blue 22283c ffffff 5e81f4
pink 1e212a e6e8ee ff8cc6
green 17302b ffffff 4fd1a5
amber 32291a ffffff f5b041
violet 2a2142 ffffff a98bf5
light f0f2f7 1e222e 4a69d0
gray 26282c ffffff 9a9ea6
COLOURS
