#!/usr/bin/env bash
# Draws the icon in every size after a change to keymanager.svg.
# Needs rsvg-convert (librsvg) and icotool (icoutils).
set -euo pipefail
cd "$(dirname "$0")"

for size in 16 32 48 64 128 256 512 1024; do
  rsvg-convert --width "$size" --height "$size" --output "$size.png" keymanager.svg
done
icotool --create --output keymanager.ico 16.png 32.png 48.png 64.png --raw=256.png
