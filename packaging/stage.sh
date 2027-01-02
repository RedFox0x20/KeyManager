#!/usr/bin/env bash
# Collects everything a package installs, in the layout below /usr:
#
#   packaging/stage.sh BINARIES DESTINATION [PREFIX]
#
# BINARIES is the directory with the built programs, PREFIX is where the files
# end up on the user's system (default: /usr). All package formats use this, so
# that they contain the same files.
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: stage.sh BINARIES DESTINATION [PREFIX]" >&2
  exit 2
fi
source_dir=$(cd "$(dirname "$0")" && pwd)
binaries=$(cd "$1" && pwd)
mkdir -p "$2"
destination=$(cd "$2" && pwd)
prefix=${3:-/usr}
program=$binaries/keymanager

# Developer builds can draw the window into a file. Users must not get that.
if grep -q "Draw the window into this PNG file" "$program"; then
  echo "error: $program was built with the feature \`offscreen\`" >&2
  exit 1
fi

# The companions, such as km-gpg, belong next to the main program.
if [ "$binaries" != "$destination/bin" ]; then
  mkdir -p "$destination/bin"
  for file in "$program" "$binaries"/km-*; do
    if [ -f "$file" ] && [ -x "$file" ] && [[ $file != *.d ]]; then
      install -m755 "$file" "$destination/bin/"
    fi
  done
fi

share=$destination/share
mkdir -p "$share/man/man1" "$share/bash-completion/completions" \
  "$share/zsh/site-functions" "$share/fish/vendor_completions.d"
"$program" man --dir "$share/man/man1"
"$program" completions bash > "$share/bash-completion/completions/keymanager"
"$program" completions zsh > "$share/zsh/site-functions/_keymanager"
"$program" completions fish > "$share/fish/vendor_completions.d/keymanager.fish"

if [ "$(uname -s)" = Linux ]; then
  units=$destination/lib/systemd/user
  mkdir -p "$units"
  sed "s|/usr/bin/|$prefix/bin/|" "$source_dir/linux/keymanager-agent.service" \
    > "$units/keymanager-agent.service"
  install -m644 "$source_dir"/linux/keymanager-agent*.socket "$units/"
  # For the user to copy: these systems have no common place for user services.
  for service in openrc/keymanager-agent runit/keymanager-agent/run dinit/keymanager-agent; do
    file=$share/keymanager/services/$service
    mkdir -p "$(dirname "$file")"
    sed "s|/usr/bin/|$prefix/bin/|" "$source_dir/linux/services/$service" > "$file"
  done
fi

licenses=$share/licenses/keymanager
mkdir -p "$licenses"
install -m644 "$source_dir/../LICENSE" "$source_dir/THIRD-PARTY-LICENSES.txt" "$licenses/"

# A program without the graphical interface has no such command.
has_gui=
if "$program" gui --help > /dev/null 2>&1; then
  has_gui=1
  # The font is inside the program.
  install -m644 "$source_dir/../apps/keymanager/assets/fonts/Inter-LICENSE.txt" "$licenses/"
fi
if [ "$(uname -s)" = Linux ] && [ -n "$has_gui" ]; then
  install -Dm644 "$source_dir/linux/keymanager.desktop" -t "$share/applications"
  install -Dm644 "$source_dir/icons/keymanager.svg" -t "$share/icons/hicolor/scalable/apps"
  # For menu entries in other colours.
  install -Dm644 "$source_dir"/icons/colours/keymanager-*.svg \
    -t "$share/icons/hicolor/scalable/apps"
  for size in 16 32 48 64 128 256 512; do
    install -Dm644 "$source_dir/icons/$size.png" \
      "$share/icons/hicolor/${size}x$size/apps/keymanager.png"
  done
fi
