#!/usr/bin/env bash
# Collects the licences of everything that the program contains, in a file that
# every package has. Run it when Cargo.lock changes, inside `nix develop`.
#
#   scripts/licenses.sh           write packaging/THIRD-PARTY-LICENSES.txt
#   scripts/licenses.sh --check   only see whether it is up to date
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
file=packaging/THIRD-PARTY-LICENSES.txt
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

title() {
  printf '%s\n%s\n\n' ================================================================================ "$1"
}

# The folder with the source of a library.
source_of() {
  dirname "$(jq --raw-output --arg name "$1" \
    '.packages[] | select(.name == $name) | .manifest_path' "$work/metadata.json")"
}

# What a list is about: each library with its version and licence, and the parts at the
# end. If a library has several files with the same licence, the order of the files in
# its folder decides which one is used, and where. That differs between computers.
summary() {
  awk '
    length($0) == 80 && /^=+$/ { getline title; is_list = 1; next }
    /^-+$/ { is_list = 0 }
    is_list && /^  / { print title ":" $0 }
  ' "$1" | LC_ALL=C sort --unique
  sed --quiet '/^AWS-LC, in aws-lc-sys$/,$p' "$1"
}

cargo metadata --locked --format-version 1 >"$work/metadata.json"
# Offline, it reads only the source of the libraries, so the result is always the same.
cargo about generate --locked --offline --fail \
  --config packaging/about.toml --manifest-path apps/keymanager/Cargo.toml \
  --output-file "$work/libraries.txt" packaging/about.hbs
{
  cat <<END
Key Manager contains the libraries and fonts below. Their source code is at the
addresses beside the names. Some libraries come without a text of their own. For
these, the usual text of their licence is here, without the names of the authors.

END
  cat "$work/libraries.txt"
  # This one consists of parts by many authors, and only its own file names them all.
  title "AWS-LC, in aws-lc-sys"
  cat "$(source_of aws-lc-sys)/LICENSE"
  echo
  title "Fonts in the graphical interface"
  cat packaging/font-licenses.txt
  printf '\n%s\n%s\n\n' -------------------------------------------------------------------------------- "emoji-icon-font"
  cat "$(source_of epaint_default_fonts)/fonts/emoji-icon-font-mit-license.txt"
} | tr -d '\r' | sed 's/[[:space:]]*$//' >"$work/result.txt"

if [ "${1-}" != --check ]; then
  cp "$work/result.txt" "$file"
elif ! diff <(summary "$file") <(summary "$work/result.txt") >"$work/changes"; then
  head --lines 40 "$work/changes" >&2
  echo "error: $file is outdated; run scripts/licenses.sh" >&2
  exit 1
fi
