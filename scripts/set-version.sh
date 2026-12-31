#!/usr/bin/env bash
# Writes a new version into all files that name it: scripts/set-version.sh VERSION
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
version=${1-}
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
  { echo "usage: $0 VERSION, such as 1.0.0" >&2; exit 2; }

# The version of the workspace, and the one that its crates demand of each other.
sed -i -e "/^\[workspace.package\]/,/^\[/s/^version = .*/version = \"$version\"/" \
  -e "s/^\(km-.*version = \"=\)[^\"]*/\1$version/" Cargo.toml
sed -i "/^name = \"\(km-.*\|keymanager.*\)\"\$/{n;s/.*/version = \"$version\"/}" Cargo.lock
sed -i -e "s/^pkgver=.*/pkgver=$version/" -e 's/^pkgrel=.*/pkgrel=1/' packaging/arch/PKGBUILD
# Reports an error if one was forgotten.
cargo metadata --locked --format-version 1 >/dev/null
