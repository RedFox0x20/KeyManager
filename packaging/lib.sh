# Shared by the packaging scripts. Source this file.
# shellcheck shell=bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
target=${CARGO_TARGET_DIR:-$root/target}
output=$target/packages
# shellcheck disable=SC2034  # used by the scripts that source this file
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$root/Cargo.toml")
mkdir -p "$output"

# Refuses programs that only run where the Nix store has the same libraries.
require_portable() {
  if [ ! -f "$1" ]; then
    echo "error: $1 is missing" >&2
    return 1
  fi
  if [ -z "${ALLOW_NIX_BINARIES:-}" ] && grep -q "/nix/store/[a-z0-9]*-glibc" "$1"; then
    echo "error: $1 was linked by Nix and does not run on other systems." >&2
    echo "Build on the oldest system you support, or set ALLOW_NIX_BINARIES=1 for a test." >&2
    return 1
  fi
}

build() {
  cargo build --manifest-path "$root/Cargo.toml" --package keymanager --release --locked "$@"
}
