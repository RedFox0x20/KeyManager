#!/usr/bin/env bash
# Writes SHA256SUMS for the files in a directory, and an SBOM next to them if
# cargo-cyclonedx is installed.
#
#   packaging/checksums.sh DIRECTORY
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
directory=$(cd "${1:?usage: checksums.sh DIRECTORY}" && pwd)

if command -v cargo-cyclonedx > /dev/null; then
  cargo cyclonedx --manifest-path "$root/apps/keymanager/Cargo.toml" --format json --all \
    --override-filename keymanager.cdx
  # Where the source code was on this computer is nobody's business.
  sed "s|$root|/source|g" "$root/apps/keymanager/keymanager.cdx.json" \
    > "$directory/keymanager.cdx.json"
  # It writes one file for every member of the workspace.
  rm "$root"/{apps,crates}/*/keymanager.cdx.json
fi

cd "$directory"
rm -f SHA256SUMS
if command -v sha256sum > /dev/null; then
  hash=(sha256sum)
else
  hash=(shasum -a 256)
fi
# In the order in which `keymanager release sign` writes them, or it would refuse the list.
find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -print0 | LC_ALL=C sort -z |
  xargs -0 "${hash[@]}" | sed 's|\./||' > SHA256SUMS.new
mv SHA256SUMS.new SHA256SUMS
