#!/usr/bin/env bash
# Signs the draft of a release, which GitHub made for its tag:
#
#   scripts/sign-release.sh VERSION --key NAME
#
# What follows the version goes to `keymanager release sign`, so other kinds of keys
# work too. The files must be those that GitHub built from the tag on this computer.
# Needs `gh` with a login. You publish the draft yourself.
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
[ $# -ge 3 ] || fail "usage: $0 VERSION --key NAME"
tag=v$1
shift
repository=$(sed -n 's|^repository = "https://github.com/\(.*\)"|\1|p' "$root/Cargo.toml")
commit=$(git -C "$root" rev-parse --verify "refs/tags/$tag^{commit}")

[ "$(gh release view "$tag" --repo "$repository" --json isDraft --jq .isDraft)" = true ] ||
  fail "$tag is no draft"
folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
gh release download "$tag" --repo "$repository" --dir "$folder"

# GitHub vouches for the list, and the list for the files.
gh attestation verify "$folder/SHA256SUMS" --repo "$repository" --source-digest "$commit" \
  --signer-workflow "$repository/.github/workflows/release.yml"
(cd "$folder" && sha256sum --check --strict SHA256SUMS)
# It fails if there is a file that is not in the list.
"$keymanager" release sign "$folder" "$@"
gh release upload "$tag" --clobber --repo "$repository" "$folder"/SHA256SUMS.*
echo "The draft is signed. Look at it and publish it: https://github.com/$repository/releases"
