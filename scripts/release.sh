#!/usr/bin/env bash
# Makes the commit and the signed tag of a release: scripts/release.sh VERSION
#
# Use it inside `nix develop`, on a clean `master`, with the notes for the release
# under "Unreleased" in CHANGELOG.md. It runs all checks and tests, which takes long.
# Nothing is pushed. If a step fails, everything is as before.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
version=${1-}
tag=v$version
files=(CHANGELOG.md Cargo.toml Cargo.lock packaging/arch/PKGBUILD)

fail() {
  echo "error: $*" >&2
  exit 1
}

[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "usage: $0 VERSION, such as 1.0.0"
[ "$(git branch --show-current)" = master ] || fail "this is not the branch master"
[ -z "$(git status --porcelain)" ] || fail "there are changes without a commit"
git fetch --quiet --tags origin master
start=$(git rev-parse HEAD)
[ "$start" = "$(git rev-parse FETCH_HEAD)" ] || fail "master differs from the one of origin"
last=$(git tag --list 'v[0-9]*' --sort=-version:refname | sed -n '1s/^v//p')
[ "$version" != "$last" ] && [ "$(printf '%s\n' "$last" "$version" | sort -V | tail -n1)" = "$version" ] ||
  fail "$version is not newer than $last"
scripts/release-notes.sh Unreleased >/dev/null

made=none
undo() {
  echo "error: no release was made" >&2
  # Only what this script changed. Its commit exists if making the tag failed.
  # Commits that somebody else made in the meantime stay.
  [ "$(git rev-parse HEAD)" != "$made" ] || git reset --quiet --soft "$start"
  git restore --staged --worktree -- "${files[@]}"
}
trap undo EXIT

scripts/set-version.sh "$version"
sed -i "s/^## Unreleased\$/&\n\n## $version - $(date +%F)/" CHANGELOG.md
scripts/audit.sh
scripts/lint.sh
scripts/test.sh
nix build --no-link --print-build-logs .#keymanager .#keymanager-cli

[ "$(git rev-parse HEAD)" = "$start" ] || fail "someone else made a commit"
git commit --quiet --message "chore: release $version" -- "${files[@]}"
made=$(git rev-parse HEAD)
git tag --sign --message "Key Manager $version" "$tag"
trap - EXIT

cat <<END

The release $version is ready on this computer. To publish it:

  git push --atomic origin master $tag

GitHub then builds the packages and makes a draft. After that:

  scripts/sign-release.sh $version --key NAME
END
