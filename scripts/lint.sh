#!/usr/bin/env bash
# Runs every check of the source that CI runs, except the tests. Use it inside
# `nix develop`, which provides the same versions of the tools as CI has.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

cargo fmt --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
# Each set of features compiles other code; test.sh has a suite for each.
cargo clippy --package keymanager --all-targets --locked -- -D warnings
cargo clippy --package keymanager --all-targets --no-default-features --locked -- -D warnings
actionlint
shellcheck -x scripts/*.sh packaging/*.sh packaging/*/*.sh packaging/appimage/AppRun \
  packaging/linux/services/runit/*/run
# These are a part of the program.
shellcheck crates/*/src/scripts/*.sh
shfmt -i 4 -d crates/*/src/scripts/*.sh
# The wiki is made from `docs`; this finds links that lead nowhere.
wiki=$(mktemp -d)
trap 'rm -rf "$wiki"' EXIT
scripts/wiki.sh "$wiki"
scripts/licenses.sh --check
