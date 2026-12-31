#!/usr/bin/env bash
# Looks for known problems in the libraries of Cargo.lock: vulnerabilities, code that
# is not sound, and versions that were withdrawn or that nobody maintains. Exceptions
# are in .cargo/audit.toml. Needs `nix develop`, and the network for the latest list.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
cargo audit --deny warnings "$@"
