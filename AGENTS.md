# Rules for agents

Key Manager is a Rust workspace: the program is in `apps/keymanager`, and everything
it is made of in `crates`. `docs/README.md` leads to the documentation.

## Branches

- Start every task on a new branch from `master`: `fix/…`, `feat/…`, `docs/…` or
  `chore/…`. Never commit to `master`.
- Do not push, merge, rebase, amend, tag or publish a release unless the user asks.
- For parallel work, give each agent a git worktree and a branch of its own.
- One commit per logical change, each compiles by itself. Messages follow
  [Conventional Commits](https://www.conventionalcommits.org).
- Commits are signed. If the key is locked, ask the user; never turn signing off.

## Before a commit

- `scripts/lint.sh`, or at least `cargo fmt` and Clippy for the crates that changed.
  Clippy runs with `pedantic`. Fix the code instead of silencing a lint; if that is
  not possible, silence the one lint for the one item and give the reason.
- The tests of the code that changed, and of the code that uses it. A bug fix comes
  with a test that fails without it. `scripts/test.sh` runs everything, as CI does.
- A line under "Unreleased" in `CHANGELOG.md`, if users can notice the change.
- The documentation in `docs` and the help texts say what the program does now.

Both scripts need the tools of `nix develop`.

## The user works on this computer

- Never open a window, take a screenshot, or send input to the desktop.
- To see the interface, let a build with `--all-features` draw it into a file, for
  example with `keymanager gui --render hosts.png --step click:Hosts`.
- Tests run without a display and without the user's agent, home or keys.
  `km_testkit::isolate` takes care of that for a command. In debug builds,
  `KEYMANAGER_TEST_ANSWER` answers the questions that would open a window.
- Do not run `scripts/test-*.sh`. They are for people at a desktop.

## Code

- `unsafe` is forbidden. So are `unwrap` and `expect` outside of tests.
- Secrets are never arguments of a process, and never in logs or error messages. Our
  own copies are erased (`zeroize`, `secrecy`).
- No shell scripts in Rust code. If the program needs one, it is a file in `src/scripts`
  of its crate, for a plain POSIX `sh`, and comes in with `include_str!`.
- Write files that belong to the user with `km_platform::fs`, which keeps the old file
  until the new one is complete. Temporary folders come from `private_temp_dir`.
- Stored JSON has a version, see `km_core::stored`. Later versions of the program have
  to read what earlier ones wrote.
- An agent of an earlier version can still be running after an update, see
  `crates/km-agent/src/protocol.rs`.
- Text for users is short and in plain words, in the program as in the documentation.
- `publish = false` stays. Nothing goes to crates.io.
