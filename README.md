# Key Manager

Manages SSH and OpenPGP keys, hosts and SSH configuration, with a graphical interface and a
command line for scripts. New keys use post-quantum algorithms by default.

This is work in progress; see [Status](#status) for what works and what is missing.

## Run

    nix run .              # graphical interface
    nix run . -- --help    # command line

Without Nix, use `cargo run --release`. On a server, build with
`--no-default-features` for a program without the graphical interface.

## Examples

    keymanager ssh generate id_work                   # post-quantum hybrid key
    keymanager ssh generate id_old --algorithm ed25519
    keymanager ssh host test server                   # login and key exchange
    keymanager ssh config set server User me          # only shows the change
    keymanager ssh config set server User me --save   # makes a backup, then saves
    keymanager pgp generate "Me <me@example.org>"     # post-quantum, expires in 3 years
    keymanager pgp gnupg import FINGERPRINT --secret  # copy a key from GnuPG
    keymanager sign report.pdf                        # writes report.pdf.asc
    keymanager sign report.pdf --ssh-key id_work      # writes report.pdf.sig
    keymanager verify report.pdf.asc
    keymanager encrypt report.pdf -r Alice --sign Me  # writes report.pdf.pgp
    keymanager decrypt report.pdf.pgp
    keymanager agent run                              # agent for git and SSH
    keymanager agent add id_work --only git --approval 15
    keymanager git setup --ssh-key id_work            # only shows the change
    keymanager git setup --ssh-key id_work --save
    keymanager git test                               # signs a commit, not kept
    keymanager --json ssh list

In scripts, add `--batch` so that a missing value is an error instead of a
question, and pass secrets with `--passphrase-file` or `--passphrase-fd`.

| Exit code | Meaning |
|---|---|
| 0 | Success |
| 1 | Failure |
| 2 | Wrong usage |
| 3 | Signature wrong, or missing |
| 4 | Signature made with an unknown key |
| 5 | Passphrase missing or wrong |

## Good to know

- The default SSH key type, `ssh-mldsa44-ed25519`, needs OpenSSH 10.6 or
  compatible software on both ends. GnuPG 2.4 cannot use post-quantum keys.
- OpenPGP keys are kept in the data folder of the application, apart from GnuPG. A
  revocation for emergencies is stored with every new key. Anyone who has that
  file can revoke the key.
- Encryption is post-quantum when the keys of all recipients are; otherwise the
  program warns. For a recipient with an older key it uses the format of GnuPG 2.4.
- `verify` accepts SSH signatures by your own keys and by the people listed in
  `~/.ssh/allowed_signers`.
- Decrypted contents are written only after the whole message was checked. Without
  an output file they are kept in memory until then. If the key that signed was
  revoked since, the contents are written with a warning.
- A key without its primary key, as made by `gpg --export-secret-subkeys`, can
  sign and decrypt. Other changes need the primary key.
- The SSH configuration is saved only on request, and always after a copy is
  made in `~/.ssh/backups`. Backups are never deleted automatically.
- A read-only configuration, for example from home-manager, is never replaced.
  The program can print it as home-manager options instead.
- The agent keeps unlocked keys in its memory only. Each key can need your approval,
  end after some time, or be limited to a purpose such as `git` or `login`. Without
  a terminal or display to ask in, keys that need approval are refused.
- Git finds OpenPGP keys through the program `km-gpg`, which is installed next to
  `keymanager`. It leaves keys that are not in Key Manager to the real `gpg`.
- For SSH keys, git and `ssh` use the agent once your shell runs
  `eval "$(keymanager agent env)"`. It does not replace your SSH agent by itself.
- To start the agent when you log in, enable the systemd user service
  `keymanager-agent.service`. It is off by default.
- Through a connection with agent forwarding, another computer can ask for
  signatures, but cannot add, remove or list keys with their limits.
- The graphical toolkit handles typed passphrases in ordinary memory. They are
  erased as far as possible, but copies cannot be ruled out.

## Status

| Area | State |
|---|---|
| SSH keys, hosts, configuration with backups | Works |
| OpenPGP keys, exchange with GnuPG | Works |
| Signing and encryption of files and text | Works |
| Agent and signing in git, with SSH and OpenPGP keys | Works |
| Certificates: private authority, requests, inspection, ACME | Library for issuing only |
| age, folders, minisign, S/MIME, timestamps, PKCS#12, TLS check | Missing |
| SSH certificates, key health and rotation, activity log | Missing |
| Encrypted backup, recovery shares, key discovery | Missing |
| Hardware keys | Missing |
| Command palette, shortcuts, man pages | Missing |
| Packages | Nix only; deb, rpm, Arch, AppImage, macOS and Windows are missing |

Git cannot sign with X.509 certificates yet. macOS and Windows have never been
tested.

## Development

    nix develop
    cargo test --workspace
    cargo clippy --workspace --all-targets --all-features -- -D warnings

To see a change to the interface without opening a window, draw it into an image
file. Release builds leave this feature out:

    env -u DISPLAY -u WAYLAND_DISPLAY -u SSH_AUTH_SOCK KEYMANAGER_HOME=/tmp/sample \
        cargo run --features offscreen -- gui --render hosts.png --step click:Hosts

The application is in `apps/`, its libraries are in `crates/`. Tests compare our
results with OpenSSH, GnuPG, Sequoia and OpenSSL. In the development shell a
missing reference tool is an error; elsewhere those tests are skipped with a
message. All tests use temporary directories instead of your own keys.
