# Key Manager

Manages SSH and OpenPGP keys, certificates, signatures and encryption, with a graphical
interface and a command line for scripts. It works with the keys that OpenSSH, GnuPG and OpenSSL
already have. New keys use post-quantum algorithms if your other programs support them.

The [guide](docs/README.md) explains each area. If you already have keys, start with
[Coming from OpenSSH, GnuPG or OpenSSL](docs/migration.md). See [Status](#status) for what was tested
and what was not.

> **AI disclosure:** This project was developed with assistance from AI. Claude, a model by
> Anthropic, was used for the code, the tests and the documentation. No independent party has
> reviewed the program. Consider this before you trust it with important keys, and see
> [Security](docs/security.md#limits).

## Run

    nix run .              # graphical interface
    nix run . -- --help    # command line

Without Nix, use `cargo run --release`. This needs Rust 1.100 or newer, a C compiler and, on
Linux, `pkg-config` and the header files of PC/SC, for example `libpcsclite-dev`. On a server,
build with `--no-default-features` for a program without the graphical interface. The Nix flake does
not support Macs with an Intel processor.

There are no published packages yet. [Packages](docs/packages.md) explains how to build them,
and has the options for NixOS and home-manager.
[Check, update and remove](docs/updates.md) says how to check a download.

## Examples

    keymanager ssh generate id_work                   # post-quantum, if your OpenSSH supports it
    keymanager ssh generate id_old --algorithm ed25519
    keymanager ssh host test server                   # login and key exchange
    keymanager ssh host deploy-key server --key id_work   # lets the key log in there
    keymanager ssh host deploy-key server --key id_work --both-ways   # and the server log in here
    keymanager ssh host remove-key server             # choose which keys may no longer log in
    keymanager ssh tailscale list                     # devices in your Tailscale network
    keymanager ssh config set server User me          # only shows the change
    keymanager ssh config set server User me --save   # makes a backup, then saves
    keymanager pgp generate "Me <me@example.org>"     # expires in 3 years
    keymanager pgp gnupg import FINGERPRINT --secret  # copy a key from GnuPG
    keymanager sign report.pdf                        # writes report.pdf.asc
    keymanager sign report.pdf --ssh-key id_work      # writes report.pdf.sig
    keymanager verify report.pdf.asc
    keymanager encrypt report.pdf -r Alice --sign Me  # writes report.pdf.pgp
    keymanager decrypt report.pdf.pgp
    keymanager agent start                            # agent for git and SSH, in the background
    keymanager agent add id_work --only git           # asks you at the first use
    keymanager git setup --ssh-key id_work            # only shows the change
    keymanager git setup --ssh-key id_work --save
    keymanager git test                               # signs a commit, not kept
    keymanager keys health                            # weak, exposed or expiring keys
    keymanager keys rotate id_old                     # replaces a key on all servers
    keymanager cert authority generate home           # private certificate authority
    keymanager cert issue web --issuer home --for web.example.org
    keymanager cert acme issue site --for www.example.org   # test server of Let's Encrypt
    keymanager tls check www.example.org
    keymanager smime sign report.pdf --certificate me@example.org
    keymanager age generate mine
    keymanager age encrypt folder -r mine             # writes folder.tar.age
    keymanager release sign dist --key Me --ssh-key id_work
    keymanager release verify dist
    keymanager hardware fido generate id_token        # SSH key on a security key
    keymanager contacts find alice@example.org        # asks the server of the domain
    keymanager backup create --recovery --split 3/5   # any 3 of 5 shares open it
    keymanager --json ssh list

`keymanager help` lists all commands. In the graphical interface, Ctrl+K finds every page and
action, F1 shows the shortcuts, and files can be dropped onto the window (on Linux only with X11).

In scripts, add `--batch` so that a missing value is an error instead of a
question, and pass secrets with `--passphrase-file` or `--passphrase-fd`.

| Exit code | Meaning |
|---|---|
| 0 | Done, or everything that was checked is right |
| 1 | Failed for another reason |
| 2 | The arguments are wrong |
| 3 | What was checked is wrong: a signature, a certificate, or changed files |
| 4 | Nothing is wrong, but the signer, authority or server is not known here |
| 5 | Passphrase, password or PIN missing or wrong |
| 6 | A server, the agent, a card or a security key cannot be reached |

[All commands](docs/commands.md#in-scripts) has the details, also of the JSON output.

## Good to know

- `verify` ends with 0 if a signature is genuine, and warns if nobody confirmed whose key it is.
  In scripts that rely on the signer, add `--require-trusted`. Confirm a key with
  `keymanager contacts trust`.
- Signatures with SHA-1 are refused, because others can forge them. `--allow-sha1` accepts them
  for one check. See [Outdated algorithms](docs/security.md#outdated-algorithms).
- The program contacts a server only when you ask for it, and names the server first.
- The post-quantum SSH key type, `ssh-mldsa44-ed25519`, needs OpenSSH 10.6 or
  compatible software on both ends. GnuPG 2.4 and 2.5 cannot use the post-quantum OpenPGP keys.
- OpenPGP keys are kept in the data folder of the application, apart from GnuPG. A
  revocation for emergencies is stored with every new key, and
  `keymanager pgp revoke KEY --prepared` uses it. Anyone who has that file can revoke the key.
- Encryption is post-quantum when the keys of all recipients are; otherwise the
  program warns. For a recipient with an older key it uses the format of GnuPG 2.4.
- `verify` accepts SSH signatures by your own keys and by the people listed in
  `~/.ssh/allowed_signers`.
- Decrypted contents are written only after the whole message was checked. Without
  an output file they are kept in memory until then. If the key that signed was
  revoked since, the contents are written with a warning.
- A key without its primary key, as made by `gpg --export-secret-subkeys`, can
  sign and decrypt. Other changes need the primary key.
- With `--both-ways`, whoever controls your account on the server can log in to this computer
  as you, so the program asks first. The server uses its own key, and its private part stays
  there. If it has none, one is created without a passphrase. See
  [Both ways](docs/ssh.md#both-ways).
- If an SSH server ignores `~/.ssh/authorized_keys`, as NixOS can be set up to do, the program
  does not write there. It shows the lines for your configuration instead.
- The SSH configuration is saved only on request, and always after a copy is
  made in `~/.ssh/backups`. Backups are never deleted automatically.
- A read-only configuration, for example from home-manager, is never replaced.
  The program can print it as home-manager options instead.
- The agent keeps unlocked keys in its memory only. A key asks for your approval at its
  first use, unless you choose otherwise. It can end after some time, or be limited to a
  purpose such as `git` or `login`. It forgets keys after 4 hours, and when the screen
  is locked, unless the settings say otherwise. Nobody has tried the locked screen on macOS and
  Windows yet. At the next use, it asks for the
  passphrase again. Without a terminal or display to ask in, keys that need an answer
  are refused.
- Git finds OpenPGP keys through the program `km-gpg`, which is installed next to
  `keymanager`. It leaves options that it does not know, and keys that are not in Key Manager,
  to the real `gpg`. After you typed the passphrase once, the agent keeps the
  key; `km-gpg` starts the agent if it is not running.
- `gpg` and the programs that build on it, such as `pass`, can use the agent too, after
  `keymanager agent gnupg setup`. The keys that GnuPG has itself keep working. See
  [Use your keys in programs that need gpg](docs/openpgp.md#use-your-keys-in-programs-that-need-gpg).
- For SSH keys, git and `ssh` use the agent once your shell runs
  `eval "$(keymanager agent start)"`, which also starts the agent unless it is running. It
  does not replace your SSH agent by itself.
- With `keymanager agent join`, it also offers the keys of the agent that you use now, such
  as those of OpenSSH or GnuPG. Its own limits do not apply to them.
- After an update, start the agent again with `keymanager agent stop` and `keymanager agent start`.
  Until then, the old version goes on running.
- To let a service manager start the agent when you log in, there are user services for
  systemd, OpenRC, runit, s6 and dinit. They are off by default. See
  [Start it when you log in](docs/git-signing.md#start-it-when-you-log-in).
- Through a connection with agent forwarding, another computer can ask for
  signatures with SSH keys, but not with OpenPGP keys, and cannot add, remove or list
  keys with their limits.
- The graphical toolkit handles typed passphrases in ordinary memory. They are
  erased as far as possible, but copies cannot be ruled out.

## Status

Every area below was tested on Linux. The tests compare the results with other programs where one exists.

| Area | Compared with |
|---|---|
| SSH keys, hosts, configuration, certificates, rotation | OpenSSH |
| Devices of a Tailscale network | nothing else; a script that stands in for Tailscale |
| OpenPGP keys, signatures, encryption | GnuPG 2.5 and 2.4, Sequoia |
| Agent, and signing in git with SSH, OpenPGP and X.509 | OpenSSH, git, the agent of GnuPG |
| Certificates, S/MIME, timestamps, PKCS#12, TLS check | OpenSSL |
| ACME | Pebble, the test server of Let's Encrypt |
| age and minisign, folders, releases | age, minisign, `sha256sum` |
| Encrypted backup | Sequoia, GNU tar |
| Recovery shares | nothing else; only our own tests |
| Security keys and smart cards | simulated devices and OpenSSH |

Not tested yet. The [test plan](docs/test-plan.md) says how to try it by hand:

- Windows on a real computer. It only had automatic tests, and was tried in virtual machines. On
  macOS, a person tried earlier builds.
- Forgetting keys when the screen is locked, on macOS and Windows.
- Real security keys and smart cards. [This list](docs/hardware-test.md) says what to try.
- Logging in from a server to this computer after `--both-ways`. Only the exchange of the keys
  was tested, with OpenSSH.
- Real public servers: Let's Encrypt, key servers, time servers, GitHub and GitLab.
- The packages for Debian, Fedora, Arch and the AppImage were not installed on such systems.

Not post-quantum, because the formats or servers do not allow it: ACME certificates, security
keys and smart cards, and minisign keys unless you choose SLH-DSA, which needs minisign 2.

## Development

    nix develop
    scripts/lint.sh
    scripts/test.sh

CI runs the same scripts with the same tools, from `flake.lock`. `scripts/test.sh` runs every
test with all features and the current releases of the programs named above. Then it repeats
those with GnuPG with version 2.4, which many systems still have, and those that depend on
features with the default ones and with only the command line. To run one of these suites, name
it: `all-features`, `gnupg-2.4`, `default` or `command-line`. CI runs the first one in two
halves at the same time, `all-features-app` and `all-features-crates`. It also runs
`scripts/test.sh platform` on Linux, macOS and Windows with the latest stable Rust.

To see a change to the interface without opening a window, draw it into an image
file. Release builds leave this feature out:

    env -u DISPLAY -u WAYLAND_DISPLAY -u SSH_AUTH_SOCK KEYMANAGER_HOME=/tmp/sample \
        cargo run --features offscreen -- gui --render hosts.png --step click:Hosts

To try only the steps, which is faster, use `--only-steps` instead of `--render FILE`.

Pictures never show your own Tailscale devices. For a sample, put a script that prints the
output of `tailscale status --json` at `bin/tailscale` in `KEYMANAGER_HOME`.

The application is in `apps/`, its libraries are in `crates/`. Tests compare our results
with the programs named above. In the development shell a missing reference tool is an
error; elsewhere the checks that need it are skipped, also when it is too old for
post-quantum keys. `scripts/test.sh` lists what was skipped. `KM_REQUIRE_INTEROP=0` skips
all of these checks. All tests use temporary directories instead of your own keys. One test
of agent forwarding makes `sshd` create a socket in `~/.ssh/agent` for a moment, because
its place cannot be changed.

The guide in `docs/` is also the source of the [wiki](https://github.com/RedFox0x20/KeyManager/wiki).
After a push to `master` that changes it, `.github/workflows/wiki.yml` updates the wiki and
overwrites changes made there. A new page needs a heading in its first line and an entry in
`docs/README.md`. `scripts/lint.sh` finds links that lead nowhere, and `scripts/wiki.sh DIRECTORY`
writes the pages for a look at them.

## Licence

Key Manager is available under the [MIT licence](LICENSE). The font Inter, which is part of the
graphical interface, has [its own licence](apps/keymanager/assets/fonts/Inter-LICENSE.txt), the
SIL Open Font License 1.1. The licences of all other libraries and fonts are in
[THIRD-PARTY-LICENSES.txt](packaging/THIRD-PARTY-LICENSES.txt), which every package contains.
