# All commands

Each has `--help` and a manual page, such as `man keymanager-ssh-generate`.

| Command | Purpose | More |
|---|---|---|
| `gui` | open the window; also without a command | [First steps](first-steps.md) |
| `ssh` | SSH keys, SSH agent, hosts, configuration | [SSH](ssh.md) |
| `ssh-ca` | certificates for people and hosts | [SSH](ssh.md#certificates-for-people-and-hosts) |
| `pgp` | OpenPGP keys, exchange with GnuPG | [OpenPGP](openpgp.md) |
| `sign`, `verify`, `encrypt`, `decrypt` | files and text, with OpenPGP or SSH keys | [OpenPGP](openpgp.md) |
| `contacts` | keys of other people | [Contacts](contacts.md) |
| `git` | signed commits and tags | [Signing in git](git-signing.md) |
| `agent` | keeps unlocked keys for git and SSH | [Signing in git](git-signing.md#the-agent) |
| `cert` | authorities, certificates, requests, ACME | [Certificates](certificates.md) |
| `smime`, `timestamp`, `tls` | S/MIME, time servers, server check | [Certificates](certificates.md) |
| `age`, `minisign`, `release` | encrypted folders, signed downloads | [Files](files.md) |
| `keys` | health of all keys, replacing SSH keys | [Key care](key-care.md) |
| `log` | what the program did | [Key care](key-care.md#activity) |
| `backup` | encrypted backup, shares, paper | [Backup](backup.md) |
| `hardware` | security keys and smart cards | [Hardware keys](hardware.md) |
| `algorithms` | available algorithms and the defaults | |
| `health` | which external programs are installed | |
| `settings` | settings in use, and where the file is | [Customising](customising.md) |
| `completions` | completion script for a shell | below |

## In scripts

- `--json` prints results that programs can read.
- `--batch` makes a missing value an error instead of a question.
- `--yes` confirms what cannot be undone.
- `--passphrase-file` and `--passphrase-fd` pass secrets. They are never arguments.

| Exit code | Meaning |
|---|---|
| 0 | success; for a signature: it is genuine |
| 1 | failure |
| 2 | wrong usage |
| 3 | signature or certificate wrong, or missing; or `keys health` or `tls check` found a problem |
| 4 | signer or authority not known, so nothing is certain |
| 5 | passphrase missing or wrong |

A genuine signature by a key that nobody confirmed ends with 0 and a warning. `verify`,
`release verify`, `minisign verify` and `ssh-ca inspect` have `--require-trusted`, which makes
that a 4. Certificates, S/MIME and timestamps always need an authority that is trusted, as
with OpenSSL. In JSON, `verified` and `trusted` say the same.

## Completions

The packages install them. Otherwise, for example:

    keymanager completions bash > ~/.local/share/bash-completion/completions/keymanager
