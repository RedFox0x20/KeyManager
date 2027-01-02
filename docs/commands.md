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
| `log` | what you did, and which programs were started for it | [Key care](key-care.md#activity) |
| `backup` | encrypted backup, shares, paper | [Backup](backup.md) |
| `hardware` | security keys and smart cards | [Hardware keys](hardware.md) |
| `algorithms` | available algorithms and the defaults | |
| `health` | which external programs are installed | |
| `settings` | show and change the settings | [Customising](customising.md) |
| `completions` | completion script for a shell | below |

## In scripts

- `--json` prints results that programs can read.
- `--batch` makes a missing value an error instead of a question.
- `--yes` confirms what cannot be undone.
- `--passphrase-file` and `--passphrase-fd` pass secrets. They are never arguments.

| Exit code | Meaning |
|---|---|
| 0 | done, or everything that was checked is right |
| 1 | failed for another reason |
| 2 | the arguments are wrong |
| 3 | what was checked is wrong: a signature, a certificate, or changed files. Also if `keys health` finds something serious, or `tls check` a problem |
| 4 | nothing is wrong, but it cannot be checked: the signer, the authority or the server is not known here |
| 5 | the password or PIN is missing or wrong |
| 6 | a server, the agent, a card or a security key cannot be reached |

A genuine signature by a key that nobody confirmed ends with 0 and a warning. `verify`,
`release verify`, `minisign verify` and `ssh-ca inspect` have `--require-trusted`, which makes
that a 4. Certificates, S/MIME and timestamps always need an authority that is trusted, as
with OpenSSL.

### JSON

With `--json`, the result is one object on standard output:

    {"version":1,"data":…}

- Every field is always there. It is `null` if there is nothing to say.
- Times are seconds since 1970, in UTC.
- Checks have the same three fields: `outcome` is the result in one word, `verified` says whether
  everything is right, and `trusted` whether the signer is confirmed.
- Messages are on standard error, one object in each line. If the command fails, the last one has
  the exit code:

      {"version":1,"error":{"message":"…","code":5}}

- Contents of files are not part of the result. Where a command would print some, add `--output`.
- Later versions may add fields. If a field changes its meaning or goes away, `version` gets a
  higher number.

## Completions

The packages install them. Otherwise, for example:

    keymanager completions bash > ~/.local/share/bash-completion/completions/keymanager
