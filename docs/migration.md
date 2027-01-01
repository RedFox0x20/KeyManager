# Coming from OpenSSH, GnuPG or OpenSSL

You can start with the keys that you have. Key Manager reads the same files, and your other
programs keep working next to it. Nothing is converted without your command.

## What happens to what you have

| You have | What happens |
|---|---|
| SSH keys in the OpenSSH format | They are listed and used where they are, in `~/.ssh`. |
| SSH keys in an older format, such as `BEGIN RSA PRIVATE KEY` | They work, with a warning. [Convert them](#ssh-keys-in-an-older-format). |
| SSH keys with spaces in their names | They work. Put the name in quotes. |
| `~/.ssh/config`, `known_hosts`, `allowed_signers` | They are read as they are. The program adds one line to `~/.ssh/config`, which [includes its own hosts](ssh.md#configuration). Otherwise, it changes these files only when you ask for it. It keeps a copy of the first two. |
| Keys in GnuPG | They stay there. [Copy them](openpgp.md#gnupg) with `keymanager pgp gnupg import`. |
| Old kinds of OpenPGP keys: DSA, ElGamal, short RSA | They work, with a warning. |
| Certificates and keys of OpenSSL, `.p12` files | Import them with `keymanager cert import` or `keymanager smime import`. |
| Authorities that your system trusts | They are [trusted here too](certificates.md#whom-the-program-trusts). |

`keymanager keys health` lists what is outdated, and what to do about it.

## Warnings about outdated keys

Old keys and formats still open, so that you do not lose anything. Each use shows a line that
begins with `WARNING: outdated`. Take it seriously: such a key or format may be broken today, or
soon. The line names what to do, in most cases one of these:

    keymanager ssh convert id_old                      # same key, better protected file
    keymanager keys rotate id_old                      # new key, also on your servers
    keymanager pgp generate "Me <me@example.org>"      # new OpenPGP key

The program never creates anything in an outdated format.

### SSH keys in an older format

These files protect their passphrase badly. The command writes the same key in the format of
OpenSSH, with the same passphrase, so your servers notice nothing:

    keymanager ssh convert id_old

The original goes to `~/.ssh/backups`. Delete it there after a test, because that copy still has
the weak protection. If the key has no `.pub` file and a passphrase, the program cannot know
what kind of key it is. Such keys are listed separately until you convert them.

### Signatures with SHA-1

Others can forge them, so they are refused, and the program says why. If you know in another way
that a file is genuine, `--allow-sha1` accepts them for one check, with `verify`, `decrypt`,
`cert verify`, `smime verify`, `smime decrypt` and `timestamp verify`. Signatures with MD5 or
RIPEMD-160 are always refused.

The same goes for signatures by certificates with RSA keys of 1024 to 2047 bits, which
`--allow-short-rsa` accepts. It works with the last four of these commands.

An encrypted OpenPGP message still opens if only its signature is refused. The command then ends
with 3. `km-gpg` refuses these signatures too, so git shows old commits with SHA-1 as not checked.

## Use the agent instead of `ssh-agent` and `gpg-agent`

- **SSH:** put `eval "$(keymanager agent start)"` into the start file of your shell.
  `ssh`, `ssh-add` and git work as before. To keep the old agent too, see
  [Together with other agents](ssh.md#together-with-other-agents).
- **GnuPG:** `keymanager agent gnupg setup --save`, see
  [Use your keys in programs that need gpg](openpgp.md#use-your-keys-in-programs-that-need-gpg).
  Keys that only GnuPG has keep working.
- **Scripts** that call `gpg --batch --pinentry-mode loopback --passphrase-file FILE` work
  with keys in Key Manager. The passphrase that they send counts as your approval. No
  window opens. This does not work for the PIN of a card, or from another computer.
- **Old servers** that only know `ssh-rsa` get a signature with SHA-1, as from `ssh-agent`, if
  your settings for `ssh` allow that. The approval question and `keymanager agent status`
  warn about it.
- **DSA keys with 1024 bits** sign with SHA-1 if `gpg` chooses it, with the same warnings.
  Replace such a key. Until then, `digest-algo SHA256` in `gpg.conf` avoids SHA-1.

## New keys

New SSH and OpenPGP keys are post-quantum if the OpenSSH and GnuPG on this computer can use
them, or are not installed. GnuPG 2.4 and 2.5 cannot. Otherwise they are classical, and the program says why. Choose
yourself with `--algorithm`, or [in the settings](customising.md#algorithms-of-new-keys).

## In scripts

A command that did its work ends with 0. The [exit codes](commands.md#in-scripts) are the
same for all commands.

`keymanager verify` ends with 0 if the signature is genuine, as `gpg --verify` does, also if you
never confirmed whose key it is. Then it prints a warning. **If your script relies on the
signer, add `--require-trusted`**, which ends with 4 in that case.

### Changed since earlier versions

- Some commands and options have new names. The
  [list of changes](https://github.com/RedFox0x20/KeyManager/blob/master/CHANGELOG.md) has a table of
  them.
- JSON output has the same names everywhere, see [JSON](commands.md#json). Messages and errors are JSON
  too then.
- A wrong passphrase always ends with 5, and what cannot be reached with 6. Both were 1 in some places.
- `verify`, `release verify`, `minisign verify` and `ssh-ca inspect` ended with 4 for a genuine
  signature by a key that nobody confirmed. They now end with 0, unless you add
  `--require-trusted`.
- The JSON output of the first three has the new fields `verified` and `trusted`.
- In the JSON output of `ssh list`, keys in an older format are now described like others.
- New OpenPGP keys are classical if GnuPG 2.4 is installed.
- A warning on standard error tells if the OpenSSH or GnuPG here cannot use the algorithm that you
  chose, or if a server does not accept the kind of a key. The exit code stays the same.
- With `--both-ways`, a host with OpenSSH 10.4 or 10.5 gets an Ed25519 key. Before, this failed.
- The authorities of the system are trusted for certificates, S/MIME and timestamps.
- OpenPGP signatures with SHA-1, MD5 or RIPEMD-160 are refused. Earlier versions showed them as
  valid.
- In the JSON output of `smime decrypt`, `outdated` is now a list.

## What still does not work

- SSH keys of the kind DSA, which OpenSSH has removed too.
- OpenPGP keys on the curves secp256k1 and brainpoolP512 cannot be imported. If GnuPG has them,
  `sign`, `verify`, `encrypt --sign` and `decrypt` let GnuPG do the work. GnuPG 2.5 itself
  cannot decrypt with keys on secp256k1. Keys on either curve cannot sign a message for a
  post-quantum key or with a password in one step. Sign first, then encrypt.
- S/MIME messages with RC2 or single DES, which are too weak to protect anything. OpenSSL
  can still open them with `openssl cms -decrypt -provider legacy -provider default`.
