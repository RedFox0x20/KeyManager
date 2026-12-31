# Security policy

## Report a weakness

Do not write about it in a public issue. Use the
[private form of GitHub](https://github.com/RedFox0x20/KeyManager/security/advisories/new), which only
the author can read. You need an account at GitHub.

Please say:

- which version you use (`keymanager --version`), on which system
- what somebody could do with the weakness
- the steps that show it, with keys made for the test

**Never send real private keys, passphrases or backups.**

One person maintains this project, so there is no promise about how fast an answer comes. If you want
to publish your findings, please wait until a corrected version is out, or agree on a date. The notes
of the release name you if you like.

## Which versions get corrections

Only the latest release. There are no corrections for older ones, so
[update](docs/updates.md#update) first, and check whether the weakness is still there.

## What counts

A weakness is, for example:

- a wrong signature or certificate that is shown as genuine, or as made by a person you trust
- a secret in a log, a message, the arguments of a program, or a file that others can read
- a key in the agent that is used without the approval or against the limits that you chose
- a file, message, server or device that makes the program run commands, or change files that it
  should not
- a backup that opens without its passphrase, or with too few shares

These are known, and described under [Limits](docs/security.md#limits):

- what a program that runs as you, or an administrator, can do
- copies of secrets in the memory of libraries that the program uses
- what needs `--allow-sha1`, `--allow-short-rsa` or another option that names the risk

For a weakness in OpenSSH, GnuPG or a library, tell its authors. If Key Manager makes it worse, or
needs a new version of the library, please tell us as well.

A mistake that harms nobody's security belongs in a
[usual issue](https://github.com/RedFox0x20/KeyManager/issues).
