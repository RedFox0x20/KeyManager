# Key Manager

Manages SSH and OpenPGP keys, certificates, signatures and encryption, with a graphical
interface and a command line for scripts. It works with the keys that OpenSSH, GnuPG and OpenSSL
already have. New keys use post-quantum algorithms if your other programs support them.

> **AI disclosure:** This project was developed with assistance from AI. Claude, a model by
> Anthropic, was used for the code, the tests and the documentation. No independent party has
> reviewed the program. Consider this before you trust it with important keys, and see
> [Security](https://github.com/RedFox0x20/KeyManager/blob/master/docs/security.md#limits).

## Install

    cargo install --locked keymanager
    cargo install --locked keymanager --no-default-features   # only the command line

This needs Rust 1.100 or newer, a C compiler and, on Linux, `pkg-config` and the header files of
PC/SC, for example `libpcsclite-dev`. It also installs `km-gpg` and `km-gpgsm`, which git uses to
sign.

    keymanager gui
    keymanager help

## Status

Every area was tested on Linux. On macOS, a person tried the program. Windows only had automatic
tests, and was tried in virtual machines. Forgetting keys when the screen is locked is untested on both.
Security keys and cards were only simulated. The
[full list](https://github.com/RedFox0x20/KeyManager#status) says more.

## More

- [Guide](https://github.com/RedFox0x20/KeyManager/blob/master/docs/README.md)
- [Report a weakness](https://github.com/RedFox0x20/KeyManager/blob/master/SECURITY.md)

## Tests

The tests only run from the [repository](https://github.com/RedFox0x20/KeyManager). They use the crate
`km-testkit`, which is not published, so `cargo test` cannot compile them from the published crate.

## Licence

[MIT](https://github.com/RedFox0x20/KeyManager/blob/master/LICENSE). The font Inter, which is part
of the graphical interface, has its own licence, the SIL Open Font License 1.1. The
[licences of all libraries and fonts](https://github.com/RedFox0x20/KeyManager/blob/master/packaging/THIRD-PARTY-LICENSES.txt)
are in the repository.
