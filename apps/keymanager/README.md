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

This needs Rust 1.95 or newer, a C compiler and, on Linux, `pkg-config` and the header files of
PC/SC, for example `libpcsclite-dev`. It also installs `km-gpg` and `km-gpgsm`, which git uses to
sign.

    keymanager gui
    keymanager help

## More

- [Guide](https://github.com/RedFox0x20/KeyManager/blob/master/docs/README.md)
- [What was tested, and what was not](https://github.com/RedFox0x20/KeyManager#status)

## Tests

The tests only run from the [repository](https://github.com/RedFox0x20/KeyManager). They use the crate
`km-testkit`, which is not published, so `cargo test` cannot compile them from the published crate.

## Licence

[MIT](https://github.com/RedFox0x20/KeyManager/blob/master/LICENSE). The font Inter, which is part
of the graphical interface, has its own licence, the SIL Open Font License 1.1.
