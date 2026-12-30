# km-backup

Encrypted backups, shares of a secret for recovery, and copies on paper.

A backup can be opened without this crate: it is an OpenPGP message (RFC 9580) that contains a
tar archive. The documentation of the crate describes the format.

This crate is an internal part of [Key Manager](https://github.com/RedFox0x20/KeyManager). It is published
because the program `keymanager` needs it. Its interface can change with every version.

> **AI disclosure:** This project was developed with assistance from AI. Claude, a model by
> Anthropic, was used for the code, the tests and the documentation. No independent party has
> reviewed the program. Consider this before you trust it with important keys, and see
> [Security](https://github.com/RedFox0x20/KeyManager/blob/master/docs/security.md#limits).

## Tests

The tests only run from the [repository](https://github.com/RedFox0x20/KeyManager). They use the crate
`km-testkit`, which is not published, so `cargo test` cannot compile them from the published crate.

## Licence

[MIT](https://github.com/RedFox0x20/KeyManager/blob/master/LICENSE)
