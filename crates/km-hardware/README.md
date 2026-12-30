# km-hardware

Keys on security keys and smart cards.

Nothing here looks for a device by itself: every function that talks to one is meant to follow a
request of the user. The feature `simulation` adds a simulated OpenPGP card for tests.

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
