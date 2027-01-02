# km-ssh

SSH keys, hosts and the configuration of OpenSSH. Also a client for the SSH agent, certificates and
their authorities, signatures, host keys, installing and replacing keys on servers, and the devices of
a Tailscale network.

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
