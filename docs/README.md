# Documentation of Key Manager

- [First steps](first-steps.md): install, open, create the first keys
- [Coming from OpenSSH, GnuPG or OpenSSL](migration.md): existing keys, agents and scripts
- [SSH](ssh.md): keys, hosts, configuration
- [OpenPGP](openpgp.md): keys, signing, encryption, exchange with GnuPG
- [Contacts](contacts.md): find keys of other people, and whom to trust
- [Signing in git](git-signing.md): the agent, commits and tags
- [Certificates](certificates.md): own authority, S/MIME, server check
- [Files and releases](files.md): age, minisign, signed downloads
- [Hardware keys](hardware.md): security keys and smart cards
- [Test with real devices](hardware-test.md): what to try with a security key, card or token
- [Key care](key-care.md): health check, replacing keys, activity
- [Backup and recovery](backup.md): backup, shares, paper, restoring
- [Loss and theft](loss.md): a new computer, a stolen laptop, a forgotten passphrase
- [Security](security.md): how secrets are kept, and what the program cannot do
- [Customising](customising.md): appearance, sidebar, shortcuts, settings file
- [Packages](packages.md): install and build them, options for NixOS
- [Check, update and remove](updates.md): downloads, new versions, removing the program
- [All commands](commands.md): overview, scripts, exit codes

## Limits

- GnuPG 2.4 and 2.5 cannot read the post-quantum output, nor use the post-quantum keys.
- Certificates from public authorities (ACME) and hardware keys are classical.
- Post-quantum SSH keys need OpenSSH 10.6 or compatible software on both sides.
- A person tried the program on macOS, but Windows only had automatic tests. See
  [What was tested](security.md#what-was-tested).

[Security](security.md#limits) lists what the program cannot protect against.
