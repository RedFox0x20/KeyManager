//! Encrypted backups, shares of a secret for recovery, and copies on paper.
//!
//! # Format of a backup
//!
//! A backup can be opened without this program. It is one binary OpenPGP
//! message (RFC 9580), encrypted with a password: Argon2id derives the key,
//! and AES-256 in OCB mode encrypts and authenticates the contents. They are a
//! tar archive with these entries:
//!
//! | Path | Contents |
//! |---|---|
//! | `README.txt` | How to open the backup, for people |
//! | `manifest.json` | Format version, time, and path, size, mode and SHA-256 of every file |
//! | `ssh/…` | The folder `~/.ssh` |
//! | `config/…` | Settings of the application |
//! | `data/…` | OpenPGP keys, certificates and all other data of the application |
//!
//! Links are stored as the files they lead to. Sockets, temporary files and the
//! provided settings in `defaults.toml` are left out. With Sequoia,
//! `sq decrypt --output backup.tar FILE` followed by `tar -xf backup.tar`
//! restores everything. GnuPG 2.4 cannot read messages in this format.
#![deny(missing_docs)]

pub mod archive;
pub mod paper;
pub mod passphrase;
pub mod shares;

/// How to open a backup without this program, for people.
pub const RECOVERY_TEXT: &str = "\
You can open this backup without Key Manager. It is a tar archive inside an
OpenPGP message that is encrypted with a password (Argon2id, AES-256, OCB).

With Sequoia (https://sequoia-pgp.org):

    sq decrypt --output backup.tar BACKUP.tar.pgp
    tar -xf backup.tar

GnuPG 2.4 cannot read this format. manifest.json lists the SHA-256 hash and
the permissions of every file. The folder ssh belongs in ~/.ssh.
";
