//! Lists keys in the format that `gpg` has for programs, which the file
//! `doc/DETAILS` of GnuPG describes.

use super::{
    FAILURE, Options, has_real, leave_to, real_command, trust_for, trust_in_name, trust_of,
};
use crate::contacts::open_book;
use crate::messages::tell;
use anyhow::{Result, anyhow};
use km_discovery::contacts::Book;
use km_pgp::info::{KeyInfo, Status, key_id, now};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_platform::command::Logged as _;
use km_platform::paths::Paths;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::{ExitCode, Stdio};

/// Keeps a name within its field.
fn field(text: &str) -> String {
    let mut field = String::new();
    for c in text.chars() {
        if c == ':' || c == '\\' || c.is_control() {
            let mut bytes = [0; 4];
            for byte in c.encode_utf8(&mut bytes).bytes() {
                // Writing to a string cannot fail.
                let _ = write!(field, "\\x{byte:02x}");
            }
        } else {
            field.push(c);
        }
    }
    field
}

/// One letter for how far a key can be relied on.
fn validity(info: &KeyInfo, trust: &str) -> char {
    match (info.status(now()), trust) {
        (Status::Revoked, _) => 'r',
        (Status::Expired, _) => 'e',
        (_, "ULTIMATE") => 'u',
        (_, "FULLY") => 'f',
        (_, "NEVER") => 'n',
        _ => '-',
    }
}

struct Part<'a> {
    kind: &'a str,
    validity: char,
    bits: Option<u32>,
    algorithm: u8,
    fingerprint: &'a str,
    created: u64,
    expires: Option<u64>,
    /// How far its owner may vouch for others.
    owner_trust: &'a str,
    abilities: &'a str,
    /// Where the secret is.
    place: &'a str,
}

impl Part<'_> {
    fn write(&self, text: &mut String) {
        let bits = self.bits.map_or_else(String::new, |bits| bits.to_string());
        let expires = self.expires.map_or_else(String::new, |t| t.to_string());
        let _ = writeln!(
            text,
            "{}:{}:{bits}:{}:{}:{}:{expires}::{}:::{}:::{}:::::0:\nfpr:::::::::{}:",
            self.kind,
            self.validity,
            self.algorithm,
            key_id(self.fingerprint),
            self.created,
            self.owner_trust,
            self.abilities,
            self.place,
            self.fingerprint,
        );
    }
}

fn describe(key: &KeyEntry, contacts: &Book, secret: bool) -> String {
    let info = &key.info;
    let is_valid = info.status(now()) == Status::Valid;
    let whole = validity(info, trust_of(contacts, key));
    let place = |part: &str| {
        let on_card = key.on_card.iter().any(|held| held.fingerprint == part);
        let is_primary = part == info.fingerprint;
        let is_missing = key.secret == SecretPart::Missing || (is_primary && key.offline_primary);
        match (secret, on_card, is_missing) {
            (false, ..) => "",
            (true, false, true) => "#",
            (true, ..) => "+",
        }
    };
    let is_usable = |s: &&km_pgp::info::SubkeyInfo| {
        is_valid && !s.revoked && s.expires.is_none_or(|t| t > now())
    };
    let usable = || info.subkeys.iter().filter(is_usable);
    let mut abilities = String::from(if info.signs { "sc" } else { "c" });
    // Capital letters are for the whole key.
    if is_valid {
        if usable().any(|subkey| subkey.encrypts) {
            abilities.push('E');
        }
        if info.signs || usable().any(|subkey| subkey.signs) {
            abilities.push('S');
        }
        abilities.push('C');
        if usable().any(|subkey| subkey.authenticates) {
            abilities.push('A');
        }
    }
    let mut text = String::new();
    Part {
        kind: if secret { "sec" } else { "pub" },
        validity: whole,
        bits: info.bits,
        algorithm: info.algorithm_number,
        fingerprint: &info.fingerprint,
        created: info.created,
        expires: info.expires,
        owner_trust: if whole == 'u' { "u" } else { "-" },
        abilities: &abilities,
        place: place(&info.fingerprint),
    }
    .write(&mut text);
    for user in &info.user_ids {
        let validity = if user.revoked {
            'r'
        } else {
            validity(info, trust_in_name(contacts, key, &user.name))
        };
        let name = field(&user.name);
        let _ = writeln!(
            text,
            "uid:{validity}::::{}::::{name}::::::::::0:",
            info.created
        );
    }
    for subkey in &info.subkeys {
        let validity = match subkey.expires {
            _ if subkey.revoked => 'r',
            Some(time) if time <= now() => 'e',
            _ => whole,
        };
        let abilities = [
            (subkey.encrypts, 'e'),
            (subkey.signs, 's'),
            (subkey.authenticates, 'a'),
        ];
        let abilities = abilities.iter().filter(|(is_able, _)| *is_able);
        let abilities: String = abilities.map(|(_, letter)| letter).collect();
        Part {
            kind: if secret { "ssb" } else { "sub" },
            validity,
            bits: subkey.bits,
            algorithm: subkey.algorithm_number,
            fingerprint: &subkey.fingerprint,
            created: subkey.created,
            expires: subkey.expires,
            owner_trust: "",
            abilities: &abilities,
            place: place(&subkey.fingerprint),
        }
        .write(&mut text);
    }
    text
}

/// Leaves out keys that are listed already. After the setup of the agent, GnuPG
/// has a copy of each public key.
fn without(listing: &str, listed: &[KeyEntry]) -> String {
    let mut blocks: Vec<String> = vec![String::new()];
    for line in listing.split_inclusive('\n') {
        if line.starts_with("pub:") || line.starts_with("sec:") {
            blocks.push(String::new());
        }
        if let Some(block) = blocks.last_mut() {
            block.push_str(line);
        }
    }
    let is_listed = |block: &String| {
        let mut lines = block.lines().filter(|line| line.starts_with("fpr:"));
        let id = lines.next().and_then(|line| line.split(':').nth(9));
        id.is_some_and(|id| listed.iter().any(|key| key.info.fingerprint == id))
    };
    blocks.retain(|block| !is_listed(block));
    blocks.concat()
}

fn describe_all(keys: &[KeyEntry], contacts: &Book, secret: bool) -> String {
    keys.iter()
        .map(|key| describe(key, contacts, secret))
        .collect()
}

pub(super) fn list(
    options: &Options,
    secret: bool,
    arguments: &[OsString],
    paths: &Paths,
) -> Result<ExitCode> {
    if !options.colons {
        let reason = anyhow!("only lists for programs are supported; add --with-colons");
        return leave_to("gpg", arguments, paths, reason);
    }
    let store = KeyStore::new(paths.openpgp());
    let contacts = open_book(paths)?;
    let mut keys: Vec<KeyEntry> = Vec::new();
    // What only the real one may know, because we have nothing or only something
    // similar. Like `gpg`, a list also has the keys with a similar name.
    let mut found: Vec<&PathBuf> = Vec::new();
    let mut has_all = true;
    if options.files.is_empty() {
        keys = store.list()?.keys;
        keys.retain(|key| !secret || key.has_secret());
    }
    for query in &options.files {
        let query_text = query.to_string_lossy();
        let mut matches = store.find_all(&query_text)?;
        matches.retain(|key| !secret || key.has_secret());
        has_all &= !matches.is_empty();
        let exact = store.find_all_exact(&query_text)?;
        // Not one that only claims the name of somebody whose key GnuPG may have.
        let is_theirs =
            |key: &KeyEntry| trust_for(&contacts, key, &query_text) == trust_of(&contacts, key);
        if exact
            .iter()
            .any(|key| matches.contains(key) && is_theirs(key))
        {
            found.push(query);
        }
        for key in matches {
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    let mut text = describe_all(&keys, &contacts, secret);
    let is_complete = !options.files.is_empty() && found.len() == options.files.len();
    let mut code = ExitCode::SUCCESS;
    if !is_complete && has_real("gpg") {
        let rest: Vec<_> = arguments
            .iter()
            .filter(|argument| !found.iter().any(|query| query.as_os_str() == *argument))
            .cloned()
            .collect();
        let output = real_command("gpg", &rest, paths)?
            .stderr(Stdio::inherit())
            .logged()
            .foreign()
            .discovery()
            .output()?;
        text += &without(&String::from_utf8_lossy(&output.stdout), &keys);
        // The real one fails if it has none of the keys that are listed here.
        if options.files.is_empty() || !has_all {
            code = super::exit_code(output.status);
        }
    } else if !has_all {
        tell("km-gpg: no such key");
        code = ExitCode::from(FAILURE);
    }
    io::stdout().write_all(text.as_bytes())?;
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_stay_within_their_field() {
        assert_eq!(field("A: b\\c\n é"), "A\\x3a b\\x5cc\\x0a é");
    }

    #[test]
    fn unlisted_keys_and_the_header_stay() {
        let listing = "tru::1:\npub:u:\nfpr:::::::::AB:\nuid:x\npub:u:\nfpr:::::::::CD:\n";
        assert_eq!(without(listing, &[]), listing);
    }
}
