//! Finds secrets in the arguments of a program.
//!
//! We never pass any ourselves. But `km-gpg` stands in for `gpg` and hands on what other
//! programs give it, and `--passphrase` is an option there. If in doubt, a value is
//! hidden: that only makes the log harder to read.

use super::words::{Part, Word};

/// Variables whose values are places or switches.
const HARMLESS_VARIABLES: [&str; 13] = [
    "GIT_CONFIG_GLOBAL",
    "GIT_OBJECT_DIRECTORY",
    "GNUPGHOME",
    "KEYMANAGER_GPG",
    "KEYMANAGER_PROMPT",
    "LANG",
    "LC_ALL",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "SSH_AUTH_SOCK",
    "SSH_SK_PROVIDER",
    "TAILSCALE_BE_CLI",
    "TERM",
];

/// Parts of names that stand for a secret, without `-`, `_` and `.`.
const SECRET: [&str; 7] = [
    "pass",
    "pin",
    "secret",
    "token",
    "sessionkey",
    "apikey",
    "credential",
];

/// Names with such a part, whose values are no secret: the commands of `gpg` for secret
/// keys, and settings of `ssh`.
const NO_SECRET: [&str; 10] = [
    "deletesecret",
    "exportsecret",
    "listsecret",
    "numberofpasswordprompts",
    "passphraserepeat",
    "passwordauthentication",
    "secretkeyring",
    "tryallsecrets",
    "trysecretkey",
    "withsecret",
];

/// Options of `gpg` with a secret or with text that becomes a part of the message. It
/// also understands the beginning of a name.
const OPTIONS_OF_GPG: [&str; 9] = [
    "cert-notation",
    "comment",
    "override-session-key",
    "passphrase",
    "pinentry-user-data",
    "set-filename",
    "set-notation",
    "sig-notation",
    "symmetric-passphrase",
];

pub(super) fn is_harmless_variable(name: &str) -> bool {
    HARMLESS_VARIABLES.contains(&name)
}

/// Whether an option or a setting with this name has a secret as its value.
fn is_secret(name: &str) -> bool {
    if let Some(option) = name.strip_prefix("--")
        && !option.is_empty()
        && OPTIONS_OF_GPG.iter().any(|known| known.starts_with(option))
    {
        return true;
    }
    let name = name.to_lowercase().replace(['-', '_', '.'], "");
    // These lead to the secret, or say how to ask for it.
    let is_place =
        ["fd", "file", "path"].iter().any(|end| name.ends_with(end)) && !name.ends_with("profile");
    let name = name.replace("pinentry", "");
    !is_place
        && SECRET.iter().any(|part| name.contains(part))
        && !NO_SECRET.iter().any(|part| name.contains(part))
}

/// Whether the next argument is a secret after this one, which has no value itself.
fn announces_secret(tool: &str, argument: &str) -> bool {
    match argument {
        // The new and the old passphrase.
        "-N" | "-P" if tool == "ssh-keygen" => true,
        // Text for the message. The second is our own program in its place.
        "-N" if tool.starts_with("gpg") || tool == "keymanager" => true,
        _ => {
            argument.starts_with('-')
                && !argument.starts_with("--no-")
                && !argument.contains('=')
                && is_secret(argument)
        }
    }
}

/// The end of the name before the secret in `--password=secret`, `-oPassword=secret` or
/// `https://host/?a=b&token=secret`, with the sign between them.
fn end_of_secret_name(argument: &str) -> Option<usize> {
    let is_in_name = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    argument.match_indices('=').find_map(|(at, _)| {
        let before = &argument[..at];
        let name = before.trim_end_matches(is_in_name).len();
        is_secret(&before[name..]).then_some(at + 1)
    })
}

/// The place of the password in an address such as `https://user:secret@host`.
fn password_in_address(argument: &str) -> Option<(usize, usize)> {
    let scheme = argument.find("://").map(|at| at + 3);
    let start = scheme.unwrap_or(0);
    // A password can contain this sign, so the last one counts.
    let end = start + argument[start..].rfind('@')?;
    let user = &argument[start..end];
    if let Some(colon) = user.find(':') {
        // Without a scheme, this could also be a path or a sentence.
        let is_address = !user[..colon].contains([' ', '/', '\\', '='])
            && !user[colon + 1..].starts_with(['/', '\\']);
        return (scheme.is_some() || is_address).then_some((start + colon + 1, end));
    }
    // Some services take a token in place of the name.
    let is_token = scheme.is_some() && argument[..start].to_lowercase().contains("http");
    (is_token && !user.contains('/')).then_some((start, end))
}

/// Replaces the secrets in the arguments for a program.
pub(super) fn hide(program: &str, arguments: &[String]) -> Vec<Word> {
    let tool = program.rsplit(['/', '\\']).next().unwrap_or_default();
    let tool = tool.to_lowercase();
    let tool = tool.strip_suffix(".exe").unwrap_or(&tool);
    let mut is_next = false;
    let hide = |argument: &String| {
        if std::mem::take(&mut is_next) {
            // That there is none is worth knowing, and no secret.
            return if argument.is_empty() {
                Word::text("")
            } else {
                Word::hidden()
            };
        }
        let text = |part: &str| Part::Text(part.to_owned());
        if let Some(end) = end_of_secret_name(argument) {
            return Word(vec![text(&argument[..end]), Part::Hidden]);
        }
        if announces_secret(tool, argument) {
            is_next = true;
            return Word::text(argument);
        }
        // `-Nsecret` means the same as `-N secret`.
        if tool == "ssh-keygen" && (argument.starts_with("-N") || argument.starts_with("-P")) {
            return Word(vec![text(&argument[..2]), Part::Hidden]);
        }
        if let Some((start, end)) = password_in_address(argument) {
            return Word(vec![
                text(&argument[..start]),
                Part::Hidden,
                text(&argument[end..]),
            ]);
        }
        Word::text(argument)
    };
    arguments.iter().map(hide).collect()
}
