//! What the user can start from anywhere: by a shortcut, in the command
//! palette, on the dashboard, or by dropping a file on the window.

use super::pages::Page;
use egui::{Event, InputState, Key, Modifiers};
use std::fmt;
use std::path::PathBuf;

/// Something to do on a page. Pages take it with `Shared::take_request`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Intent {
    NewSshKey,
    ImportSshKey,
    AddHost,
    TestHost,
    IssueSshCertificate,
    InspectSshCertificate,
    NewSshAuthority,
    ReplaceSshKey,
    NewHardwareKey,
    NewPgpKey,
    ImportPgpKey,
    Sign,
    Verify,
    Encrypt,
    Decrypt,
    NewCertificate,
    NewAuthority,
    OrderCertificate,
    InspectCertificate,
    ImportCertificate,
    OpenPkcs12,
    SmimeCreate,
    SmimeOpen,
    Timestamp,
    CheckServer,
    EncryptForAge,
    DecryptAge,
    ImportAgeKey,
    AgeKeys,
    SignMinisign,
    VerifyMinisign,
    ImportMinisignKey,
    SignRelease,
    VerifyRelease,
    CheckKeys,
    FindKey,
    AddContact,
    ImportContactKey,
    BackUp,
    Restore,
    PrintKey,
    TypeInKey,
}

impl Intent {
    pub const ALL: &[Self] = &[
        Self::NewSshKey,
        Self::ImportSshKey,
        Self::AddHost,
        Self::TestHost,
        Self::IssueSshCertificate,
        Self::InspectSshCertificate,
        Self::NewSshAuthority,
        Self::ReplaceSshKey,
        Self::NewHardwareKey,
        Self::NewPgpKey,
        Self::ImportPgpKey,
        Self::Sign,
        Self::Verify,
        Self::Encrypt,
        Self::Decrypt,
        Self::NewCertificate,
        Self::NewAuthority,
        Self::OrderCertificate,
        Self::InspectCertificate,
        Self::ImportCertificate,
        Self::OpenPkcs12,
        Self::SmimeCreate,
        Self::SmimeOpen,
        Self::Timestamp,
        Self::CheckServer,
        Self::EncryptForAge,
        Self::DecryptAge,
        Self::ImportAgeKey,
        Self::AgeKeys,
        Self::SignMinisign,
        Self::VerifyMinisign,
        Self::ImportMinisignKey,
        Self::SignRelease,
        Self::VerifyRelease,
        Self::CheckKeys,
        Self::FindKey,
        Self::AddContact,
        Self::ImportContactKey,
        Self::BackUp,
        Self::Restore,
        Self::PrintKey,
        Self::TypeInKey,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::NewSshKey => "New SSH key",
            Self::ImportSshKey => "Import an SSH key",
            Self::AddHost => "Add a host",
            Self::TestHost => "Test the connection to a host",
            Self::IssueSshCertificate => "Issue an SSH certificate",
            Self::InspectSshCertificate => "Inspect an SSH certificate",
            Self::NewSshAuthority => "New SSH authority",
            Self::ReplaceSshKey => "Replace an SSH key",
            Self::NewHardwareKey => "New SSH key on a security key",
            Self::NewPgpKey => "New OpenPGP key",
            Self::ImportPgpKey => "Import OpenPGP keys",
            Self::Sign => "Sign a file or text",
            Self::Verify => "Verify a signature",
            Self::Encrypt => "Encrypt a file or text",
            Self::Decrypt => "Decrypt a file or text",
            Self::NewCertificate => "New certificate",
            Self::NewAuthority => "New certificate authority",
            Self::OrderCertificate => "Order a certificate for a website",
            Self::InspectCertificate => "Inspect a certificate",
            Self::ImportCertificate => "Import a certificate",
            Self::OpenPkcs12 => "Import a PKCS#12 file",
            Self::SmimeCreate => "Sign or encrypt with a certificate",
            Self::SmimeOpen => "Open an S/MIME message",
            Self::Timestamp => "Prove when a file existed",
            Self::CheckServer => "Check the TLS of a server",
            Self::EncryptForAge => "Encrypt with age",
            Self::DecryptAge => "Decrypt an age file",
            Self::ImportAgeKey => "Import a key for age",
            Self::AgeKeys => "Show the keys for age",
            Self::SignMinisign => "Sign a file with minisign",
            Self::VerifyMinisign => "Verify a minisign signature",
            Self::ImportMinisignKey => "Import a key for minisign",
            Self::SignRelease => "Sign a release",
            Self::VerifyRelease => "Check a release",
            Self::CheckKeys => "Check the health of all keys",
            Self::FindKey => "Find the key of someone",
            Self::AddContact => "Add a person to the contacts",
            Self::ImportContactKey => "Import the key of someone else",
            Self::BackUp => "Back up all keys",
            Self::Restore => "Recover keys from a backup",
            Self::PrintKey => "Print a key on paper",
            Self::TypeInKey => "Type in a key from paper",
        }
    }

    /// Other words that people may search for.
    pub const fn keywords(self) -> &'static str {
        match self {
            Self::NewSshKey | Self::NewPgpKey | Self::NewCertificate => "create generate",
            Self::AddHost => "new server setup install key both ways",
            Self::TestHost => "server login",
            Self::ImportPgpKey => "gpg",
            Self::OpenPkcs12 => "pfx p12",
            Self::Verify | Self::VerifyMinisign => "check",
            Self::SmimeOpen => "cms email",
            Self::CheckServer => "https website",
            Self::BackUp => "backup",
            Self::Restore => "restore",
            Self::NewSshAuthority => "create generate ca",
            Self::ReplaceSshKey => "rotate renew",
            Self::NewHardwareKey => "fido2 yubikey create",
            Self::NewAuthority => "create generate ca root",
            Self::OrderCertificate => "acme lets encrypt public",
            Self::ImportCertificate => "add store",
            Self::SmimeCreate => "smime cms email",
            Self::Timestamp => "timestamp tsr time",
            Self::ImportAgeKey => "recipient",
            Self::SignRelease => "sha256sums checksums",
            Self::VerifyRelease => "sha256sums checksums verify download",
            Self::AddContact => "new",
            Self::ImportContactKey => "contact public",
            Self::PrintKey => "qr backup",
            Self::TypeInKey => "restore recover",
            _ => "",
        }
    }

    /// The page where this happens.
    pub const fn page(self) -> Page {
        match self {
            Self::NewSshKey | Self::ImportSshKey => Page::SshKeys,
            Self::AddHost | Self::TestHost => Page::Hosts,
            Self::NewSshAuthority | Self::IssueSshCertificate | Self::InspectSshCertificate => {
                Page::SshCa
            }
            Self::NewPgpKey | Self::ImportPgpKey => Page::OpenPgp,
            Self::Sign | Self::Verify => Page::Signing,
            Self::Encrypt
            | Self::Decrypt
            | Self::EncryptForAge
            | Self::DecryptAge
            | Self::ImportAgeKey
            | Self::AgeKeys => Page::Encryption,
            Self::NewCertificate
            | Self::NewAuthority
            | Self::OrderCertificate
            | Self::InspectCertificate
            | Self::ImportCertificate => Page::Certificates,
            Self::OpenPkcs12 | Self::SmimeCreate | Self::SmimeOpen | Self::Timestamp => Page::Smime,
            Self::CheckServer => Page::Tls,
            Self::SignMinisign
            | Self::VerifyMinisign
            | Self::ImportMinisignKey
            | Self::SignRelease
            | Self::VerifyRelease => Page::Files,
            Self::CheckKeys | Self::ReplaceSshKey => Page::Health,
            Self::NewHardwareKey => Page::Hardware,
            Self::FindKey | Self::AddContact | Self::ImportContactKey => Page::Contacts,
            Self::BackUp | Self::Restore | Self::PrintKey | Self::TypeInKey => Page::Backup,
        }
    }
}

/// An action that was started outside of the page that carries it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub intent: Intent,
    /// The file to do it with, if the user chose one already.
    pub file: Option<PathBuf>,
}

/// Everything that can have a shortcut.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Command {
    Palette,
    Help,
    NextPage,
    PreviousPage,
    Open(Page),
    Start(Intent),
}

impl Command {
    /// All commands, the general ones first.
    pub fn all() -> impl Iterator<Item = Self> {
        [
            Self::Palette,
            Self::Help,
            Self::NextPage,
            Self::PreviousPage,
        ]
        .into_iter()
        .chain(Intent::ALL.iter().copied().map(Self::Start))
        .chain(Page::ALL.iter().copied().map(Self::Open))
    }

    pub fn title(self) -> String {
        match self {
            Self::Palette => "Search for anything".to_owned(),
            Self::Help => "Show the shortcuts".to_owned(),
            Self::NextPage => "Next section".to_owned(),
            Self::PreviousPage => "Previous section".to_owned(),
            Self::Open(page) => format!("Go to {}", page.title()),
            Self::Start(intent) => intent.title().to_owned(),
        }
    }

    pub const fn shortcut(self) -> Option<Shortcut> {
        let (modifiers, key) = match self {
            Self::Palette => (Modifiers::COMMAND, Key::K),
            Self::Help => (Modifiers::NONE, Key::F1),
            Self::NextPage => (Modifiers::COMMAND, Key::PageDown),
            Self::PreviousPage => (Modifiers::COMMAND, Key::PageUp),
            Self::Open(Page::Dashboard) => (Modifiers::COMMAND, Key::Num1),
            Self::Open(Page::SshKeys) => (Modifiers::COMMAND, Key::Num2),
            Self::Open(Page::Hosts) => (Modifiers::COMMAND, Key::Num3),
            Self::Open(Page::OpenPgp) => (Modifiers::COMMAND, Key::Num4),
            Self::Open(Page::Signing) => (Modifiers::COMMAND, Key::Num5),
            Self::Open(Page::Encryption) => (Modifiers::COMMAND, Key::Num6),
            Self::Open(Page::Certificates) => (Modifiers::COMMAND, Key::Num7),
            Self::Open(Page::Backup) => (Modifiers::COMMAND, Key::Num8),
            Self::Open(Page::Settings) => (Modifiers::COMMAND, Key::Comma),
            Self::Start(Intent::NewSshKey) => (Modifiers::COMMAND, Key::N),
            _ => return None,
        };
        Some(Shortcut { modifiers, key })
    }

    /// The command whose shortcut was just pressed. Removes the key press, so
    /// that nothing else reacts to it.
    pub fn pressed(input: &mut InputState) -> Option<Self> {
        let has_key = |event: &Event| matches!(event, Event::Key { pressed: true, .. });
        if !input.events.iter().any(has_key) {
            return None;
        }
        Self::all().find(|command| {
            let shortcut = command.shortcut();
            shortcut.is_some_and(|shortcut| shortcut.consume(input))
        })
    }
}

/// A key with modifiers. `Ctrl` means the command key on macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortcut {
    modifiers: Modifiers,
    key: Key,
}

impl Shortcut {
    fn is_pressed(self, event: &Event) -> bool {
        let Event::Key {
            key,
            pressed: true,
            modifiers,
            ..
        } = event
        else {
            return false;
        };
        let used = |modifiers: &Modifiers| (modifiers.command, modifiers.alt, modifiers.shift);
        *key == self.key && used(modifiers) == used(&self.modifiers)
    }

    fn consume(self, input: &mut InputState) -> bool {
        let before = input.events.len();
        input.events.retain(|event| !self.is_pressed(event));
        input.events.len() != before
    }
}

impl fmt::Display for Shortcut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let command = if cfg!(target_os = "macos") {
            "Cmd+"
        } else {
            "Ctrl+"
        };
        for (used, name) in [
            (self.modifiers.command, command),
            (self.modifiers.alt, "Alt+"),
            (self.modifiers.shift, "Shift+"),
        ] {
            if used {
                f.write_str(name)?;
            }
        }
        f.write_str(self.key.name())
    }
}

/// How well a text fits what the user typed, or `None` if it does not. The
/// letters must appear in order; beginnings of words and runs count more.
pub fn fuzzy_score(query: &str, text: &str) -> Option<i32> {
    let text: Vec<char> = text.to_lowercase().chars().collect();
    let mut total = 0;
    for word in query.to_lowercase().split_whitespace() {
        let word: Vec<char> = word.chars().collect();
        let starts = (0..text.len()).filter(|&start| text[start] == word[0]);
        total += starts
            .filter_map(|start| score_from(&word, &text, start))
            .max()?;
    }
    Some(total)
}

fn score_from(word: &[char], text: &[char], start: usize) -> Option<i32> {
    let begins_word = |at: usize| at == 0 || !text[at - 1].is_alphanumeric();
    let (mut score, mut next, mut previous) = (0, start, None);
    for &letter in word {
        let at = next + text.get(next..)?.iter().position(|&c| c == letter)?;
        score += 1;
        if begins_word(at) {
            score += 4;
        }
        if at > 0 && previous == Some(at - 1) {
            score += 5;
        }
        previous = Some(at);
        next = at + 1;
    }
    Some(score)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn shortcuts_are_unique() {
        let mut seen = HashSet::new();
        for shortcut in Command::all().filter_map(Command::shortcut) {
            assert!(seen.insert(shortcut.to_string()), "{shortcut}");
        }
    }

    #[test]
    fn fuzzy_search_needs_all_letters_in_order() {
        assert!(fuzzy_score("nsk", "New SSH key").is_some());
        assert!(fuzzy_score("ksn", "New SSH key").is_none());
        assert!(fuzzy_score("", "anything").is_some());
    }

    #[test]
    fn fuzzy_search_prefers_beginnings_of_words() {
        let score = |text| fuzzy_score("ba", text).unwrap();
        assert!(score("Back up all keys") > score("Import a debian key"));
    }
}
