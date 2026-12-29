//! What the user can start from anywhere: by a shortcut, in the command
//! palette, on the dashboard, or by dropping a file on the window.

use super::pages::Page;
use egui::{Event, InputState, Key, Modifiers};
use std::collections::BTreeMap;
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

    /// Identifies the action in the settings file.
    const fn id(self) -> &'static str {
        match self {
            Self::NewSshKey => "new-ssh-key",
            Self::ImportSshKey => "import-ssh-key",
            Self::AddHost => "add-host",
            Self::TestHost => "test-host",
            Self::IssueSshCertificate => "issue-ssh-certificate",
            Self::InspectSshCertificate => "inspect-ssh-certificate",
            Self::NewSshAuthority => "new-ssh-authority",
            Self::ReplaceSshKey => "replace-ssh-key",
            Self::NewHardwareKey => "new-hardware-key",
            Self::NewPgpKey => "new-openpgp-key",
            Self::ImportPgpKey => "import-openpgp-key",
            Self::Sign => "sign",
            Self::Verify => "verify",
            Self::Encrypt => "encrypt",
            Self::Decrypt => "decrypt",
            Self::NewCertificate => "new-certificate",
            Self::NewAuthority => "new-authority",
            Self::OrderCertificate => "order-certificate",
            Self::InspectCertificate => "inspect-certificate",
            Self::ImportCertificate => "import-certificate",
            Self::OpenPkcs12 => "open-pkcs12",
            Self::SmimeCreate => "create-smime",
            Self::SmimeOpen => "read-smime",
            Self::Timestamp => "timestamp",
            Self::CheckServer => "check-server",
            Self::EncryptForAge => "encrypt-age",
            Self::DecryptAge => "decrypt-age",
            Self::ImportAgeKey => "import-age-key",
            Self::SignMinisign => "sign-minisign",
            Self::VerifyMinisign => "verify-minisign",
            Self::ImportMinisignKey => "import-minisign-key",
            Self::SignRelease => "sign-release",
            Self::VerifyRelease => "verify-release",
            Self::CheckKeys => "check-keys",
            Self::FindKey => "find-key",
            Self::AddContact => "add-contact",
            Self::ImportContactKey => "import-contact-key",
            Self::BackUp => "back-up",
            Self::Restore => "restore-backup",
            Self::PrintKey => "print-key",
            Self::TypeInKey => "type-in-key",
        }
    }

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
            Self::Encrypt | Self::Decrypt => Page::Encryption,
            Self::NewCertificate
            | Self::NewAuthority
            | Self::OrderCertificate
            | Self::InspectCertificate
            | Self::ImportCertificate => Page::Certificates,
            Self::OpenPkcs12 | Self::SmimeCreate | Self::SmimeOpen | Self::Timestamp => Page::Smime,
            Self::CheckServer => Page::Tls,
            Self::EncryptForAge
            | Self::DecryptAge
            | Self::ImportAgeKey
            | Self::SignMinisign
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

    /// Identifies the command in the settings file.
    pub fn id(self) -> String {
        match self {
            Self::Palette => "command-palette".to_owned(),
            Self::Help => "help".to_owned(),
            Self::NextPage => "next-section".to_owned(),
            Self::PreviousPage => "previous-section".to_owned(),
            Self::Open(page) => format!("open-{}", page.id()),
            Self::Start(intent) => intent.id().to_owned(),
        }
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

    const fn usual_shortcut(self) -> Option<Shortcut> {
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

    /// The shortcut in use: the one from the settings, or the usual one.
    pub fn shortcut(self, chosen: &BTreeMap<String, String>) -> Option<Shortcut> {
        match chosen.get(&self.id()) {
            Some(text) if text.is_empty() => None,
            // A mistake in the settings file must not take the shortcut away.
            Some(text) => Shortcut::parse(text).or_else(|| self.usual_shortcut()),
            None => self.usual_shortcut(),
        }
    }

    /// Changes the shortcut. Only what differs from the usual one is stored.
    pub fn set_shortcut(self, chosen: &mut BTreeMap<String, String>, shortcut: Option<Shortcut>) {
        if shortcut == self.usual_shortcut() {
            chosen.remove(&self.id());
        } else {
            let text = shortcut.map(|s| s.to_string()).unwrap_or_default();
            chosen.insert(self.id(), text);
        }
    }

    /// The command whose shortcut was just pressed. Removes the key press, so
    /// that nothing else reacts to it.
    pub fn pressed(input: &mut InputState, chosen: &BTreeMap<String, String>) -> Option<Self> {
        let has_key = |event: &Event| matches!(event, Event::Key { pressed: true, .. });
        if !input.events.iter().any(has_key) {
            return None;
        }
        Self::all().find(|command| {
            let shortcut = command.shortcut(chosen);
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
    /// Reads a text such as `Ctrl+Shift+N`.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts: Vec<&str> = text.split('+').map(str::trim).collect();
        let key = Key::from_name(parts.pop()?)?;
        let mut modifiers = Modifiers::NONE;
        for part in parts {
            match part.to_lowercase().as_str() {
                "ctrl" | "cmd" => modifiers.command = true,
                "alt" => modifiers.alt = true,
                "shift" => modifiers.shift = true,
                _ => return None,
            }
        }
        Self::new(modifiers, key)
    }

    /// Refuses keys that are needed to type or to move around.
    fn new(modifiers: Modifiers, key: Key) -> Option<Self> {
        let function = key.name().strip_prefix('F').is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|digit| digit.is_ascii_digit())
        });
        let modifiers = Modifiers {
            alt: modifiers.alt,
            shift: modifiers.shift,
            command: modifiers.command,
            ..Modifiers::NONE
        };
        let allowed = modifiers.command || modifiers.alt || function;
        (allowed && !is_modifier(key)).then_some(Self { modifiers, key })
    }

    /// The combination in a key press. `None` for one that cannot be used.
    pub fn from_event(event: &Event) -> Option<Self> {
        match event {
            Event::Key {
                key,
                pressed: true,
                modifiers,
                ..
            } => Self::new(*modifiers, *key),
            // The toolkit turns these combinations into events of their own.
            Event::Copy => Self::parse("Ctrl+C"),
            Event::Cut => Self::parse("Ctrl+X"),
            Event::Paste(_) => Self::parse("Ctrl+V"),
            _ => None,
        }
    }

    /// What the toolkit itself needs this combination for.
    fn reserved(self) -> Option<&'static str> {
        let editing = [Key::A, Key::C, Key::V, Key::X, Key::Y, Key::Z];
        let zoom = [Key::Plus, Key::Equals, Key::Minus, Key::Num0];
        let moves = [
            Key::ArrowLeft,
            Key::ArrowRight,
            Key::ArrowUp,
            Key::ArrowDown,
            Key::Home,
            Key::End,
            Key::Backspace,
            Key::Delete,
        ];
        let command = self.modifiers.command && !self.modifiers.alt;
        if command && editing.contains(&self.key) || moves.contains(&self.key) {
            Some("editing text")
        } else if command && zoom.contains(&self.key) {
            Some("the zoom")
        } else {
            None
        }
    }

    fn consume(self, input: &mut InputState) -> bool {
        let before = input.events.len();
        input
            .events
            .retain(|event| Self::from_event(event) != Some(self));
        input.events.len() != before
    }
}

/// Whether the key only changes the meaning of others.
pub const fn is_modifier(key: Key) -> bool {
    matches!(
        key,
        Key::ShiftLeft
            | Key::ShiftRight
            | Key::ControlLeft
            | Key::ControlRight
            | Key::AltLeft
            | Key::AltRight
            | Key::SuperLeft
            | Key::SuperRight
            | Key::CapsLock
            | Key::Fn
    )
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
        f.write_str(match self.key {
            // A plus sign separates the parts.
            Key::Plus => "Plus",
            key => key.name(),
        })
    }
}

/// What is wrong with the shortcut of a command.
pub fn conflict(command: Command, chosen: &BTreeMap<String, String>) -> Option<String> {
    let shortcut = command.shortcut(chosen)?;
    if let Some(purpose) = shortcut.reserved() {
        return Some(format!("{shortcut} is needed for {purpose}."));
    }
    let other = Command::all()
        .filter(|other| *other != command)
        .find(|other| other.shortcut(chosen) == Some(shortcut))?;
    Some(format!("{shortcut} is also used for: {}.", other.title()))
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
    fn identifiers_are_unique() {
        let mut seen = HashSet::new();
        for command in Command::all() {
            assert!(seen.insert(command.id()), "{command:?}");
        }
    }

    #[test]
    fn usual_shortcuts_do_not_conflict() {
        for command in Command::all() {
            assert_eq!(conflict(command, &BTreeMap::new()), None, "{command:?}");
        }
    }

    #[test]
    fn shortcuts_survive_being_written_down() {
        for text in ["Ctrl+K", "Ctrl+Alt+Shift+N", "F1", "Alt+Plus", "Ctrl+Comma"] {
            let shortcut = Shortcut::parse(text).unwrap();
            assert_eq!(Shortcut::parse(&shortcut.to_string()), Some(shortcut));
        }
    }

    #[test]
    fn keys_for_typing_cannot_be_shortcuts() {
        for text in [
            "K", "Shift+K", "Tab", "Enter", "Space", "Ctrl+", "Hyper+K", "",
        ] {
            assert_eq!(Shortcut::parse(text), None, "{text}");
        }
    }

    #[test]
    fn same_shortcut_twice_is_a_conflict() {
        let mut chosen = BTreeMap::new();
        let sign = Command::Start(Intent::Sign);
        sign.set_shortcut(&mut chosen, Shortcut::parse("Ctrl+K"));
        assert!(conflict(sign, &chosen).unwrap().contains("Search"));
        assert!(
            conflict(Command::Palette, &chosen)
                .unwrap()
                .contains("Sign")
        );
    }

    #[test]
    fn shortcut_for_copying_is_a_conflict() {
        let mut chosen = BTreeMap::new();
        Command::Help.set_shortcut(&mut chosen, Shortcut::parse("Ctrl+C"));
        assert!(
            conflict(Command::Help, &chosen)
                .unwrap()
                .contains("editing")
        );
    }

    #[test]
    fn shortcut_can_be_turned_off_and_restored() {
        let mut chosen = BTreeMap::new();
        Command::Help.set_shortcut(&mut chosen, None);
        assert_eq!(Command::Help.shortcut(&chosen), None);
        Command::Help.set_shortcut(&mut chosen, Shortcut::parse("F1"));
        assert!(chosen.is_empty());
    }

    #[test]
    fn unreadable_shortcut_falls_back_to_the_usual_one() {
        let chosen = BTreeMap::from([("help".to_owned(), "nonsense".to_owned())]);
        assert_eq!(Command::Help.shortcut(&chosen), Shortcut::parse("F1"));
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
