//! Settings by their names, for people who do not use the window.

use super::{Appearance, Settings, SettingsError, lock_file, read, rewrite, set};
use crate::algorithm::{CertAlgorithm, PgpProfile, SshAlgorithm};
use km_platform::paths::Paths;
use toml::{Table, Value};

/// What a setting can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    /// `true` or `false`.
    Choice,
    Number,
    Fraction,
    Numbers,
    List,
}

/// A setting with a name, such as `agent.forget_on_lock`.
#[derive(Debug, Clone, Copy)]
pub struct Setting {
    /// The section and the entry in the file.
    pub name: &'static str,
    /// What it does, as a sentence.
    pub description: &'static str,
    kind: Kind,
    values: fn() -> String,
}

/// A setting could not be shown or changed.
#[derive(Debug, thiserror::Error)]
pub enum NamedError {
    /// There is none with this name.
    #[error("there is no setting `{name}`; the settings are {}", names())]
    Unknown {
        /// What was asked for.
        name: String,
    },
    /// The value does not fit.
    #[error("`{value}` is not possible for {name}; it can be {expected}")]
    Value {
        /// The setting.
        name: &'static str,
        /// What was given.
        value: String,
        /// What can be given.
        expected: String,
    },
    /// The settings could not be read or written.
    #[error(transparent)]
    Settings(#[from] SettingsError),
}

fn names() -> String {
    Setting::ALL.map(|setting| setting.name).join(", ")
}

/// Joins words as in a sentence.
fn one_of(words: &[&str]) -> String {
    match words {
        [first @ .., last] if !first.is_empty() => format!("{} or {last}", first.join(", ")),
        _ => words.concat(),
    }
}

fn algorithms(ids: impl Iterator<Item = &'static str>, auto: bool) -> String {
    let auto = auto.then_some("auto");
    one_of(&auto.into_iter().chain(ids).collect::<Vec<_>>())
}

fn true_or_false() -> String {
    "true or false".to_owned()
}

impl Setting {
    /// All settings, in the order of the file. Themes are not among them, since the
    /// user gives them names.
    pub const ALL: [Self; 24] = [
        Self {
            name: "terminal",
            description: "Terminal for SSH sessions. Without it, the program looks for one.",
            kind: Kind::Text,
            values: || "a command".to_owned(),
        },
        Self {
            name: "appearance.theme",
            description: "Light or dark window, or as the desktop has it.",
            kind: Kind::Text,
            values: || "system, light or dark".to_owned(),
        },
        Self {
            name: "appearance.accent",
            description: "Colour of buttons and selected entries: red, green and blue.",
            kind: Kind::Numbers,
            values: || "three numbers from 0 to 255".to_owned(),
        },
        Self {
            name: "appearance.icon",
            description: "Colours of the application icon.",
            kind: Kind::Text,
            values: || "blue, pink, green, amber, violet, light or gray".to_owned(),
        },
        Self {
            name: "appearance.density",
            description: "How much space the window leaves between things.",
            kind: Kind::Text,
            values: || "comfortable or compact".to_owned(),
        },
        Self {
            name: "appearance.corner_radius",
            description: "How round cards and buttons are.",
            kind: Kind::Number,
            values: || format!("a number from 0 to {}", Appearance::MAX_CORNER_RADIUS),
        },
        Self {
            name: "appearance.font_size",
            description: "Size of normal text in the window.",
            kind: Kind::Fraction,
            values: || {
                let sizes = Appearance::FONT_SIZES;
                format!("a number from {} to {}", sizes.start(), sizes.end())
            },
        },
        Self {
            name: "defaults.ssh",
            description: "Kind of new SSH keys. `auto` takes the best one that your programs know.",
            kind: Kind::Text,
            values: || algorithms(SshAlgorithm::ALL.iter().map(|a| a.id()), true),
        },
        Self {
            name: "defaults.pgp",
            description: "Kind of new OpenPGP keys. `auto` takes the best one that your programs \
                          know.",
            kind: Kind::Text,
            values: || algorithms(PgpProfile::ALL.iter().map(|a| a.id()), true),
        },
        Self {
            name: "defaults.certificate",
            description: "Kind of the keys of new certificates.",
            kind: Kind::Text,
            values: || algorithms(CertAlgorithm::ALL.iter().map(|a| a.id()), false),
        },
        Self {
            name: "activity.enabled",
            description: "Whether the program notes what you did and what it started.",
            kind: Kind::Choice,
            values: true_or_false,
        },
        Self {
            name: "activity.hidden",
            description: "Types of entries that the window leaves out of the activity log: \
                          user-action, command or discovery.",
            kind: Kind::List,
            values: || "a list of types".to_owned(),
        },
        Self {
            name: "agent.forget_after_minutes",
            description: "Minutes after which the agent forgets a key. With 0, it keeps keys until \
                          it stops.",
            kind: Kind::Number,
            values: || format!("a number from 0 to {}", super::Agent::MAX_MINUTES),
        },
        Self {
            name: "agent.forget_on_lock",
            description: "Whether the agent forgets all keys when the screen is locked or the \
                          computer sleeps.",
            kind: Kind::Choice,
            values: true_or_false,
        },
        Self {
            name: "agent.keep_openpgp",
            description: "Whether the agent keeps an OpenPGP key after you typed its password.",
            kind: Kind::Choice,
            values: true_or_false,
        },
        Self {
            name: "agent.offer_keys",
            description: "Whether the agent offers all your keys from the start, and asks for the \
                          password at the first use.",
            kind: Kind::Choice,
            values: true_or_false,
        },
        Self {
            name: "agent.gnupg",
            description: "Whether the agent stands in for the one of GnuPG. `keymanager agent \
                          gnupg setup` also prepares GnuPG for it.",
            kind: Kind::Choice,
            values: true_or_false,
        },
        Self {
            name: "agent.join",
            description: "Sockets of other SSH agents whose keys the agent offers too. \
                          `keymanager agent join` also tells a running agent.",
            kind: Kind::List,
            values: || "a list of files".to_owned(),
        },
        Self {
            name: "certificates.trust_system",
            description: "Whether the authorities that this system trusts can vouch for \
                          certificates.",
            kind: Kind::Choice,
            values: true_or_false,
        },
        Self {
            name: "sidebar.order",
            description: "Sections of the window that come first, by their identifiers.",
            kind: Kind::List,
            values: || "a list of identifiers".to_owned(),
        },
        Self {
            name: "sidebar.hidden",
            description: "Sections that the window does not show, by their identifiers.",
            kind: Kind::List,
            values: || "a list of identifiers".to_owned(),
        },
        Self {
            name: "sidebar.collapsed",
            description: "Groups of sections that the window shows folded, by their identifiers.",
            kind: Kind::List,
            values: || "a list of identifiers".to_owned(),
        },
        Self {
            name: "dashboard.hidden",
            description: "Cards that the first page does not show, by their identifiers.",
            kind: Kind::List,
            values: || "a list of identifiers".to_owned(),
        },
        Self {
            name: "lists.view",
            description: "How the window shows lists.",
            kind: Kind::Text,
            values: || "list or grid".to_owned(),
        },
    ];

    /// Finds a setting.
    ///
    /// # Errors
    /// Fails when there is none with this name, and names all there are.
    pub fn find(name: &str) -> Result<Self, NamedError> {
        let found = Self::ALL.into_iter().find(|setting| setting.name == name);
        found.ok_or_else(|| NamedError::Unknown {
            name: name.to_owned(),
        })
    }

    /// What it can be, in words.
    #[must_use]
    pub fn values(&self) -> String {
        (self.values)()
    }

    /// The section, if it is in one, and the name of the entry.
    fn place(&self) -> (Option<&'static str>, &'static str) {
        match self.name.split_once('.') {
            Some((section, entry)) => (Some(section), entry),
            None => (None, self.name),
        }
    }

    fn get_in<'a>(&self, table: &'a Table) -> Option<&'a Value> {
        match self.place() {
            (Some(section), entry) => table.get(section)?.get(entry),
            (None, entry) => table.get(entry),
        }
    }

    fn set_in(&self, table: &mut Table, value: Option<Value>) {
        let (section, entry) = self.place();
        let Some(section) = section else {
            return set(table, entry, value);
        };
        let mut inner = match table.remove(section) {
            Some(Value::Table(inner)) => inner,
            _ => Table::new(),
        };
        set(&mut inner, entry, value);
        if !inner.is_empty() {
            table.insert(section.to_owned(), Value::Table(inner));
        }
    }

    /// The value, or `None` if there is nothing.
    ///
    /// # Errors
    /// Fails when the settings cannot be expressed as TOML.
    pub fn get(&self, settings: &Settings) -> Result<Option<Value>, SettingsError> {
        let table = Table::try_from(settings)?;
        // Empty lists are left out of the file.
        let nothing = (self.kind == Kind::List).then(|| Value::Array(Vec::new()));
        Ok(self.get_in(&table).cloned().or(nothing))
    }

    /// Whether the file of the user has it, and not only the defaults.
    ///
    /// # Errors
    /// Fails when the file is unreadable or invalid.
    pub fn is_own(&self, paths: &Paths) -> Result<bool, SettingsError> {
        Ok(self.get_in(&read(&paths.settings_file())?.1).is_some())
    }

    /// Reads what the user typed.
    fn parse(&self, words: &[String]) -> Option<Value> {
        let numbers = || {
            let numbers = words
                .iter()
                .map(|word| Some(Value::Integer(word.parse().ok()?)));
            numbers.collect::<Option<Vec<_>>>().map(Value::Array)
        };
        match (self.kind, words) {
            (Kind::List, words) => {
                let words = words.iter().cloned().map(Value::String);
                Some(Value::Array(words.collect()))
            }
            (Kind::Numbers, _) => numbers(),
            (Kind::Text, [word]) => Some(Value::String(word.clone())),
            (Kind::Choice, [word]) => word.parse().ok().map(Value::Boolean),
            (Kind::Number, [word]) => word.parse().ok().map(Value::Integer),
            (Kind::Fraction, [word]) => word.parse().ok().map(Value::Float),
            _ => None,
        }
    }

    /// The settings with another value for this one, if it fits.
    fn put(&self, settings: &Settings, words: &[String]) -> Option<Settings> {
        let mut table = Table::try_from(settings).ok()?;
        self.set_in(&mut table, Some(self.parse(words)?));
        let mut changed: Settings = table.try_into().ok()?;
        let typed = changed.clone();
        // The same limits as for a file, which are not silent here.
        changed.appearance.clamp();
        let too_long = changed.agent.forget_after_minutes > super::Agent::MAX_MINUTES;
        if changed != typed || too_long {
            return None;
        }
        // An empty command stands for none.
        changed.terminal.take_if(|command| command.is_empty());
        Some(changed)
    }

    /// Changes it in the file of the user, and returns the settings in use then.
    /// Everything else in the file stays.
    ///
    /// # Errors
    /// Fails when the value does not fit, or the file is unreadable, invalid, or
    /// cannot be written. The file stays as it was then.
    pub fn change(&self, paths: &Paths, words: &[String]) -> Result<Settings, NamedError> {
        let current = Settings::load(paths)?;
        if self.put(&current, words).is_none() {
            return Err(NamedError::Value {
                name: self.name,
                value: words.join(" "),
                expected: self.values(),
            });
        }
        Ok(Settings::update(paths, |settings| {
            if let Some(changed) = self.put(settings, words) {
                *settings = changed;
            }
        })?)
    }

    /// Removes it from the file of the user, so that the default counts again.
    /// Returns the settings in use then.
    ///
    /// # Errors
    /// Fails when the file is unreadable, invalid, or cannot be written. It stays as
    /// it was then.
    pub fn unset(&self, paths: &Paths) -> Result<Settings, NamedError> {
        if self.is_own(paths)? {
            let _lock = lock_file(paths)?;
            rewrite(paths, |file| self.set_in(file, None))?;
        }
        Ok(Settings::load(paths)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    fn prepare(folder: &Path, own: &str) -> Paths {
        let paths = Paths::below(folder);
        let file = paths.settings_file();
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, own).unwrap();
        paths
    }

    fn text(paths: &Paths) -> String {
        std::fs::read_to_string(paths.settings_file()).unwrap()
    }

    /// A new setting must not be forgotten here.
    #[test]
    fn every_setting_has_a_name() {
        let mut settings = Settings {
            terminal: Some("kitty".to_owned()),
            ..Settings::default()
        };
        settings.agent.join.push("/run/a".into());
        settings.sidebar.order.push("a".to_owned());
        settings.sidebar.hidden.insert("a".to_owned());
        settings.sidebar.collapsed.insert("a".to_owned());
        settings.dashboard.hidden.insert("a".to_owned());
        let mut found = Vec::new();
        for (section, value) in Table::try_from(&settings).unwrap() {
            match value {
                Value::Table(entries) => {
                    found.extend(entries.keys().map(|entry| format!("{section}.{entry}")));
                }
                _ => found.push(section),
            }
        }
        let mut known = Setting::ALL.map(|setting| setting.name);
        known.sort_unstable();
        found.sort_unstable();
        assert_eq!(found, known);
    }

    #[test]
    fn every_setting_can_be_changed_and_taken_back() {
        let folder = tempfile::tempdir().unwrap();
        let own = "# Mine\n[agent]\nnovelty = \"x\" # later\n";
        let paths = prepare(folder.path(), own);
        for setting in Setting::ALL {
            let value = match (setting.name, setting.kind) {
                ("terminal", _) => "kitty".to_owned(),
                ("appearance.theme", _) => "dark".to_owned(),
                ("appearance.density", _) => "compact".to_owned(),
                ("appearance.icon", _) => "pink".to_owned(),
                ("lists.view", _) => "grid".to_owned(),
                ("defaults.ssh", _) => "ed25519".to_owned(),
                ("defaults.pgp", _) => "gnupg-compatible".to_owned(),
                ("defaults.certificate", _) => "ecdsa-p384".to_owned(),
                (_, Kind::Text) => panic!("no example for {}", setting.name),
                (_, Kind::Choice) => {
                    let usual = setting.get(&Settings::default()).unwrap().unwrap();
                    (!usual.as_bool().unwrap()).to_string()
                }
                (_, Kind::Number) => "3".to_owned(),
                (_, Kind::Fraction) => "12.5".to_owned(),
                (_, Kind::Numbers) => "1 2 3".to_owned(),
                (_, Kind::List) => "/run/a /run/b".to_owned(),
            };
            let changed = setting.change(&paths, &words(&value)).unwrap();
            assert_eq!(changed, Settings::load(&paths).unwrap());
            assert_ne!(changed, Settings::default(), "{}", setting.name);
            assert!(setting.is_own(&paths).unwrap(), "{}", setting.name);
            assert_eq!(setting.unset(&paths).unwrap(), Settings::default());
            assert_eq!(text(&paths).trim(), own.trim(), "{}", setting.name);
        }
    }

    #[test]
    fn wrong_values_are_refused() {
        let folder = tempfile::tempdir().unwrap();
        let paths = prepare(folder.path(), "terminal = \"foot\"\n");
        for (name, value) in [
            ("appearance.theme", "pale"),
            ("appearance.font_size", "9"),
            ("appearance.font_size", "NaN"),
            ("appearance.corner_radius", "21"),
            ("appearance.corner_radius", "-1"),
            ("appearance.accent", "1 2"),
            ("appearance.accent", "1 2 256"),
            ("defaults.ssh", "dsa"),
            ("agent.forget_on_lock", "yes"),
            ("agent.forget_after_minutes", "525601"),
            ("agent.forget_after_minutes", ""),
            ("terminal", "two words"),
        ] {
            let setting = Setting::find(name).unwrap();
            let error = setting.change(&paths, &words(value)).unwrap_err();
            assert!(error.to_string().contains(&setting.values()), "{error}");
        }
        assert_eq!(text(&paths), "terminal = \"foot\"\n");
        let unknown = Setting::find("agent.forget").unwrap_err().to_string();
        assert!(unknown.contains("agent.forget_on_lock"), "{unknown}");
    }

    #[test]
    fn numbers_stay_as_they_were_typed() {
        let folder = tempfile::tempdir().unwrap();
        let paths = prepare(folder.path(), "");
        let setting = Setting::find("appearance.font_size").unwrap();
        let settings = setting.change(&paths, &words("14.3")).unwrap();
        let value = setting.get(&settings).unwrap().unwrap();
        assert_eq!(value.to_string(), "14.3");
        assert!(text(&paths).contains("font_size = 14.3\n"));
    }

    /// Also if the file says the same as the defaults now.
    #[test]
    fn unset_entry_follows_the_defaults() {
        let folder = tempfile::tempdir().unwrap();
        let paths = prepare(folder.path(), "[agent]\nforget_on_lock = true\n");
        let setting = Setting::find("agent.forget_on_lock").unwrap();
        setting.unset(&paths).unwrap();
        assert!(!text(&paths).contains("forget_on_lock"));
    }

    #[test]
    fn file_that_cannot_be_read_stays() {
        let folder = tempfile::tempdir().unwrap();
        let own = "[agent]\ngnupg = true\n[defaults]\nssh = \"from-the-future\"\n";
        let paths = prepare(folder.path(), own);
        let setting = Setting::find("agent.gnupg").unwrap();
        setting.change(&paths, &words("false")).unwrap_err();
        setting.unset(&paths).unwrap_err();
        assert_eq!(text(&paths), own);
    }
}
