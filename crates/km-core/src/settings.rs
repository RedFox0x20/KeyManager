//! User settings, stored as a TOML file that is safe to edit by hand.

use crate::algorithm::{CertAlgorithm, PgpProfile, SshAlgorithm};
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use km_platform::paths::Paths;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use toml::{Table, Value};

/// Settings could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    /// The file exists but cannot be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// The settings file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The file is not valid.
    #[error("{path} is not a valid settings file: {source}")]
    Parse {
        /// The settings file.
        path: PathBuf,
        /// The underlying error.
        source: Box<toml::de::Error>,
    },
    /// The files are valid, but not together.
    #[error("the settings files contradict each other: {0}")]
    Combine(#[source] toml::de::Error),
    /// The file does not hold a theme.
    #[error("{path} is not a theme: {source}")]
    ParseTheme {
        /// The theme file.
        path: PathBuf,
        /// The underlying error.
        source: Box<toml::de::Error>,
    },
    /// The name of a theme is empty, too long or unreadable.
    #[error("the theme has no usable name")]
    ThemeName,
    /// The settings cannot be expressed as TOML.
    #[error("cannot encode the settings: {0}")]
    Encode(#[from] toml::ser::Error),
    /// The file cannot be written.
    #[error(transparent)]
    Write(#[from] WriteError),
}

/// Light or dark appearance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemeMode {
    /// Follow the desktop.
    #[default]
    System,
    /// Always light.
    Light,
    /// Always dark.
    Dark,
}

/// How much space the interface leaves between elements.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Density {
    /// Room to breathe.
    #[default]
    Comfortable,
    /// More on screen at once.
    Compact,
}

/// Appearance of the GUI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Appearance {
    /// Light or dark.
    pub theme: ThemeMode,
    /// Accent colour as red, green and blue.
    pub accent: [u8; 3],
    /// Spacing.
    pub density: Density,
    /// Corner radius of cards and buttons, in points.
    pub corner_radius: u8,
    /// Size of normal text, in points.
    pub font_size: f32,
}

impl Default for Appearance {
    fn default() -> Self {
        Self {
            theme: ThemeMode::default(),
            accent: [94, 129, 244],
            density: Density::default(),
            corner_radius: 8,
            font_size: 14.0,
        }
    }
}

impl Appearance {
    /// Smallest and largest usable text size.
    pub const FONT_SIZES: std::ops::RangeInclusive<f32> = 10.0..=24.0;
    /// Largest corner radius.
    pub const MAX_CORNER_RADIUS: u8 = 20;

    /// Moves values from a hand-edited file into the range the GUI can show.
    fn clamp(&mut self) {
        self.corner_radius = self.corner_radius.min(Self::MAX_CORNER_RADIUS);
        self.font_size = if self.font_size.is_finite() {
            self.font_size
                .clamp(*Self::FONT_SIZES.start(), *Self::FONT_SIZES.end())
        } else {
            Self::default().font_size
        };
    }
}

/// Algorithms used when none is chosen explicitly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Defaults {
    /// For new SSH keys.
    pub ssh: SshAlgorithm,
    /// For new OpenPGP keys.
    pub pgp: PgpProfile,
    /// For new certificate keys.
    pub certificate: CertAlgorithm,
}

/// The record of what the application did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActivityLog {
    /// Whether new entries are added.
    pub enabled: bool,
}

impl Default for ActivityLog {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// Our own agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
// Every combination of these choices is valid, so an enum could rule out no
// mistake. It would only change the format of the user's settings file.
#[expect(clippy::struct_excessive_bools, reason = "independent settings")]
pub struct Agent {
    /// Minutes after which it forgets a key that was added without a time of
    /// its own. Zero means that it keeps the key until it stops.
    pub forget_after_minutes: u64,
    /// Whether it forgets all keys when the screen is locked or the computer
    /// goes to sleep.
    pub forget_on_lock: bool,
    /// Whether it keeps an OpenPGP key after the user typed the passphrase to
    /// sign in git.
    pub keep_openpgp: bool,
    /// Whether it offers all keys of the user from the start, and asks for the
    /// passphrase at the first use.
    pub offer_keys: bool,
    /// Whether it stands in for the agent of `GnuPG`. It then offers all OpenPGP
    /// keys, since `gpg` cannot add them.
    pub gnupg: bool,
    /// Sockets of other SSH agents whose keys it offers as well.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub join: Vec<PathBuf>,
}

impl Default for Agent {
    fn default() -> Self {
        Self {
            forget_after_minutes: 4 * 60,
            forget_on_lock: true,
            keep_openpgp: true,
            offer_keys: false,
            gnupg: false,
            join: Vec::new(),
        }
    }
}

impl Agent {
    /// The longest time for a key, which is a year.
    pub const MAX_MINUTES: u64 = 525_600;

    /// How long it keeps a key that was added without a time of its own, or
    /// `None` for as long as it runs.
    #[must_use]
    pub fn lifetime(&self) -> Option<Duration> {
        let minutes = self.forget_after_minutes.min(Self::MAX_MINUTES);
        (minutes > 0).then(|| Duration::from_secs(minutes * 60))
    }

    /// Adds an agent. Returns whether it is new.
    pub fn add(&mut self, socket: &Path) -> bool {
        let new = !self.join.iter().any(|known| known == socket);
        if new {
            self.join.push(socket.to_owned());
        }
        new
    }
}

/// Sections that the user moved or hid, by their identifiers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sidebar {
    /// Preferred order. Sections that are not listed keep their usual place.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub order: Vec<String>,
    /// Sections that are not shown.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub hidden: BTreeSet<String>,
}

/// Cards on the first page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Dashboard {
    /// Cards that are not shown, by their identifiers.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub hidden: BTreeSet<String>,
}

/// An appearance with a name, as it is exchanged in a file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NamedTheme {
    /// What the user calls it.
    pub name: String,
    /// The appearance.
    pub appearance: Appearance,
}

impl NamedTheme {
    /// Longest name of a theme, in characters.
    const LONGEST_NAME: usize = 60;

    /// Whether a theme can have this name.
    #[must_use]
    pub fn is_valid_name(name: &str) -> bool {
        !name.trim().is_empty()
            && name.chars().count() <= Self::LONGEST_NAME
            && !name.chars().any(char::is_control)
    }

    /// Reads a theme file.
    ///
    /// # Errors
    /// Fails when the file is unreadable or not a theme.
    pub fn load(path: &Path) -> Result<Self, SettingsError> {
        let text = std::fs::read_to_string(path).map_err(|source| SettingsError::Read {
            path: path.to_owned(),
            source,
        })?;
        let mut theme: Self =
            toml::from_str(&text).map_err(|source| SettingsError::ParseTheme {
                path: path.to_owned(),
                source: Box::new(source),
            })?;
        if !Self::is_valid_name(&theme.name) {
            return Err(SettingsError::ThemeName);
        }
        theme.name = theme.name.trim().to_owned();
        theme.appearance.clamp();
        Ok(theme)
    }

    /// Writes a theme file. A file that exists already is kept.
    ///
    /// # Errors
    /// Fails when the file exists or cannot be written.
    pub fn save(&self, path: &Path) -> Result<(), SettingsError> {
        let text = toml::to_string_pretty(self)?;
        write_private(path, text.as_bytes(), Existing::Keep)?;
        Ok(())
    }
}

/// All user settings.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Terminal command for SSH sessions, or `None` to find one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal: Option<String>,
    /// Appearance of the GUI.
    pub appearance: Appearance,
    /// Default algorithms.
    pub defaults: Defaults,
    /// The record of what the application did.
    pub activity: ActivityLog,
    /// Our own agent.
    pub agent: Agent,
    /// Order and visibility of the sections.
    pub sidebar: Sidebar,
    /// Cards on the first page.
    pub dashboard: Dashboard,
    /// Keyboard shortcuts that differ from the usual ones, such as `Ctrl+K`.
    /// An empty text turns a shortcut off.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub shortcuts: BTreeMap<String, String>,
    /// Appearances that the user saved, by their names.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub themes: BTreeMap<String, Appearance>,
}

impl Settings {
    /// Reads the settings of the user. Values that are missing there come from
    /// [`Self::usual`].
    ///
    /// # Errors
    /// Fails when a file exists but is unreadable or invalid, so that a typing
    /// mistake is never silently replaced with defaults.
    pub fn load(paths: &Paths) -> Result<Self, SettingsError> {
        let mut files = paths.default_settings_files();
        files.push(paths.settings_file());
        Self::layered(&files)
    }

    /// The settings of a user who has not changed any: the built-in ones, and
    /// what the system configuration provides instead.
    ///
    /// # Errors
    /// Fails when a file exists but is unreadable or invalid.
    pub fn usual(paths: &Paths) -> Result<Self, SettingsError> {
        Self::layered(&paths.default_settings_files())
    }

    /// Combines files, of which later ones take precedence.
    fn layered(files: &[PathBuf]) -> Result<Self, SettingsError> {
        let mut combined = Table::new();
        for path in files {
            let text = match std::fs::read_to_string(path) {
                Ok(text) => text,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(SettingsError::Read {
                        path: path.clone(),
                        source,
                    });
                }
            };
            let invalid = |source| SettingsError::Parse {
                path: path.clone(),
                source: Box::new(source),
            };
            // Checked one by one, so that the error names the file and line.
            toml::from_str::<Self>(&text).map_err(invalid)?;
            overlay(&mut combined, toml::from_str(&text).map_err(invalid)?);
        }
        let mut settings: Self = combined.try_into().map_err(SettingsError::Combine)?;
        settings.appearance.clamp();
        settings.themes.values_mut().for_each(Appearance::clamp);
        // An empty command takes back one from the files with defaults.
        settings.terminal.take_if(|command| command.is_empty());
        Ok(settings)
    }

    /// The settings as the text of a settings file.
    ///
    /// # Errors
    /// Fails when a value cannot be expressed as TOML.
    pub fn to_toml(&self) -> Result<String, SettingsError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Writes what differs from [`Self::usual`], creating the directory if
    /// needed. Everything else follows later changes of the defaults.
    ///
    /// # Errors
    /// Fails when the file cannot be written, or the defaults cannot be read.
    pub fn save(&self, paths: &Paths) -> Result<(), SettingsError> {
        let usual = Table::try_from(Self::usual(paths)?)?;
        let changes = changes(Table::try_from(self)?, &usual);
        let text = toml::to_string_pretty(&changes)?;
        let path = paths.settings_file();
        if let Some(parent) = path.parent() {
            create_private_dir(parent).map_err(|source| WriteError::Io {
                path: parent.to_owned(),
                source,
            })?;
        }
        write_private(&path, text.as_bytes(), Existing::Replace)?;
        Ok(())
    }
}

/// Sections whose names the user chooses. They count as one value, or an entry
/// from the defaults could never be removed.
const WHOLE: [&str; 2] = ["shortcuts", "themes"];

/// Replaces values in `settings` with those that `file` contains.
fn overlay(settings: &mut Table, file: Table) {
    for (name, value) in file {
        match (settings.get_mut(&name), value) {
            (Some(Value::Table(section)), Value::Table(values))
                if !WHOLE.contains(&name.as_str()) =>
            {
                section.extend(values);
            }
            (_, value) => {
                settings.insert(name, value);
            }
        }
    }
}

/// The opposite of [`overlay`]: what a file must contain to turn `usual` into
/// `settings`.
fn changes(settings: Table, usual: &Table) -> Table {
    // Empty values are not written, unless they replace one of the defaults.
    let emptied: Vec<_> = usual
        .iter()
        .filter(|(name, _)| !settings.contains_key(*name))
        .filter_map(|(name, value)| {
            let empty = match value {
                Value::String(_) => Value::String(String::new()),
                Value::Array(_) => Value::Array(Vec::new()),
                Value::Table(_) => Value::Table(Table::new()),
                _ => return None,
            };
            Some((name.clone(), empty))
        })
        .collect();
    settings
        .into_iter()
        .filter_map(|(name, value)| match (usual.get(&name), value) {
            (Some(before), value) if *before == value => None,
            (Some(Value::Table(before)), Value::Table(section))
                if !WHOLE.contains(&name.as_str()) =>
            {
                Some((name, Value::Table(changes(section, before))))
            }
            (_, value) => Some((name, value)),
        })
        .chain(emptied)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_text(text: &str) -> Result<Settings, SettingsError> {
        let dir = tempfile::tempdir().unwrap();
        Settings::load(&prepare(&dir, "", text))
    }

    /// Writes a file with defaults and one with the choices of the user.
    fn prepare(dir: &tempfile::TempDir, defaults: &str, own: &str) -> Paths {
        let paths = Paths::below(dir.path());
        let file = paths.settings_file();
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&paths.default_settings_files()[0], defaults).unwrap();
        std::fs::write(&file, own).unwrap();
        paths
    }

    #[test]
    fn load_returns_defaults_when_the_file_is_missing() {
        let settings = Settings::load(&Paths::below(Path::new("/nonexistent"))).unwrap();
        assert_eq!(settings, Settings::default());
    }

    #[test]
    fn load_fills_in_missing_values() {
        let settings = load_text("[defaults]\nssh = \"ed25519\"\n").unwrap();
        assert_eq!(settings.defaults.ssh, SshAlgorithm::Ed25519);
        assert_eq!(settings.appearance, Appearance::default());
    }

    #[test]
    fn agent_forgets_keys_unless_told_otherwise() {
        let old = load_text("[agent]\njoin = [\"/run/other\"]\n").unwrap();
        assert_eq!(old.agent.lifetime(), Some(Duration::from_hours(4)));
        assert!(old.agent.forget_on_lock);
        let never = load_text("[agent]\nforget_after_minutes = 0\n").unwrap();
        assert_eq!(never.agent.lifetime(), None);
        let long = format!("[agent]\nforget_after_minutes = {}\n", i64::MAX);
        assert!(load_text(&long).unwrap().agent.lifetime().is_some());
    }

    #[test]
    fn load_reports_an_invalid_file() {
        let error = load_text("[defaults]\nssh = \"nonsense\"\n").unwrap_err();
        assert!(matches!(error, SettingsError::Parse { .. }), "{error}");
    }

    #[test]
    fn load_limits_extreme_font_sizes() {
        let settings = load_text("[appearance]\nfont_size = 9000.0\n").unwrap();
        assert_eq!(settings.appearance.font_size, *Appearance::FONT_SIZES.end());
    }

    #[test]
    fn saved_settings_load_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let mut settings = Settings::default();
        settings.defaults.pgp = PgpProfile::GnupgCompatible;
        settings.appearance.accent = [1, 2, 3];
        settings.save(&paths).unwrap();
        assert_eq!(Settings::load(&paths).unwrap(), settings);
    }

    #[test]
    fn settings_of_the_first_version_still_load() {
        let text = "terminal = \"kitty\"\n[appearance]\ntheme = \"dark\"\naccent = [1, 2, 3]\n\
                    density = \"compact\"\ncorner_radius = 4\nfont_size = 16.0\n[defaults]\n\
                    ssh = \"ed25519\"\npgp = \"gnupg-compatible\"\n";
        let settings = load_text(text).unwrap();
        assert_eq!(settings.appearance.corner_radius, 4);
        assert_eq!(settings.sidebar, Sidebar::default());
    }

    #[test]
    fn customised_settings_load_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let mut settings = Settings {
            terminal: Some("kitty".to_owned()),
            ..Settings::default()
        };
        settings.sidebar.order.push("hosts".to_owned());
        settings.sidebar.hidden.insert("backup".to_owned());
        settings.dashboard.hidden.insert("system".to_owned());
        settings.shortcuts.insert("help".into(), String::new());
        assert!(settings.agent.add(Path::new("/run/other agent")));
        assert!(!settings.agent.add(Path::new("/run/other agent")));
        settings
            .themes
            .insert("My \"sea\"".into(), Appearance::default());
        settings.save(&paths).unwrap();
        assert_eq!(Settings::load(&paths).unwrap(), settings);
    }

    #[test]
    fn choices_of_the_user_replace_provided_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let defaults = "terminal = \"foot\"\n[defaults]\nssh = \"ed25519\"\n\
                        [agent]\nforget_after_minutes = 5\nforget_on_lock = false\n";
        let own = "[agent]\nforget_after_minutes = 60\n";
        let settings = Settings::load(&prepare(&dir, defaults, own)).unwrap();
        assert_eq!(settings.terminal.as_deref(), Some("foot"));
        assert_eq!(settings.defaults.ssh, SshAlgorithm::Ed25519);
        assert_eq!(settings.agent.forget_after_minutes, 60);
        assert!(!settings.agent.forget_on_lock);
    }

    #[test]
    fn only_changes_are_saved() {
        let dir = tempfile::tempdir().unwrap();
        let paths = prepare(&dir, "[appearance]\nfont_size = 15.1\n", "");
        let mut settings = Settings::load(&paths).unwrap();
        settings.agent.forget_on_lock = false;
        settings.save(&paths).unwrap();
        let text = std::fs::read_to_string(paths.settings_file()).unwrap();
        assert_eq!(text, "[agent]\nforget_on_lock = false\n");
        // What the user left alone follows the new defaults.
        let paths = prepare(&dir, "[appearance]\nfont_size = 18.0\n", &text);
        let settings = Settings::load(&paths).unwrap();
        assert!((settings.appearance.font_size - 18.0).abs() < f32::EPSILON);
    }

    #[test]
    fn provided_defaults_can_be_removed() {
        let dir = tempfile::tempdir().unwrap();
        let defaults = "terminal = \"foot\"\n[agent]\njoin = [\"/run/a\"]\n\
                        [sidebar]\nhidden = [\"backup\"]\n[shortcuts]\nhelp = \"\"\n\
                        sign = \"Ctrl+S\"\n[themes.Sea]\ntheme = \"dark\"\n\
                        [themes.Sun]\ntheme = \"light\"\n";
        let paths = prepare(&dir, defaults, "");
        let mut one_less = Settings::load(&paths).unwrap();
        one_less.shortcuts.remove("help").unwrap();
        one_less.themes.remove("Sea").unwrap();
        for settings in [one_less, Settings::default()] {
            settings.save(&paths).unwrap();
            assert_eq!(Settings::load(&paths).unwrap(), settings);
        }
    }

    #[test]
    fn mistake_in_the_defaults_names_their_file() {
        let dir = tempfile::tempdir().unwrap();
        let paths = prepare(&dir, "[defaults]\nssh = \"nonsense\"\n", "");
        let error = Settings::load(&paths).unwrap_err().to_string();
        assert!(error.contains("defaults.toml"), "{error}");
    }

    #[test]
    fn theme_files_are_exchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sea.toml");
        let theme = NamedTheme {
            name: "Sea".to_owned(),
            appearance: Appearance {
                accent: [0, 120, 140],
                ..Appearance::default()
            },
        };
        theme.save(&path).unwrap();
        assert_eq!(NamedTheme::load(&path).unwrap(), theme);
        assert!(theme.save(&path).is_err(), "a file was overwritten");
    }

    #[test]
    fn theme_files_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("theme.toml");
        let load = |text: &str| {
            std::fs::write(&path, text).unwrap();
            NamedTheme::load(&path)
        };
        assert!(load("[appearance]\nfont_size = 12.0\n").is_err());
        assert!(load("name = \" \"\n[appearance]\n").is_err());
        assert!(load("name = \"a\\nb\"\n[appearance]\n").is_err());
        let extreme = load("name = \"Big\"\n[appearance]\nfont_size = 900.0\n").unwrap();
        assert_eq!(extreme.appearance.font_size, *Appearance::FONT_SIZES.end());
    }
}
