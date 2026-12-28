//! User settings, stored as a TOML file that is safe to edit by hand.

use crate::algorithm::{CertAlgorithm, PgpProfile, SshAlgorithm};
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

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
    /// Reads the settings. A missing file means default settings.
    ///
    /// # Errors
    /// Fails when the file exists but is unreadable or invalid, so that a
    /// typing mistake is never silently replaced with defaults.
    pub fn load(path: &Path) -> Result<Self, SettingsError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(SettingsError::Read {
                    path: path.to_owned(),
                    source,
                });
            }
        };
        let mut settings: Self = toml::from_str(&text).map_err(|e| SettingsError::Parse {
            path: path.to_owned(),
            source: Box::new(e),
        })?;
        settings.appearance.clamp();
        settings.themes.values_mut().for_each(Appearance::clamp);
        Ok(settings)
    }

    /// The settings as the text of a settings file.
    ///
    /// # Errors
    /// Fails when a value cannot be expressed as TOML.
    pub fn to_toml(&self) -> Result<String, SettingsError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Writes the settings, creating the directory if needed.
    ///
    /// # Errors
    /// Fails when the file cannot be written.
    pub fn save(&self, path: &Path) -> Result<(), SettingsError> {
        let text = self.to_toml()?;
        if let Some(parent) = path.parent() {
            create_private_dir(parent).map_err(|source| WriteError::Io {
                path: parent.to_owned(),
                source,
            })?;
        }
        write_private(path, text.as_bytes(), Existing::Replace)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_text(text: &str) -> Result<Settings, SettingsError> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        std::fs::write(&path, text).unwrap();
        Settings::load(&path)
    }

    #[test]
    fn load_returns_defaults_when_the_file_is_missing() {
        let settings = Settings::load(Path::new("/nonexistent/settings.toml")).unwrap();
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
        assert_eq!(old.agent.lifetime(), Some(Duration::from_secs(4 * 3600)));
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
        let path = dir.path().join("new/settings.toml");
        let mut settings = Settings::default();
        settings.defaults.pgp = PgpProfile::GnupgCompatible;
        settings.appearance.accent = [1, 2, 3];
        settings.save(&path).unwrap();
        assert_eq!(Settings::load(&path).unwrap(), settings);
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
        let path = dir.path().join("settings.toml");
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
        settings.save(&path).unwrap();
        assert_eq!(Settings::load(&path).unwrap(), settings);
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
