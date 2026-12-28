//! User settings, stored as a TOML file that is safe to edit by hand.

use crate::algorithm::{CertAlgorithm, PgpProfile, SshAlgorithm};
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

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
}
