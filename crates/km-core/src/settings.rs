//! User settings, stored as a TOML file that is safe to edit by hand.

use crate::activity::Kind;
use crate::algorithm::{CertAlgorithm, PgpProfile, SshAlgorithm};
use crate::patch::patch;
use km_platform::fs::{Existing, WriteError, create_private_dir, lock, write_private};
use km_platform::paths::Paths;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use toml::{Table, Value};

mod named;

pub use named::{NamedError, Setting};
pub use toml::Value as SettingValue;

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
    /// The file is written in a way that we cannot change.
    #[error("{0} cannot be changed without losing something in it; change it by hand")]
    Change(PathBuf),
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

/// Colours of the application icon.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IconColors {
    /// White and blue on navy.
    #[default]
    Blue,
    /// Pale grey and pink on charcoal.
    Pink,
    /// White and green on dark green.
    Green,
    /// White and amber on dark brown.
    Amber,
    /// White and violet on dark violet.
    Violet,
    /// Black and blue on a light background.
    Light,
    /// Without colours.
    Gray,
}

/// Appearance of the GUI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Appearance {
    /// Light or dark.
    pub theme: ThemeMode,
    /// Accent colour as red, green and blue.
    pub accent: [u8; 3],
    /// Colours of the application icon.
    pub icon: IconColors,
    /// Spacing.
    pub density: Density,
    /// Corner radius of cards and buttons, in points.
    pub corner_radius: u8,
    /// Size of normal text, in points.
    #[serde(serialize_with = "as_typed")]
    pub font_size: f32,
}

/// Writes 14.3 and not 14.300000190734863, which is what the number is in a file.
// Serde passes every field by reference, and that costs nothing here.
#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde calls it so")]
fn as_typed<S: serde::Serializer>(number: &f32, serializer: S) -> Result<S::Ok, S::Error> {
    let exact = f64::from(*number);
    serializer.serialize_f64(number.to_string().parse().unwrap_or(exact))
}

impl Default for Appearance {
    fn default() -> Self {
        Self {
            theme: ThemeMode::default(),
            accent: [94, 129, 244],
            icon: IconColors::default(),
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

/// A choice that can be left to the program, which files call `auto`. Leaving it
/// out would mean whatever the administrator has set.
mod automatic {
    use serde::de::IntoDeserializer as _;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    const AUTO: &str = "auto";

    // The signature is that of serde.
    #[expect(clippy::ref_option, reason = "serde passes a reference to the field")]
    pub fn serialize<T: Serialize, S: Serializer>(
        choice: &Option<T>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match choice {
            Some(choice) => choice.serialize(serializer),
            None => serializer.serialize_str(AUTO),
        }
    }

    pub fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<T>, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text == AUTO {
            return Ok(None);
        }
        T::deserialize(text.into_deserializer()).map(Some)
    }
}

/// Algorithms used when none is chosen explicitly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Defaults {
    /// For new SSH keys. `None` takes the best that the installed programs support.
    #[serde(with = "automatic")]
    pub ssh: Option<SshAlgorithm>,
    /// For new OpenPGP keys, likewise.
    #[serde(with = "automatic")]
    pub pgp: Option<PgpProfile>,
    /// For new certificate keys.
    pub certificate: CertAlgorithm,
}

/// The record of what the application did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActivityLog {
    /// Whether new entries are added.
    pub enabled: bool,
    /// Types of entries that the window does not show, by their identifiers.
    pub hidden: BTreeSet<String>,
}

impl Default for ActivityLog {
    fn default() -> Self {
        Self {
            enabled: true,
            hidden: BTreeSet::from([Kind::Discovery.id().to_owned()]),
        }
    }
}

/// Whom to believe about certificates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Certificates {
    /// Whether the authorities that the operating system trusts can vouch for
    /// certificates, signers and time servers.
    pub trust_system: bool,
}

impl Default for Certificates {
    fn default() -> Self {
        Self { trust_system: true }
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

/// What the user changed in the sidebar, by the identifiers of sections and groups.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sidebar {
    /// Preferred order. Sections that are not listed keep their usual place.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub order: Vec<String>,
    /// Sections that are not shown.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub hidden: BTreeSet<String>,
    /// Groups of sections that are folded.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub collapsed: BTreeSet<String>,
}

/// How pages with lists show their entries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListView {
    /// One below the other, each with everything about it.
    #[default]
    List,
    /// Cards beside each other.
    Grid,
}

/// Pages with lists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Lists {
    /// How they show their entries.
    pub view: ListView,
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
    /// Whom to believe about certificates.
    pub certificates: Certificates,
    /// Order and visibility of the sections.
    pub sidebar: Sidebar,
    /// Cards on the first page.
    pub dashboard: Dashboard,
    /// Pages with lists.
    pub lists: Lists,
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
            overlay(&mut combined, read(path)?.1);
        }
        let mut settings: Self = combined.try_into().map_err(SettingsError::Combine)?;
        settings.appearance.clamp();
        settings.themes.values_mut().for_each(Appearance::clamp);
        // An empty command takes back one from the files with defaults.
        settings.terminal.take_if(|command| command.is_empty());
        Ok(settings)
    }

    /// Changes the settings in the file and returns the ones in use then.
    ///
    /// The file is read again right before, while other processes wait, so that
    /// nobody undoes the changes of another. `change` may therefore run twice,
    /// and has to give the same result for the same settings. If it changes
    /// nothing, nothing is written.
    ///
    /// # Errors
    /// Fails when a file is unreadable or invalid, or cannot be written. The
    /// file stays as it was then.
    pub fn update(paths: &Paths, mut change: impl FnMut(&mut Self)) -> Result<Self, SettingsError> {
        Self::try_update(paths, |settings| {
            change(settings);
            Ok(())
        })
    }

    /// Writes only what differs from `before`, and returns the settings in use
    /// then. Other values can have changed in the file since `before` was read,
    /// and stay.
    ///
    /// # Errors
    /// Like [`Self::update`].
    pub fn save_changes(&self, before: &Self, paths: &Paths) -> Result<Self, SettingsError> {
        let (before, after) = (Table::try_from(before)?, Table::try_from(self)?);
        Self::try_update(paths, |settings| {
            let mut current = Table::try_from(&*settings)?;
            merge(&mut current, &before, &after);
            *settings = current.try_into().map_err(SettingsError::Combine)?;
            Ok(())
        })
    }

    fn try_update(
        paths: &Paths,
        mut change: impl FnMut(&mut Self) -> Result<(), SettingsError>,
    ) -> Result<Self, SettingsError> {
        let mut changed = || {
            let before = Self::load(paths)?;
            let mut after = before.clone();
            change(&mut after)?;
            Ok::<_, SettingsError>((before, after))
        };
        // Without a change, a home that cannot be written to does no harm.
        let (before, after) = changed()?;
        if before == after {
            return Ok(after);
        }
        let _lock = lock_file(paths)?;
        let (before, after) = changed()?;
        if before != after {
            after.write(&before, paths)?;
        }
        Ok(after)
    }

    /// Takes the difference from `before`, which is what the files say now, over
    /// into the file of the user. A value that is the same as in
    /// [`Self::usual`] is removed there, so that it follows later changes of the
    /// defaults. Entries that this version does not know stay, and so does all
    /// other text.
    fn write(&self, before: &Self, paths: &Paths) -> Result<(), SettingsError> {
        let usual = Table::try_from(Self::usual(paths)?)?;
        let (before, after) = (Table::try_from(before)?, Table::try_from(self)?);
        rewrite(paths, |file| edit(file, &before, &after, &usual))
    }
}

/// Keeps other processes from changing the settings.
fn lock_file(paths: &Paths) -> Result<std::fs::File, SettingsError> {
    // Where backups leave out such files.
    let path = paths.data().join("settings.lock");
    Ok(lock(&path).map_err(|source| WriteError::Io { path, source })?)
}

/// Changes what the file of the user contains, and keeps all other text in it.
fn rewrite(paths: &Paths, change: impl FnOnce(&mut Table)) -> Result<(), SettingsError> {
    let path = paths.settings_file();
    let (text, file) = read(&path)?;
    let mut changed = file.clone();
    change(&mut changed);
    let text = patch(&text, &file, &changed);
    let text = text.ok_or_else(|| SettingsError::Change(path.clone()))?;
    if let Some(parent) = path.parent() {
        create_private_dir(parent).map_err(|source| WriteError::Io {
            path: parent.to_owned(),
            source,
        })?;
    }
    write_private(&path, text.as_bytes(), Existing::Replace)?;
    Ok(())
}

/// Changes an older settings file, such as one from a backup, so that it does not
/// undo that the user no longer trusts the authorities of the system. `None` means
/// that nothing has to change.
///
/// # Errors
/// Fails when a text is no settings file, or the older one cannot be changed.
pub fn keep_distrust(
    path: &Path,
    older: &str,
    here: &str,
) -> Result<Option<String>, SettingsError> {
    const SECTION: &str = "certificates";
    const OPTION: &str = "trust_system";
    let read = |text: &str| -> Result<Table, SettingsError> {
        toml::from_str(text).map_err(|source| SettingsError::Parse {
            path: path.to_owned(),
            source: Box::new(source),
        })
    };
    let (table, here) = (read(older)?, read(here)?);
    let is_off = |table: &Table| {
        let option = table.get(SECTION).and_then(|section| section.get(OPTION));
        option.and_then(Value::as_bool) == Some(false)
    };
    if !is_off(&here) || is_off(&table) {
        return Ok(None);
    }
    let mut changed = table.clone();
    let section = changed
        .entry(SECTION)
        .or_insert_with(|| Value::Table(Table::new()));
    if let Value::Table(section) = section {
        section.insert(OPTION.to_owned(), Value::Boolean(false));
    }
    let text = patch(older, &table, &changed).filter(|_| is_off(&changed));
    text.map(Some)
        .ok_or_else(|| SettingsError::Change(path.to_owned()))
}

/// Reads a settings file, which may be missing, and checks it. Returns the text
/// and what it contains.
fn read(path: &Path) -> Result<(String, Table), SettingsError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(source) => {
            return Err(SettingsError::Read {
                path: path.to_owned(),
                source,
            });
        }
    };
    let invalid = |source| SettingsError::Parse {
        path: path.to_owned(),
        source: Box::new(source),
    };
    // Checked one by one, so that the error names the file and line.
    toml::from_str::<Settings>(&text).map_err(invalid)?;
    let table = toml::from_str(&text).map_err(invalid)?;
    Ok((text, table))
}

/// The section whose names the user chooses. It counts as one value, or an entry
/// from the defaults could never be removed.
const WHOLE: &str = "themes";

/// Replaces values in `settings` with those that `file` contains.
fn overlay(settings: &mut Table, file: Table) {
    for (name, value) in file {
        match (settings.get_mut(&name), value) {
            (Some(Value::Table(section)), Value::Table(values)) if name != WHOLE => {
                section.extend(values);
            }
            (_, value) => {
                settings.insert(name, value);
            }
        }
    }
}

/// The names of the values that differ between two tables.
fn differences<'a>(before: &'a Table, after: &'a Table) -> impl Iterator<Item = &'a String> {
    let new = after.keys().filter(|name| !before.contains_key(*name));
    let names = before.keys().chain(new);
    names.filter(|name| before.get(*name) != after.get(*name))
}

/// The opposite of [`overlay`]: changes what `file` contains so that it turns
/// `usual` into `after`, if it turned `usual` into `before` until now.
fn edit(file: &mut Table, before: &Table, after: &Table, usual: &Table) {
    let none = Table::new();
    for name in differences(before, after) {
        let sections = (before.get(name), after.get(name));
        if let (Some(Value::Table(before)), Some(Value::Table(after))) = sections
            && name != WHOLE
        {
            let usual = usual.get(name).and_then(Value::as_table).unwrap_or(&none);
            let mut section = match file.remove(name) {
                Some(Value::Table(section)) => section,
                _ => Table::new(),
            };
            for name in differences(before, after) {
                edit_value(&mut section, name, after, usual);
            }
            if !section.is_empty() {
                file.insert(name.clone(), Value::Table(section));
            }
        } else if let (Some(Value::Table(before)), Some(Value::Table(after))) = sections
            && usual.get(name) != sections.1
            && let Some(Value::Table(section)) = file.get_mut(name)
        {
            // This is where all of `before` comes from.
            change_entries(section, before, after);
        } else {
            edit_value(file, name, after, usual);
        }
    }
}

/// Changes the entries of `section` that differ, also inside of its tables.
fn change_entries(section: &mut Table, before: &Table, after: &Table) {
    for name in differences(before, after) {
        if let (Some(Value::Table(before)), Some(Value::Table(after))) =
            (before.get(name), after.get(name))
            && let Some(Value::Table(inner)) = section.get_mut(name)
        {
            change_entries(inner, before, after);
        } else {
            set(section, name, after.get(name).cloned());
        }
    }
}

fn edit_value(file: &mut Table, name: &str, after: &Table, usual: &Table) {
    let (value, usual) = (after.get(name), usual.get(name));
    let written = match (value, usual) {
        (value, usual) if value == usual => None,
        (Some(value), _) => Some(value.clone()),
        // Empty values are not in the settings, but must replace the default.
        (None, Some(Value::String(_))) => Some(Value::String(String::new())),
        (None, Some(Value::Array(_))) => Some(Value::Array(Vec::new())),
        (None, Some(Value::Table(_))) => Some(Value::Table(Table::new())),
        (None, _) => None,
    };
    set(file, name, written);
}

fn set(table: &mut Table, name: &str, value: Option<Value>) {
    match value {
        Some(value) => table.insert(name.to_owned(), value),
        None => table.remove(name),
    };
}

/// Takes the changes from `before` to `after` over into `current`, which may
/// have other changes.
fn merge(current: &mut Table, before: &Table, after: &Table) {
    let section = |table: &Table, name: &String| match table.get(name) {
        Some(Value::Table(section)) => Some(section.clone()),
        // One without entries is left out.
        None => Some(Table::new()),
        Some(_) => None,
    };
    for name in differences(before, after) {
        let is_section = [before, after]
            .iter()
            .any(|table| table.get(name).is_some_and(Value::is_table));
        let sections = (
            section(current, name),
            section(before, name),
            section(after, name),
        );
        if let (Some(mut current_section), Some(before), Some(after)) = sections
            && is_section
        {
            for name in differences(&before, &after) {
                set(&mut current_section, name, after.get(name).cloned());
            }
            current.insert(name.clone(), Value::Table(current_section));
        } else {
            set(current, name, after.get(name).cloned());
        }
    }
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

    /// Makes these the settings of the user.
    fn replace(settings: &Settings, paths: &Paths) {
        let stored = Settings::update(paths, |stored| stored.clone_from(settings)).unwrap();
        assert_eq!(stored, *settings);
    }

    #[test]
    fn load_returns_defaults_when_the_file_is_missing() {
        let settings = Settings::load(&Paths::below(Path::new("/nonexistent"))).unwrap();
        assert_eq!(settings, Settings::default());
    }

    #[test]
    fn load_fills_in_missing_values() {
        let settings = load_text("[defaults]\nssh = \"ed25519\"\n").unwrap();
        assert_eq!(settings.defaults.ssh, Some(SshAlgorithm::Ed25519));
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
        settings.defaults.pgp = Some(PgpProfile::GnupgCompatible);
        settings.appearance.accent = [1, 2, 3];
        replace(&settings, &paths);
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
        settings.sidebar.collapsed.insert("care".to_owned());
        settings.activity.hidden.clear();
        settings.dashboard.hidden.insert("system".to_owned());
        settings.lists.view = ListView::Grid;
        assert!(settings.agent.add(Path::new("/run/other agent")));
        assert!(!settings.agent.add(Path::new("/run/other agent")));
        settings
            .themes
            .insert("My \"sea\"".into(), Appearance::default());
        replace(&settings, &paths);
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
        assert_eq!(settings.defaults.ssh, Some(SshAlgorithm::Ed25519));
        assert_eq!(settings.agent.forget_after_minutes, 60);
        assert!(!settings.agent.forget_on_lock);
    }

    #[test]
    fn only_changes_are_saved() {
        let dir = tempfile::tempdir().unwrap();
        let paths = prepare(&dir, "[appearance]\nfont_size = 15.1\n", "");
        let mut settings = Settings::load(&paths).unwrap();
        settings.agent.forget_on_lock = false;
        replace(&settings, &paths);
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
                        [sidebar]\nhidden = [\"backup\"]\n[themes.Sea]\ntheme = \"dark\"\n\
                        [themes.Sun]\ntheme = \"light\"\n";
        let paths = prepare(&dir, defaults, "");
        let mut one_less = Settings::load(&paths).unwrap();
        one_less.themes.remove("Sea").unwrap();
        for settings in [one_less, Settings::default()] {
            replace(&settings, &paths);
            assert_eq!(Settings::load(&paths).unwrap(), settings);
        }
    }

    #[test]
    fn changes_made_elsewhere_survive_saving() {
        let dir = tempfile::tempdir().unwrap();
        let paths = prepare(&dir, "", "terminal = \"foot\"\n");
        let before = Settings::load(&paths).unwrap();
        // Another process changes something in the meantime.
        Settings::update(&paths, |settings| {
            settings.agent.add(Path::new("/run/a"));
            settings.agent.gnupg = true;
            settings.terminal = None;
            settings.themes.insert("Sea".into(), Appearance::default());
        })
        .unwrap();
        let mut ours = before.clone();
        ours.agent.forget_on_lock = false;
        ours.themes.insert("Sun".into(), Appearance::default());
        let merged = ours.save_changes(&before, &paths).unwrap();
        assert_eq!(merged, Settings::load(&paths).unwrap());
        assert_eq!(merged.agent.join, [Path::new("/run/a")]);
        assert!(merged.agent.gnupg && !merged.agent.forget_on_lock);
        assert_eq!(merged.terminal, None);
        assert!(merged.themes.keys().eq(["Sea", "Sun"]));
        // What was removed here goes, although the file still has it.
        let mut ours = merged.clone();
        ours.themes.clear();
        ours.agent.join.clear();
        let stored = ours.save_changes(&merged, &paths).unwrap();
        assert_eq!((&stored, stored.themes.len()), (&ours, 0));
    }

    #[test]
    fn processes_do_not_undo_the_changes_of_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        std::thread::scope(|scope| {
            for number in 0..8 {
                let paths = &paths;
                scope.spawn(move || {
                    let socket = PathBuf::from(format!("/run/{number}"));
                    Settings::update(paths, |settings| {
                        settings.agent.add(&socket);
                    })
                    .unwrap();
                });
            }
        });
        assert_eq!(Settings::load(&paths).unwrap().agent.join.len(), 8);
    }

    #[test]
    fn entries_of_a_newer_version_survive_saving() {
        let dir = tempfile::tempdir().unwrap();
        let own = "from_the_future = 1\n[agent]\nforget_on_lock = false\nnovelty = \"x\"\n";
        let paths = prepare(&dir, "", own);
        let changed = Settings::update(&paths, |s| s.agent.forget_on_lock = true).unwrap();
        assert_eq!(changed, Settings::default());
        let text = std::fs::read_to_string(paths.settings_file()).unwrap();
        assert_eq!(text, "from_the_future = 1\n[agent]\nnovelty = \"x\"\n");
    }

    #[test]
    fn shortcuts_of_an_earlier_version_survive_saving() {
        let dir = tempfile::tempdir().unwrap();
        let own = "[shortcuts]\nsign = \"Ctrl+Shift+S\"\nhelp = \"\" # none\n";
        let paths = prepare(&dir, "", own);
        Settings::update(&paths, |settings| settings.agent.gnupg = true).unwrap();
        let text = std::fs::read_to_string(paths.settings_file()).unwrap();
        assert!(
            text.contains(own) && text.contains("gnupg = true"),
            "{text}"
        );
    }

    #[test]
    fn text_of_the_user_survives_saving() {
        let dir = tempfile::tempdir().unwrap();
        let own = "# Mine\r\n[defaults]\r\npgp = \"auto\" # easy\r\nssh = \"ed25519\"\r\n\r\n\
                   [themes.Sun]\r\ntheme = \"light\" # bright\r\nnovelty = 1\r\n";
        let paths = prepare(&dir, "", own);
        Settings::update(&paths, |settings| {
            settings.defaults.ssh = Some(SshAlgorithm::MlDsa44Ed25519);
            settings.themes.get_mut("Sun").unwrap().corner_radius = 3;
        })
        .unwrap();
        let text = std::fs::read_to_string(paths.settings_file()).unwrap();
        let expected = own.replace("\"ed25519\"", "\"mldsa44-ed25519\"") + "corner_radius = 3\r\n";
        assert_eq!(text, expected);
    }

    #[test]
    fn file_with_a_mistake_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let own = "[defaults]\nssh = \"from-the-future\"\n";
        let paths = prepare(&dir, "", own);
        let changed = Settings::update(&paths, |s| s.agent.gnupg = true);
        assert!(matches!(changed, Err(SettingsError::Parse { .. })));
        let text = std::fs::read_to_string(paths.settings_file()).unwrap();
        assert_eq!(text, own);
    }

    #[test]
    fn nothing_is_written_without_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        Settings::update(&paths, |s| s.agent.gnupg = false).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn user_can_leave_a_choice_to_the_program_against_the_administrator() {
        let dir = tempfile::tempdir().unwrap();
        let paths = prepare(&dir, "[defaults]\nssh = \"ed25519\"\n", "");
        let changed = Settings::update(&paths, |settings| settings.defaults.ssh = None);
        assert_eq!(changed.unwrap().defaults.ssh, None);
        assert_eq!(Settings::load(&paths).unwrap().defaults.ssh, None);
        let text = std::fs::read_to_string(paths.settings_file()).unwrap();
        assert!(text.contains("ssh = \"auto\""), "{text}");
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

    #[test]
    fn older_settings_do_not_bring_back_the_trust_in_the_system() {
        let off = "[certificates]\ntrust_system = false\n";
        let keep = |older: &str, here: &str| keep_distrust(Path::new("s"), older, here);
        for (older, here) in [(off, ""), (off, off), ("", ""), ("[a]\nb = 1\n", "x = 2")] {
            assert_eq!(keep(older, here).unwrap(), None);
        }
        for older in [
            "",
            "# mine\n[agent]\nnew = 1\n",
            "[certificates]\ntrust_system = true\n",
        ] {
            let text = keep(older, off).unwrap().unwrap();
            let settings: Settings = toml::from_str(&text).unwrap();
            assert!(!settings.certificates.trust_system, "{text}");
            assert_eq!(text.contains("# mine"), older.contains("# mine"));
            assert_eq!(text.contains("new = 1"), older.contains("new = 1"));
        }
        assert!(keep("certificates = 1", off).is_err());
        assert!(keep("[", off).is_err());
    }
}
