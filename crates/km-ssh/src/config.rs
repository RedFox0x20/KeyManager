//! Reads and edits OpenSSH client configuration without disturbing it.
//!
//! The document keeps every line exactly as written. An edit changes only the
//! lines it has to, so comments, order and unknown options survive.

use crate::rotation::missing_key;
use std::fmt::{self, Write as _};
use std::ops::Range;
use std::path::PathBuf;

/// Options that may appear several times, each adding a value.
const REPEATABLE: [&str; 7] = [
    "CertificateFile",
    "DynamicForward",
    "IdentityFile",
    "Include",
    "LocalForward",
    "RemoteForward",
    "SendEnv",
];

/// A value cannot be stored in the file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EditError {
    /// The option name is not a single word.
    #[error("`{0}` is not a valid option name")]
    InvalidOption(String),
    /// The value is empty, or contains a line break or a quotation mark. Commands may
    /// contain quotes that are closed again, but cannot start with an equals sign.
    #[error("`{0}` is not a valid value")]
    InvalidValue(String),
    /// No section has this header.
    #[error("there is no section for host `{0}`")]
    NoSuchHost(String),
    /// The section exists already.
    #[error("there is already a section for host `{0}`")]
    HostExists(String),
}

/// What a section applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Options before the first section, which apply to every host.
    Global,
    /// `Host` with its patterns.
    Host(Vec<String>),
    /// `Match` with its unparsed criteria.
    Match(String),
}

impl Scope {
    /// Whether the section can apply to more than one named host.
    #[must_use]
    pub fn is_general(&self) -> bool {
        match self {
            Self::Global | Self::Match(_) => true,
            Self::Host(patterns) => patterns.iter().any(|p| p.contains(['*', '?', '!'])),
        }
    }

    /// Whether both sections may apply to the same host, so that their order
    /// matters. Unclear cases count.
    fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Host(ours), Self::Host(theirs)) if !self.is_general() && !other.is_general() => {
                let named = |name: &String| theirs.iter().any(|n| n.eq_ignore_ascii_case(name));
                ours.iter().any(named)
            }
            _ => true,
        }
    }
}

/// Options whose value is the rest of the line as it is, for a shell. Quotes and
/// `#` in it have no meaning for OpenSSH.
const COMMANDS: [&str; 4] = [
    "KnownHostsCommand",
    "LocalCommand",
    "ProxyCommand",
    "RemoteCommand",
];

fn is_command(option: &str) -> bool {
    let mut names = COMMANDS.iter();
    names.any(|name| name.eq_ignore_ascii_case(option))
}

fn is_repeatable(option: &str) -> bool {
    REPEATABLE
        .iter()
        .any(|name| name.eq_ignore_ascii_case(option))
}

/// An option and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// Name as written in the file.
    pub option: String,
    /// Value without surrounding quotes or trailing comment.
    pub value: String,
}

/// A section and the options in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// What the section applies to.
    pub scope: Scope,
    /// Options in file order.
    pub settings: Vec<Setting>,
    /// Lines of the section, starting with its header.
    lines: Range<usize>,
}

impl Section {
    /// First value of an option, which is the one OpenSSH uses.
    #[must_use]
    pub fn get(&self, option: &str) -> Option<&str> {
        self.settings
            .iter()
            .find(|s| s.option.eq_ignore_ascii_case(option))
            .map(|s| s.value.as_str())
    }

    /// The key files that the section names and that do not exist any more.
    #[must_use]
    pub fn missing_keys(&self) -> Vec<PathBuf> {
        self.settings
            .iter()
            .filter(|setting| setting.option.eq_ignore_ascii_case("IdentityFile"))
            .filter_map(|setting| missing_key(&setting.value))
            .collect()
    }
}

/// Byte ranges of the parts of a directive within its line.
struct Directive<'a> {
    option: &'a str,
    /// The value with its quotes, without trailing comment or white space.
    value: Range<usize>,
}

/// Follows quotes, which are single or double ones. Inside of one kind, the
/// other has no meaning.
#[derive(Default)]
struct Quotes(Option<char>);

impl Quotes {
    const fn is_open(&self) -> bool {
        self.0.is_some()
    }

    /// Whether the letter starts or ends quotes, so that it is no part of a word.
    fn toggle(&mut self, letter: char) -> bool {
        match self.0 {
            None if matches!(letter, '"' | '\'') => self.0 = Some(letter),
            Some(open) if open == letter => self.0 = None,
            _ => return false,
        }
        true
    }
}

fn parse_line(line: &str) -> Option<Directive<'_>> {
    let start = line.len() - line.trim_start().len();
    let rest = &line[start..];
    if rest.is_empty() || rest.starts_with('#') {
        return None;
    }
    let is_separator = |c: char| c.is_whitespace() || c == '=';
    let option_end = start + rest.find(is_separator).unwrap_or(rest.len());
    let mut value_start = option_end;
    // White space with at most one equals sign in it.
    let mut seen_equals = false;
    for c in line[option_end..].chars() {
        if c == '=' && !seen_equals {
            seen_equals = true;
        } else if !c.is_whitespace() {
            break;
        }
        value_start += c.len_utf8();
    }
    let option = &line[start..option_end];
    let rest = &line[value_start..];
    let comment = find_comment(rest).filter(|_| !is_command(option));
    let value = rest[..comment.unwrap_or(rest.len())].trim_end();
    Some(Directive {
        option,
        value: value_start..value_start + value.len(),
    })
}

/// Where a comment starts: at a `#` that begins a word outside quotes.
fn find_comment(text: &str) -> Option<usize> {
    let mut quotes = Quotes::default();
    let mut previous = ' ';
    text.char_indices().find_map(|(index, c)| {
        let is_start =
            !quotes.toggle(c) && c == '#' && !quotes.is_open() && previous.is_whitespace();
        previous = c;
        is_start.then_some(index)
    })
}

/// Removes the quotes around a value that is quoted as a whole.
fn unquote<'a>(option: &str, value: &'a str) -> &'a str {
    if is_command(option) {
        return value;
    }
    ['"', '\'']
        .iter()
        .find_map(|&quote| {
            let inner = value.strip_prefix(quote)?.strip_suffix(quote)?;
            (!inner.contains(quote)).then_some(inner)
        })
        .unwrap_or(value)
}

/// Splits `Host` patterns, respecting quotes.
fn split_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quotes = Quotes::default();
    for c in text.chars() {
        if quotes.toggle(c) {
            continue;
        }
        if !c.is_whitespace() || quotes.is_open() {
            word.push(c);
        } else if !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

fn check_option(option: &str) -> Result<(), EditError> {
    let is_word = !option.is_empty() && option.chars().all(|c| c.is_ascii_alphanumeric());
    // These start a section, so they are not options of one.
    let is_header = option.eq_ignore_ascii_case("host") || option.eq_ignore_ascii_case("match");
    if is_word && !is_header {
        Ok(())
    } else {
        Err(EditError::InvalidOption(option.to_owned()))
    }
}

/// Whether a shell finds the end of all quotes in a command.
fn has_closed_quotes(command: &str) -> bool {
    let mut open = None;
    let mut letters = command.chars();
    while let Some(letter) = letters.next() {
        match (open, letter) {
            // The next letter has no meaning, except between single quotes.
            (None | Some('"'), '\\') => {
                letters.next();
            }
            (None, '"' | '\'') => open = Some(letter),
            (Some(quote), _) if quote == letter => open = None,
            _ => {}
        }
    }
    open.is_none()
}

/// Rejects values that would change the meaning of other lines.
fn check_value(option: &str, value: &str) -> Result<(), EditError> {
    let has_bad_quotes =
        value.contains('"') && !(is_command(option) && has_closed_quotes(value.trim()));
    // OpenSSH skips it as a part of the separator, and quotes would not help.
    let has_bad_start = is_command(option) && value.trim_start().starts_with('=');
    let has_line_break = value.contains(['\n', '\r', '\0']);
    if value.trim().is_empty() || has_line_break || has_bad_quotes || has_bad_start {
        Err(EditError::InvalidValue(value.to_owned()))
    } else {
        Ok(())
    }
}

/// Quotes a path with spaces or an apostrophe, and what would start a comment, belong
/// to the separator or open quotes without an end. Other options treat spaces as
/// separators.
fn format_value(option: &str, value: &str) -> String {
    if is_command(option) {
        return value.to_owned();
    }
    let is_path = [
        "IdentityFile",
        "CertificateFile",
        "ControlPath",
        "IdentityAgent",
    ]
    .iter()
    .any(|name| name.eq_ignore_ascii_case(option));
    let needs_quotes = |c: char| c.is_whitespace() || c == '\'';
    let mut quotes = Quotes::default();
    for letter in value.chars() {
        quotes.toggle(letter);
    }
    let is_misread = value.starts_with('=') || quotes.is_open() || find_comment(value).is_some();
    if (is_path && value.contains(needs_quotes)) || is_misread {
        format!("\"{value}\"")
    } else {
        value.to_owned()
    }
}

/// A configuration file held in memory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Document {
    /// Lines with their line endings, so joining them restores the file.
    lines: Vec<String>,
}

impl fmt::Display for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.lines.iter().try_for_each(|line| f.write_str(line))
    }
}

impl Document {
    /// Reads a configuration file. Every text is accepted.
    pub fn parse(text: &str) -> Self {
        Self {
            lines: text.split_inclusive('\n').map(str::to_owned).collect(),
        }
    }

    /// All sections in file order, starting with the global one.
    #[must_use]
    pub fn sections(&self) -> Vec<Section> {
        let mut sections = vec![Section {
            scope: Scope::Global,
            settings: Vec::new(),
            lines: 0..0,
        }];
        for (index, line) in self.lines.iter().enumerate() {
            let Some(directive) = parse_line(line) else {
                continue;
            };
            let value = &line[directive.value];
            let scope = if directive.option.eq_ignore_ascii_case("host") {
                Some(Scope::Host(split_words(value)))
            } else if directive.option.eq_ignore_ascii_case("match") {
                Some(Scope::Match(value.to_owned()))
            } else {
                None
            };
            if let Some(scope) = scope {
                sections.push(Section {
                    scope,
                    settings: Vec::new(),
                    lines: index..index + 1,
                });
            } else if let Some(section) = sections.last_mut() {
                section.settings.push(Setting {
                    option: directive.option.to_owned(),
                    value: unquote(directive.option, value).to_owned(),
                });
                section.lines.end = index + 1;
            }
        }
        sections
    }

    /// The section written for exactly this host, if there is one.
    #[must_use]
    pub fn host(&self, name: &str) -> Option<Section> {
        self.sections()
            .into_iter()
            .find(|s| matches!(&s.scope, Scope::Host(patterns) if patterns == &[name]))
    }

    fn require_host(&self, name: &str) -> Result<Section, EditError> {
        self.host(name)
            .ok_or_else(|| EditError::NoSuchHost(name.to_owned()))
    }

    fn line_ending(&self) -> &'static str {
        if self.lines.first().is_some_and(|l| l.ends_with("\r\n")) {
            "\r\n"
        } else {
            "\n"
        }
    }

    /// Inserts a line, ending the previous one first if the file lacks a final
    /// line break.
    fn insert_line(&mut self, index: usize, text: &str) {
        let ending = self.line_ending();
        if let Some(previous) = index.checked_sub(1).and_then(|i| self.lines.get_mut(i))
            && !previous.ends_with('\n')
        {
            previous.push_str(ending);
        }
        self.lines.insert(index, format!("{text}{ending}"));
    }

    /// Sets an option of a host to a single value.
    ///
    /// # Errors
    /// Fails when there is no such host, or the option or value is not valid.
    pub fn set(&mut self, host: &str, option: &str, value: &str) -> Result<(), EditError> {
        self.put(host, option, value, false)
    }

    /// Changes the first value of an option, or adds it. The other values stay
    /// if OpenSSH uses them too, as it does with several key files.
    ///
    /// # Errors
    /// Fails when there is no such host, or the option or value is not valid.
    pub fn set_first(&mut self, host: &str, option: &str, value: &str) -> Result<(), EditError> {
        self.put(host, option, value, is_repeatable(option))
    }

    fn put(
        &mut self,
        host: &str,
        option: &str,
        value: &str,
        keep_others: bool,
    ) -> Result<(), EditError> {
        check_option(option)?;
        check_value(option, value)?;
        let section = self.require_host(host)?;
        let value = format_value(option, value.trim());

        let mut existing = self.option_lines(&section, option);
        if existing.is_empty() {
            let indent = self.indent(&section);
            self.insert_line(section.lines.end, &format!("{indent}{option} {value}"));
            return Ok(());
        }
        let first = existing.remove(0);
        if !keep_others {
            for index in existing.into_iter().rev() {
                self.lines.remove(index);
            }
        }
        let line = &mut self.lines[first];
        if let Some(range) = parse_line(line).map(|d| d.value) {
            if range.is_empty() {
                // Before the line break and the space in front of a comment.
                let end = line[..range.start].trim_end().len();
                // A comment can follow the equals sign directly.
                let space = if line[end..].starts_with('#') {
                    " "
                } else {
                    ""
                };
                line.insert_str(end, &format!(" {value}{space}"));
            } else {
                line.replace_range(range, &value);
            }
        }
        Ok(())
    }

    /// Removes an option from a host. Returns whether it was present.
    ///
    /// # Errors
    /// Fails when there is no such host.
    pub fn unset(&mut self, host: &str, option: &str) -> Result<bool, EditError> {
        let section = self.require_host(host)?;
        let lines = self.option_lines(&section, option);
        for index in lines.iter().rev() {
            self.lines.remove(*index);
        }
        Ok(!lines.is_empty())
    }

    /// Removes the first value of an option. The other values stay if OpenSSH
    /// uses them too. Returns whether there was one.
    ///
    /// # Errors
    /// Fails when there is no such host.
    pub fn unset_first(&mut self, host: &str, option: &str) -> Result<bool, EditError> {
        if !is_repeatable(option) {
            return self.unset(host, option);
        }
        let section = self.require_host(host)?;
        let first = self.option_lines(&section, option).first().copied();
        if let Some(index) = first {
            self.lines.remove(index);
        }
        Ok(first.is_some())
    }

    /// Adds an empty section for a host.
    ///
    /// OpenSSH uses the first value it finds, so the section goes before the
    /// first one that can apply to this host as well.
    ///
    /// # Errors
    /// Fails when the name is not a plain host name or already has a section.
    pub fn add_host(&mut self, name: &str) -> Result<(), EditError> {
        if check_host_name(name).is_err() {
            return Err(EditError::InvalidValue(name.to_owned()));
        }
        if self.host(name).is_some() {
            return Err(EditError::HostExists(name.to_owned()));
        }
        let header = format!("Host {name}");
        let scope = Scope::Host(vec![name.to_owned()]);
        let later = self
            .sections()
            .into_iter()
            .find(|s| s.scope != Scope::Global && s.scope.overlaps(&scope));
        if let Some(section) = later {
            let index = self.leading_comments(section.lines.start);
            self.insert_line(index, "");
            self.insert_line(index, &header);
        } else {
            let last_is_blank = self.lines.last().is_none_or(|l| l.trim().is_empty());
            if !last_is_blank {
                self.insert_line(self.lines.len(), "");
            }
            self.insert_line(self.lines.len(), &header);
        }
        Ok(())
    }

    /// Removes the section of a host together with the comment above it. Returns the
    /// lines that were removed.
    ///
    /// # Errors
    /// Fails when there is no such host.
    pub fn remove_host(&mut self, name: &str) -> Result<String, EditError> {
        let section = self.require_host(name)?;
        let start = self.leading_comments(section.lines.start);
        let mut end = section.lines.end;
        while self.lines.get(end).is_some_and(|l| l.trim().is_empty()) {
            end += 1;
        }
        Ok(self.lines.drain(start..end).collect())
    }

    /// First line of the comment block directly above a header. Comments that are
    /// indented further belong to the section before, such as an option that is
    /// switched off.
    fn leading_comments(&self, line: usize) -> usize {
        let indent = |line: &str| line.len() - line.trim_start().len();
        let own = indent(&self.lines[line]);
        let comments = self.lines[..line]
            .iter()
            .rev()
            .take_while(|l| l.trim_start().starts_with('#') && indent(l) <= own)
            .count();
        line - comments
    }

    /// Lines of a section that set the given option.
    fn option_lines(&self, section: &Section, option: &str) -> Vec<usize> {
        section
            .lines
            .clone()
            .filter(|index| {
                parse_line(&self.lines[*index])
                    .is_some_and(|d| d.option.eq_ignore_ascii_case(option))
            })
            .collect()
    }

    /// Indentation of the options already in a section.
    fn indent(&self, section: &Section) -> String {
        section
            .lines
            .clone()
            .skip(1)
            .map(|index| &self.lines[index])
            .find(|line| parse_line(line).is_some())
            .map_or_else(
                || "  ".to_owned(),
                |line| line[..line.len() - line.trim_start().len()].to_owned(),
            )
    }

    /// Adds a value to an option of a host, after those that are there. An option
    /// that can have only one value gets this one instead.
    ///
    /// # Errors
    /// Fails when there is no such host, or the option or value is not valid.
    pub fn add_value(&mut self, host: &str, option: &str, value: &str) -> Result<(), EditError> {
        if !is_repeatable(option) {
            return self.set(host, option, value);
        }
        check_option(option)?;
        check_value(option, value)?;
        let section = self.require_host(host)?;
        let line = format!(
            "{}{option} {}",
            self.indent(&section),
            format_value(option, value.trim())
        );
        self.insert_line(section.lines.end, &line);
        Ok(())
    }

    /// The names of all files to include, with the sections that name them.
    #[must_use]
    pub fn includes(&self) -> Vec<(Scope, Vec<String>)> {
        let mut found = Vec::new();
        for section in self.sections() {
            for index in self.option_lines(&section, "Include") {
                let line = &self.lines[index];
                if let Some(directive) = parse_line(line) {
                    let names = split_words(&line[directive.value]);
                    found.push((section.scope.clone(), names));
                }
            }
        }
        found
    }

    /// Whether the file includes the one where this program keeps hosts, and not only for
    /// the named host in whose section the line is.
    #[must_use]
    pub fn includes_our_hosts(&self) -> bool {
        self.includes().iter().any(|(scope, files)| {
            scope.is_general() && files.iter().any(|file| file.ends_with(OUR_HOSTS))
        })
    }

    /// Includes a file before everything else, so that its values count first.
    ///
    /// # Errors
    /// Fails when the name is not valid.
    pub fn include_first(&mut self, file: &str) -> Result<(), EditError> {
        check_value("Include", file)?;
        if !self.lines.is_empty() {
            self.insert_line(0, "");
        }
        let line = format!("Include {}", format_value("Include", file));
        self.insert_line(0, &line);
        Ok(())
    }

    /// Adds a section for a host, or changes the one that is there. Options without a value
    /// are removed.
    ///
    /// # Errors
    /// Fails when the name, an option or a value is not valid.
    pub fn put_host(
        &mut self,
        name: &str,
        options: &[(&str, Option<&str>)],
    ) -> Result<(), EditError> {
        if self.host(name).is_none() {
            self.add_host(name)?;
        }
        for (option, value) in options {
            match value {
                Some(value) => self.set(name, option, value)?,
                None => {
                    self.unset(name, option)?;
                }
            }
        }
        Ok(())
    }

    /// Whether a section is for a host with this name, also together with others.
    #[must_use]
    pub fn names_host(&self, name: &str) -> bool {
        self.sections().iter().any(|section| {
            matches!(&section.scope, Scope::Host(names)
                if names.iter().any(|other| other.eq_ignore_ascii_case(name)))
        })
    }

    /// Changes the values of an option in the whole file, for which `change`
    /// returns a new one. It gets the section too. Returns how many there were.
    ///
    /// # Errors
    /// Fails when a new value is not valid.
    pub fn replace_values(
        &mut self,
        option: &str,
        change: impl Fn(&Scope, &str) -> Option<String>,
    ) -> Result<usize, EditError> {
        let mut count = 0;
        for section in self.sections() {
            for index in self.option_lines(&section, option) {
                let line = &mut self.lines[index];
                let Some(range) = parse_line(line).map(|directive| directive.value) else {
                    continue;
                };
                if let Some(value) = change(&section.scope, unquote(option, &line[range.clone()])) {
                    check_value(option, &value)?;
                    line.replace_range(range, &format_value(option, &value));
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    /// Whether a section runs a program to decide if it applies.
    #[must_use]
    pub fn runs_programs(&self) -> bool {
        self.sections().iter().any(|s| {
            matches!(&s.scope, Scope::Match(criteria)
                if criteria.to_ascii_lowercase().contains("exec"))
        })
    }
}

/// The name cannot be passed to `ssh` as a host.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a valid host name")]
pub struct InvalidHost(String);

/// Name of the file in `~/.ssh` where this program keeps hosts.
pub const OUR_HOSTS: &str = "keymanager.conf";

/// Checks a host name or alias. Names that `ssh` could take for an option or
/// that contain unusual characters are rejected.
///
/// # Errors
/// Fails when the name is not usable.
pub fn check_host_name(name: &str) -> Result<(), InvalidHost> {
    let valid = !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || "._-:@[]%".contains(c));
    if valid {
        Ok(())
    } else {
        Err(InvalidHost(name.to_owned()))
    }
}

/// The user name is not usable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a valid user name")]
pub struct InvalidUser(String);

/// Checks the name of a user on a server. Servers have their own rules, so only names that
/// `ssh` could take for an option, and control characters, are rejected.
///
/// # Errors
/// Fails when the name is not usable.
pub fn check_user_name(name: &str) -> Result<(), InvalidUser> {
    if name.is_empty() || name.starts_with('-') || name.contains(char::is_control) {
        Err(InvalidUser(name.to_owned()))
    } else {
        Ok(())
    }
}

/// Writes text as a Nix string.
pub(crate) fn nix_string(text: &str) -> String {
    let escaped = text
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace("${", "\\${");
    format!("\"{escaped}\"")
}

/// Expresses the document as options for home-manager.
///
/// Sections become `programs.ssh.settings`. Its entries have no order of their
/// own, so sections that can apply to the same host are placed explicitly.
#[must_use]
pub fn to_home_manager(document: &Document) -> String {
    let sections = document.sections();
    let (global, sections) = match sections.split_first() {
        Some((global, rest)) => (global.settings.as_slice(), rest),
        None => (&[][..], &[][..]),
    };
    // Writing to a string cannot fail, so the results below do not matter.
    let mut out = String::from("programs.ssh = {\n  enable = true;\n");

    let is_include = |s: &&Setting| s.option.eq_ignore_ascii_case("include");
    let includes: Vec<_> = global
        .iter()
        .filter(is_include)
        .flat_map(|s| split_words(&s.value))
        .map(|path| nix_string(&path))
        .collect();
    if !includes.is_empty() {
        let _ = writeln!(out, "  includes = [ {} ];", includes.join(" "));
    }
    let overrides: Vec<_> = global.iter().filter(|s| !is_include(s)).cloned().collect();
    if !overrides.is_empty() {
        out += "  extraOptionOverrides = {\n";
        push_settings(&mut out, &overrides, "    ");
        out += "  };\n";
    }

    out += "  settings = {\n";
    let mut names: Vec<(String, &Scope)> = Vec::new();
    for section in sections {
        let header = match &section.scope {
            Scope::Global => continue,
            Scope::Host(patterns) => format!("Host {}", patterns.join(" ")),
            Scope::Match(criteria) => format!("Match {criteria}"),
        };
        let repeated = names
            .iter()
            .filter(|(name, _)| name.starts_with(&header))
            .count();
        let duplicate = names.iter().any(|(name, _)| *name == header);
        let name = if duplicate {
            format!("{header} ({repeated})")
        } else {
            header.clone()
        };
        let earlier: Vec<_> = names
            .iter()
            .filter(|(_, earlier)| section.scope.overlaps(earlier))
            .map(|(name, _)| nix_string(name))
            .collect();
        let _ = write!(out, "    {} = ", nix_string(&name));
        if !earlier.is_empty() {
            let _ = write!(out, "lib.hm.dag.entryAfter [ {} ] ", earlier.join(" "));
        }
        out += "{\n";
        if duplicate {
            let _ = writeln!(out, "      header = {};", nix_string(&header));
        }
        push_settings(&mut out, &section.settings, "      ");
        out += "    };\n";
        names.push((name, &section.scope));
    }
    out += "  };\n};\n";
    out
}

fn push_settings(out: &mut String, settings: &[Setting], indent: &str) {
    let mut done: Vec<String> = Vec::new();
    for setting in settings {
        let key = setting.option.to_ascii_lowercase();
        if done.contains(&key) {
            continue;
        }
        let values: Vec<_> = settings
            .iter()
            .filter(|s| s.option.eq_ignore_ascii_case(&setting.option))
            .map(|s| nix_string(&format_value(&s.option, &s.value)))
            .collect();
        // OpenSSH ignores repetitions of all other options.
        let value = if is_repeatable(&setting.option) && values.len() > 1 {
            format!("[ {} ]", values.join(" "))
        } else {
            values[0].clone()
        };
        // Writing to a string cannot fail.
        let _ = writeln!(out, "{indent}{} = {value};", setting.option);
        done.push(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# My hosts
Include extra.conf

# The build server
Host build
\tHostName = build.example.org   # moved in 2025
\tUser me
\tIdentityFile \"~/.ssh/my key\"
\tFutureOption yes

Host *.example.org
  User admin

Match host x exec \"test -f /tmp/x\"
  ProxyJump gate
# the end";

    fn edited(edit: impl FnOnce(&mut Document)) -> String {
        let mut document = Document::parse(SAMPLE);
        edit(&mut document);
        document.to_string()
    }

    #[test]
    fn our_hosts_are_included_before_everything_else() {
        for (text, rest) in [("", ""), ("Host a\n", "\nHost a\n"), ("User x", "\nUser x")] {
            let mut document = Document::parse(text);
            assert!(!document.includes_our_hosts());
            document.include_first("~/.ssh/keymanager.conf").unwrap();
            let expected = format!("Include ~/.ssh/keymanager.conf\n{rest}");
            assert_eq!(document.to_string(), expected);
            assert!(Document::parse(&expected).includes_our_hosts());
        }
        let only_for_one = "Host a\n  Include ~/.ssh/keymanager.conf\n";
        assert!(!Document::parse(only_for_one).includes_our_hosts());
    }

    #[test]
    fn host_is_added_once_and_then_changed() {
        let mut document = Document::parse("");
        let put = |document: &mut Document, address, port| {
            let options = [("HostName", Some(address)), ("Port", port)];
            document.put_host("web", &options).unwrap();
            document.to_string()
        };
        let text = put(&mut document, "a", Some("1"));
        assert_eq!(text, "Host web\n  HostName a\n  Port 1\n");
        let text = put(&mut document, "b", None);
        assert_eq!(text, "Host web\n  HostName b\n");
        assert!(document.names_host("WEB") && !document.names_host("we"));
    }

    #[test]
    fn every_value_is_read_back_as_it_was_set() {
        let letters = ['a', '=', '\'', '#', ' ', '\\'];
        let mut values = vec![String::new()];
        for start in 0..1 + 6 + 36 {
            let longer = letters.map(|letter| format!("{}{letter}", values[start]));
            values.extend(longer);
        }
        // Quotes around the whole value mean the same as none.
        values.retain(|value| {
            let value = value.trim();
            !(value.starts_with('\'') && value.ends_with('\'') && value.len() > 1)
        });
        for line in [
            "",
            "X",
            "X=",
            "X #",
            "X=#",
            "X = #c",
            "X=b #c",
            "X 'b'#",
            "X \"b\" #c",
        ] {
            for option in ["User", "IdentityFile", "ProxyCommand"] {
                let text = format!("Host a\n{}\nHost b\n  User c\n", line.replace('X', option));
                for value in &values {
                    let mut document = Document::parse(&text);
                    if document.set("a", option, value).is_err() {
                        let is_command = option == "ProxyCommand";
                        let value = value.trim();
                        assert!(value.is_empty() || is_command && value.starts_with('='));
                        assert_eq!(document.to_string(), text);
                        continue;
                    }
                    let read = Document::parse(&document.to_string());
                    let found = read.host("a").unwrap();
                    let context = format!("`{value}` in `{line}`: {document}");
                    assert_eq!(found.get(option), Some(value.trim()), "{context}");
                    assert_eq!(read.host("b").unwrap().get("User"), Some("c"), "{context}");
                }
            }
        }
    }

    #[test]
    fn commands_may_have_quotes_that_are_closed() {
        let set = |option: &str, value: &str| {
            let mut document = Document::parse("Host a\n");
            document.set("a", option, value)?;
            Ok(document.host("a").unwrap().get(option).unwrap().to_owned())
        };
        for command in [
            r#"ssh -W "[%h]:%p" gate"#,
            r#"sh -c "echo \"a b\" 'c'""#,
            r#"echo "it's" '"' \""#,
        ] {
            for option in ["ProxyCommand", "localcommand"] {
                assert_eq!(set(option, command).as_deref(), Ok(command));
            }
            let expected = EditError::InvalidValue(command.to_owned());
            assert_eq!(set("User", command), Err(expected));
        }
        for command in [
            r#"echo "a"#,
            r#"echo "a\""#,
            r#"echo '"'""#,
            "echo \"a\nb\"",
        ] {
            let expected = EditError::InvalidValue(command.to_owned());
            assert_eq!(set("ProxyCommand", command), Err(expected));
        }
    }

    #[test]
    fn unedited_documents_are_unchanged() {
        for text in [
            SAMPLE,
            "",
            "\n",
            "Host a\r\n  User b\r\n",
            "=\n\"\n#",
            "Host",
        ] {
            assert_eq!(Document::parse(text).to_string(), text);
        }
    }

    /// Feeds pseudo-random lines made from meaningful fragments to the parser.
    #[test]
    fn unedited_random_documents_are_unchanged() {
        const PARTS: [&str; 15] = [
            "Host", "Match", "User", " ", "\t", "=", "\"", "#", "*", "é", "\n", "\r\n", "x", "!",
            "'",
        ];
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        for _ in 0..5000 {
            let mut text = String::new();
            for _ in 0..30 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                text += PARTS[(state % 15) as usize];
            }
            let document = Document::parse(&text);
            let _ = (document.sections(), to_home_manager(&document));
            assert_eq!(document.to_string(), text);
        }
    }

    #[test]
    fn get_ignores_the_trailing_comment() {
        let host = Document::parse(SAMPLE).host("build").unwrap();
        assert_eq!(host.get("hostname"), Some("build.example.org"));
    }

    #[test]
    fn get_removes_quotes() {
        let host = Document::parse(SAMPLE).host("build").unwrap();
        assert_eq!(host.get("IdentityFile"), Some("~/.ssh/my key"));
    }

    #[test]
    fn single_quotes_are_understood() {
        let text = "Include 'a b' c\nHost 'x'\n  IdentityFile '/my #\" key' # it's mine\n";
        let document = Document::parse(text);
        assert_eq!(document.includes()[0].1, ["a b", "c"]);
        let host = document.host("x").unwrap();
        assert_eq!(host.get("IdentityFile"), Some("/my #\" key"));
    }

    #[test]
    fn option_without_a_value_gets_one_on_its_own_line() {
        for (line, expected) in [
            ("User", "User me"),
            ("User=", "User= me"),
            ("User   # none", "User me   # none"),
        ] {
            let mut document = Document::parse(&format!("Host a\n  {line}\n  Port 1\n"));
            document.set("a", "User", "me").unwrap();
            let expected = format!("Host a\n  {expected}\n  Port 1\n");
            assert_eq!(document.to_string(), expected);
        }
    }

    #[test]
    fn several_values_are_added_only_where_all_count() {
        let mut document = Document::parse("Host a\n");
        for (option, value) in [
            ("LocalForward", "1 a:1"),
            ("LocalForward", "2 a:2"),
            ("User", "x"),
            ("User", "y"),
            ("IdentityFile", "/home/o'brien/id"),
        ] {
            document.add_value("a", option, value).unwrap();
        }
        assert_eq!(
            document.to_string(),
            "Host a\n  LocalForward 1 a:1\n  LocalForward 2 a:2\n  User y\n  \
             IdentityFile \"/home/o'brien/id\"\n"
        );
    }

    #[test]
    fn values_with_a_number_sign_survive() {
        for (option, value, written) in [
            ("User", "#me", "\"#me\""),
            ("User", "me\t#1", "\"me\t#1\""),
            ("User", "me#1", "me#1"),
            ("RemoteCommand", "#x 'a' #b", "#x 'a' #b"),
        ] {
            let mut document = Document::parse("Host a\n");
            document.set("a", option, value).unwrap();
            assert_eq!(
                document.to_string(),
                format!("Host a\n  {option} {written}\n")
            );
            assert_eq!(document.host("a").unwrap().get(option), Some(value));
        }
    }

    #[test]
    fn commands_are_read_as_they_are() {
        let command = "\"/my ssh\" -W %h:%p x #1 \"y\"";
        let mut document = Document::parse(&format!("Host a\n  ProxyCommand {command}\n"));
        assert_eq!(
            document.host("a").unwrap().get("ProxyCommand"),
            Some(command)
        );
        // Nothing of the old one stays.
        document.set("a", "proxycommand", "new").unwrap();
        assert_eq!(document.to_string(), "Host a\n  ProxyCommand new\n");
    }

    #[test]
    fn option_that_is_switched_off_stays_with_its_host() {
        let text = "Host a\n  User x\n  # Port 22\n# About b\nHost b\n  User y\n";
        let mut document = Document::parse(text);
        document.remove_host("b").unwrap();
        assert_eq!(document.to_string(), "Host a\n  User x\n  # Port 22\n");
    }

    #[test]
    fn set_replaces_only_the_value() {
        let text = edited(|d| d.set("build", "HostName", "new.example.org").unwrap());
        assert_eq!(text, SAMPLE.replace("build.example.org", "new.example.org"));
    }

    #[test]
    fn set_adds_a_missing_option_with_matching_indentation() {
        let text = edited(|d| d.set("build", "Port", "2222").unwrap());
        assert_eq!(
            text,
            SAMPLE.replace("FutureOption yes\n", "FutureOption yes\n\tPort 2222\n")
        );
    }

    #[test]
    fn changing_the_first_key_file_keeps_the_others() {
        let mut document = Document::parse("Host a\n  IdentityFile x\n  IdentityFile y\n");
        document.set_first("a", "identityfile", "z").unwrap();
        assert_eq!(
            document.to_string(),
            "Host a\n  IdentityFile z\n  IdentityFile y\n"
        );
        document.unset_first("a", "IdentityFile").unwrap();
        assert_eq!(document.to_string(), "Host a\n  IdentityFile y\n");
    }

    #[test]
    fn set_rejects_values_that_would_add_a_line() {
        let mut document = Document::parse(SAMPLE);
        let result = document.set("build", "User", "me\nProxyCommand evil");
        assert!(matches!(result, Err(EditError::InvalidValue(_))));
    }

    #[test]
    fn set_rejects_section_headers() {
        let mut document = Document::parse(SAMPLE);
        let result = document.set("build", "Host", "other");
        assert!(matches!(result, Err(EditError::InvalidOption(_))));
    }

    #[test]
    fn unset_removes_only_the_line_with_the_option() {
        let text = edited(|d| assert!(d.unset("build", "user").unwrap()));
        assert_eq!(text, SAMPLE.replacen("\tUser me\n", "", 1));
    }

    #[test]
    fn add_host_goes_before_general_sections() {
        let text = edited(|d| d.add_host("web").unwrap());
        assert_eq!(
            text,
            SAMPLE.replace("Host *.example.org", "Host web\n\nHost *.example.org")
        );
    }

    #[test]
    fn add_host_goes_before_a_section_that_names_it_among_others() {
        let mut document = Document::parse("Host x\n\nHost a b\n  User old\n");
        document.add_host("b").unwrap();
        assert_eq!(
            document.to_string(),
            "Host x\n\nHost b\n\nHost a b\n  User old\n"
        );
    }

    #[test]
    fn add_host_works_in_a_file_without_final_line_break() {
        let mut document = Document::parse("Host a\n  User b");
        document.add_host("c").unwrap();
        document.set("c", "User", "d").unwrap();
        assert_eq!(
            document.to_string(),
            "Host a\n  User b\n\nHost c\n  User d\n"
        );
    }

    #[test]
    fn add_host_rejects_options_and_patterns() {
        for name in ["-oProxyCommand=x", "a b", "*", ""] {
            assert!(Document::default().add_host(name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn remove_host_takes_its_comment_along_and_nothing_else() {
        let text = edited(|d| {
            d.remove_host("build").unwrap();
        });
        let start = SAMPLE.find("# The build server").unwrap();
        let end = SAMPLE.find("Host *.example.org").unwrap();
        assert_eq!(text, format!("{}{}", &SAMPLE[..start], &SAMPLE[end..]));
    }

    #[test]
    fn removing_an_added_host_restores_the_file() {
        let text = edited(|d| {
            d.add_host("web").unwrap();
            d.set("web", "User", "me").unwrap();
            d.remove_host("web").unwrap();
        });
        assert_eq!(text, SAMPLE);
    }

    #[test]
    fn exec_criteria_are_recognised() {
        assert!(Document::parse(SAMPLE).runs_programs());
    }

    #[test]
    fn home_manager_places_general_sections_after_specific_ones() {
        let nix = to_home_manager(&Document::parse(SAMPLE));
        let expected = r#""Host *.example.org" = lib.hm.dag.entryAfter [ "Host build" ] {"#;
        assert!(nix.contains(expected), "{nix}");
    }

    #[test]
    fn home_manager_keeps_the_order_of_sections_that_share_a_host() {
        let nix = to_home_manager(&Document::parse("Host a b\nHost c\nHost b\n"));
        assert!(
            nix.contains(r#""Host b" = lib.hm.dag.entryAfter [ "Host a b" ] {"#),
            "{nix}"
        );
        assert!(nix.contains(r#""Host c" = {"#), "{nix}");
    }

    #[test]
    fn home_manager_gets_the_time_in_the_agent() {
        let text = "Host a\n  AddKeysToAgent confirm 1h\n";
        let nix = to_home_manager(&Document::parse(text));
        assert!(nix.contains("AddKeysToAgent = \"confirm 1h\";"), "{nix}");
    }

    #[test]
    fn home_manager_strings_cannot_run_nix_code() {
        assert_eq!(nix_string(r#"a"${b}\"#), r#""a\"\${b}\\""#);
    }
}
