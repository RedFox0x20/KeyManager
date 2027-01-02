//! How a command is written down.

use std::ffi::OsStr;
use std::fmt;

/// What stands for a secret. It has no quotes, unlike an argument with this text.
pub(super) const HIDDEN: &str = "[hidden]";

/// A piece of an argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Part {
    Text(String),
    Hidden,
}

/// An argument. A shell joins pieces that follow each other without a space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Word(pub(super) Vec<Part>);

impl Word {
    pub(super) fn text(text: &str) -> Self {
        Self(vec![Part::Text(text.to_owned())])
    }

    pub(super) fn hidden() -> Self {
        Self(vec![Part::Hidden])
    }
}

impl fmt::Display for Word {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for part in &self.0 {
            match part {
                Part::Hidden => f.write_str(HIDDEN)?,
                // Nothing to say beside a hidden part.
                Part::Text(text) if text.is_empty() && self.0.len() > 1 => {}
                Part::Text(text) => f.write_str(&quote(text))?,
            }
        }
        Ok(())
    }
}

/// Writes a text so that a POSIX shell takes it as one word, and as nothing else.
pub(super) fn quote(text: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !text.is_empty() && text.chars().all(is_plain) {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// Like [`quote`], for the first word, where `a=b` would set a variable.
pub(super) fn quote_program(program: &str) -> String {
    if program.contains('=') {
        format!("'{}'", program.replace('\'', r"'\''"))
    } else {
        quote(program)
    }
}

/// The path or name of a program. The one that means this same process would mean the
/// shell to everybody else.
pub(super) fn program(program: &OsStr) -> String {
    if program == "/proc/self/exe"
        && let Ok(own) = std::env::current_exe()
    {
        let own = own.to_string_lossy();
        // After an update, the file has another name.
        return own.strip_suffix(" (deleted)").unwrap_or(&own).to_owned();
    }
    program.to_string_lossy().into_owned()
}
