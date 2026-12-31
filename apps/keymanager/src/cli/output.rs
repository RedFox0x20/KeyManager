//! Results for people and for scripts.

use super::exit::Exit;
use super::rows;
use crate::messages::{clean_lines, printable, printable_lines, tell, write_stdout};
use crate::new_keys;
use anyhow::Result;
use km_core::algorithm::{CertAlgorithm, PgpProfile, SshAlgorithm, Strength};
use km_core::settings::Defaults;
use km_platform::tools::Tool;
use serde::Serialize;
use std::fmt::{self, Write as _};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Version of the JSON format. Adding fields does not change it; removing or
/// renaming them does.
const JSON_VERSION: u32 = 1;

#[derive(Serialize)]
struct Document<T> {
    version: u32,
    data: T,
}

/// A line on standard error for scripts.
#[derive(Serialize)]
struct Message<'a> {
    version: u32,
    message: &'a str,
}

/// The last line on standard error for scripts, if a command failed.
#[derive(Serialize)]
struct Failure<'a> {
    version: u32,
    error: Problem<'a>,
}

#[derive(Serialize)]
struct Problem<'a> {
    message: &'a str,
    /// The exit code.
    code: u8,
}

/// Shows something for scripts in one line on standard error.
fn tell_json(data: &impl Serialize) {
    // Texts and numbers can always be written.
    if let Ok(line) = serde_json::to_string(data) {
        tell(&line);
    }
}

#[derive(Serialize)]
struct AlgorithmRow {
    purpose: &'static str,
    id: &'static str,
    name: &'static str,
    strength: Strength,
    default: bool,
    note: &'static str,
}

#[derive(Serialize)]
struct ToolRow<'a> {
    name: &'a str,
    version: Option<&'a str>,
    post_quantum: Option<bool>,
}

/// Whether the error only means that nobody reads our output any more.
pub fn is_closed_pipe(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
}

/// The text for a list, to which `write` adds a line or more for each item.
pub fn lines<T>(
    items: impl IntoIterator<Item = T>,
    mut write: impl FnMut(&mut String, T) -> fmt::Result,
) -> String {
    let mut text = String::new();
    for item in items {
        // Writing to a string cannot fail.
        let _ = write(&mut text, item);
    }
    text
}

/// Counts bytes without keeping them.
#[derive(Default)]
struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0 += buffer.len();
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The data as JSON. It can hold secrets, so the size is found out first:
/// growing the text would leave copies behind.
fn to_json(data: &impl Serialize) -> serde_json::Result<Zeroizing<Vec<u8>>> {
    let document = Document {
        version: JSON_VERSION,
        data,
    };
    let mut size = Counter::default();
    serde_json::to_writer_pretty(&mut size, &document)?;
    let mut json = Zeroizing::new(Vec::with_capacity(size.0 + 1));
    serde_json::to_writer_pretty(&mut *json, &document)?;
    json.push(b'\n');
    Ok(json)
}

/// The text without control characters, also without other copies.
fn to_text(text: &str) -> Zeroizing<String> {
    let size = clean_lines(text).map(char::len_utf8).sum();
    let mut clean = Zeroizing::new(String::with_capacity(size));
    clean.extend(clean_lines(text));
    clean
}

/// Prints results in the format the user asked for.
pub struct Output {
    json: bool,
}

impl Output {
    pub const fn new(json: bool) -> Self {
        Self { json }
    }

    pub const fn is_json(&self) -> bool {
        self.json
    }

    /// Tells the user something apart from the result.
    pub fn message(&self, text: &str) {
        let message = &printable_lines(text);
        if self.json {
            let version = JSON_VERSION;
            tell_json(&Message { version, message });
        } else {
            tell(message);
        }
    }

    /// Tells why the command fails. The reason can contain text from a server or
    /// another program.
    pub fn error(&self, reason: &str, exit: Exit) {
        let message = &printable_lines(reason);
        if self.json {
            tell_json(&Failure {
                version: JSON_VERSION,
                error: Problem {
                    message,
                    code: exit as u8,
                },
            });
        } else {
            tell(&format!("error: {message}"));
        }
    }

    /// Prints bytes unchanged.
    // An unused `self` does no harm, and keeps all output in this one place.
    #[expect(clippy::unused_self, reason = "all output goes through this type")]
    pub fn raw(&self, bytes: &[u8]) -> Result<()> {
        Ok(write_stdout(bytes)?)
    }

    /// Prints the data as JSON, or else the text without control characters.
    /// Both can be secret.
    pub fn print(&self, data: impl Serialize, text: &str) -> Result<()> {
        if self.json {
            // Writing directly would hide the kind of an I/O error inside a JSON
            // error.
            self.raw(&to_json(&data)?)
        } else {
            self.raw(to_text(text).as_bytes())
        }
    }

    /// Prints a text that stays as it is, for example an exported key.
    pub fn text(&self, text: &str) -> Result<()> {
        self.print(rows::Text { text }, text)
    }

    /// Says where the result is.
    pub fn file(&self, file: &Path) -> Result<()> {
        self.print(rows::File { file }, &format!("{}\n", file.display()))
    }

    /// Says where the results are.
    pub fn files(&self, files: &[PathBuf]) -> Result<()> {
        let text = lines(files, |text, file| {
            writeln!(text, "{}", printable(&file.display().to_string()))
        });
        self.print(rows::Files { files }, &text)
    }

    pub fn algorithms(&self, defaults: &Defaults) -> Result<()> {
        let mut rows = Vec::new();
        macro_rules! add {
            ($purpose:literal, $catalogue:ident, $default:expr) => {
                rows.extend($catalogue::ALL.iter().map(|a| AlgorithmRow {
                    purpose: $purpose,
                    id: a.id(),
                    name: a.label(),
                    strength: a.strength(),
                    default: *a == $default,
                    note: a.note(),
                }));
            };
        }
        add!("ssh", SshAlgorithm, new_keys::ssh(defaults).algorithm);
        add!("openpgp", PgpProfile, new_keys::pgp(defaults).algorithm);
        add!("certificate", CertAlgorithm, defaults.certificate);

        let text = lines(&rows, |text, row| {
            writeln!(
                text,
                "{} {:<12} {:<18} {:<13} {}",
                if row.default { '*' } else { ' ' },
                row.purpose,
                row.id,
                row.strength.label(),
                row.note
            )
        });
        self.print(&rows, &text)
    }

    pub fn tools(&self, tools: &[Tool]) -> Result<()> {
        let rows: Vec<_> = tools
            .iter()
            .map(|tool| ToolRow {
                name: tool.name,
                version: tool.version.as_deref(),
                post_quantum: tool.post_quantum,
            })
            .collect();
        let text = lines(&rows, |text, row| {
            let support = match row.post_quantum {
                Some(true) => " (post-quantum keys supported)",
                Some(false) => " (no post-quantum keys)",
                None => "",
            };
            let version = row.version.unwrap_or("not installed");
            writeln!(text, "{:<9} {version}{support}", row.name)
        });
        self.print(&rows, &text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printed_secrets_leave_no_copies() {
        // Every kind of character that takes another space when it is written.
        let secret = "line\r\n\u{1b}[2J\ré \"\\ \u{85}".repeat(500);
        let json = to_json(&secret).unwrap();
        // A buffer that had to grow has more space than it needs.
        assert_eq!(json.capacity(), json.len());
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(value["data"], secret);
        let text = to_text(&secret);
        assert_eq!(text.capacity(), text.len());
        assert_eq!(*text, crate::messages::printable_lines(&secret));
        assert!(text.starts_with("line\n\u{fffd}[2J\u{fffd}é"));
    }
}
