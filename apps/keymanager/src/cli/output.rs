//! Results for people and for scripts.

use crate::messages::clean_lines;
use anyhow::Result;
use km_core::algorithm::{CertAlgorithm, PgpProfile, SshAlgorithm, Strength};
use km_core::settings::{Defaults, Settings};
use km_platform::tools::Tool;
use serde::Serialize;
use std::fmt::{self, Write as _};
use std::io::{self, Write};
use std::path::Path;
use zeroize::Zeroizing;

/// Version of the JSON format. Adding fields does not change it; removing or
/// renaming them does.
const JSON_VERSION: u32 = 1;

#[derive(Serialize)]
struct Document<T> {
    version: u32,
    data: T,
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

    /// Prints bytes unchanged.
    // An unused `self` does no harm, and keeps all output in this one place.
    #[expect(clippy::unused_self, reason = "all output goes through this type")]
    pub fn raw(&self, bytes: &[u8]) -> Result<()> {
        let mut stdout = io::stdout().lock();
        stdout.write_all(bytes)?;
        stdout.flush()?;
        Ok(())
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

    pub fn path(&self, path: &Path) -> Result<()> {
        self.print(path, &format!("{}\n", path.display()))
    }

    pub fn settings(&self, settings: &Settings) -> Result<()> {
        self.print(settings, &settings.to_toml()?)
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
        add!("ssh", SshAlgorithm, defaults.ssh);
        add!("openpgp", PgpProfile, defaults.pgp);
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
