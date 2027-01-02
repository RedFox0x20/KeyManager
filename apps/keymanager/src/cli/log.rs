//! `keymanager log`: what this program did.

use super::output::lines;
use super::rows::known;
use super::{Context, Exit};
use crate::dates;
use crate::messages::{printable, printable_lines};
use anyhow::Result;
use clap::{Subcommand, ValueEnum};
use km_core::activity::{Entry, Kind, Log};
use km_core::settings::Settings;
use serde::Serialize;
use std::fmt::Write as _;

/// The kinds of entries, as arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Type {
    /// What you did
    UserAction,
    /// Programs that were started to carry something out
    Command,
    /// Programs that were started to look something up
    Discovery,
}

impl From<Type> for Kind {
    fn from(kind: Type) -> Self {
        match kind {
            Type::UserAction => Self::UserAction,
            Type::Command => Self::Command,
            Type::Discovery => Self::Discovery,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show what you did and which programs were started for it, oldest first
    ///
    /// Passwords in commands are replaced by `[hidden]`.
    Show {
        /// Only entries that contain this text
        #[arg(long, value_name = "TEXT")]
        filter: Option<String>,
        /// Only entries of this type; can be given several times. Without it, programs
        /// that only look something up are left out
        #[arg(long = "type", value_name = "TYPE")]
        types: Vec<Type>,
        /// Only this many of the newest entries
        #[arg(long, value_name = "NUMBER")]
        last: Option<usize>,
    },
    /// Delete all entries
    Clear,
}

#[derive(Serialize)]
struct Row<'a> {
    time: u64,
    r#type: Kind,
    action: &'a str,
    /// What it was done with.
    subject: Option<&'a str>,
}

impl<'a> From<&'a Entry> for Row<'a> {
    fn from(entry: &'a Entry) -> Self {
        Self {
            time: entry.time,
            r#type: entry.kind,
            action: &entry.action,
            subject: known(&entry.subject),
        }
    }
}

/// Whether an entry contains a text, in any case.
pub fn matches(entry: &Entry, filter: &str) -> bool {
    let filter = filter.trim().to_lowercase();
    [&entry.action, &entry.subject]
        .iter()
        .any(|text| text.to_lowercase().contains(&filter))
}

/// The line for an entry. Further lines of a command are indented, so that they cannot
/// look like entries of their own.
fn line(entry: &Entry) -> String {
    let subject = match entry.kind {
        Kind::UserAction => printable(&entry.subject),
        Kind::Command | Kind::Discovery => printable_lines(&entry.subject).replace('\n', "\n    "),
    };
    let time = dates::format_time(entry.time);
    format!("{time}  {}: {subject}", printable(&entry.action))
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    let log = Log::new(cx.paths.activity_log());
    match command {
        Command::Show {
            filter,
            types,
            last,
        } => {
            let mut entries = log.entries()?;
            if let Some(filter) = filter {
                entries.retain(|entry| matches(entry, filter));
            }
            let lookups = |entry: &&Entry| entry.kind == Kind::Discovery;
            let left_out = if types.is_empty() {
                entries.iter().filter(lookups).count()
            } else {
                0
            };
            entries.retain(|entry| match &types[..] {
                [] => entry.kind != Kind::Discovery,
                types => types.iter().any(|&kind| Kind::from(kind) == entry.kind),
            });
            if let Some(last) = last {
                entries.drain(..entries.len().saturating_sub(*last));
            }
            let text = lines(&entries, |text, entry| writeln!(text, "{}", line(entry)));
            let rows: Vec<_> = entries.iter().map(Row::from).collect();
            cx.out.print(rows, &text)?;
            if left_out > 0 && !cx.out.is_json() {
                cx.message(&format!(
                    "{left_out} more only looked something up; `--type discovery` shows them."
                ));
            }
            if !Settings::load(&cx.paths)?.activity.enabled {
                cx.message("The log is turned off in the settings, so nothing is added.");
            }
        }
        Command::Clear => {
            cx.confirm("Delete all entries of the activity log?")?;
            log.clear()?;
            cx.message("The activity log is empty.");
        }
    }
    Ok(Exit::Success)
}
