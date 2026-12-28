//! `keymanager log`: what this program did.

use super::{Context, Exit};
use crate::dates;
use crate::messages::printable;
use anyhow::Result;
use clap::Subcommand;
use km_core::activity::{Entry, Log};
use km_core::settings::Settings;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show the entries, oldest first
    Show {
        /// Only entries that contain this text
        #[arg(long, value_name = "TEXT")]
        filter: Option<String>,
        /// Only this many of the newest entries
        #[arg(long, value_name = "NUMBER")]
        last: Option<usize>,
    },
    /// Delete all entries
    Clear,
}

/// Whether an entry contains a text, in any case.
pub fn matches(entry: &Entry, filter: &str) -> bool {
    let filter = filter.trim().to_lowercase();
    [&entry.action, &entry.subject]
        .iter()
        .any(|text| text.to_lowercase().contains(&filter))
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    let log = Log::new(cx.paths.activity_log());
    match command {
        Command::Show { filter, last } => {
            let mut entries = log.entries()?;
            if let Some(filter) = filter {
                entries.retain(|entry| matches(entry, filter));
            }
            if let Some(last) = last {
                entries.drain(..entries.len().saturating_sub(*last));
            }
            let text: String = entries
                .iter()
                .map(|entry| {
                    let (action, subject) = (printable(&entry.action), printable(&entry.subject));
                    let time = dates::format_time(entry.time);
                    format!("{time}  {action}: {subject}\n")
                })
                .collect();
            cx.out.print(&entries, &text)?;
            if !Settings::load(&cx.paths.settings_file())?.activity.enabled {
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
