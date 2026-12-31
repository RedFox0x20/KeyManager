//! `keymanager settings`: the settings by their names.

use super::output::lines;
use super::{Context, Exit};
use crate::messages::printable;
use anyhow::Result;
use clap::Subcommand;
use km_core::settings::{Setting, SettingValue as Value, Settings};
use serde::Serialize;
use std::fmt::Write as _;

/// NAME is a name from `list`, such as `agent.forget_on_lock`.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// List all settings with their values, and what they do
    List,
    /// Print the value of a setting
    Get { name: String },
    /// Change a setting
    ///
    /// Everything else in the settings file stays, also your comments.
    Set {
        name: String,
        /// The value; several for a list, and none for an empty one
        #[arg(allow_hyphen_values = true)]
        value: Vec<String>,
    },
    /// Use the default of a setting again
    Unset { name: String },
    /// Print where the settings file is
    Path,
}

#[derive(Serialize)]
struct Row {
    name: &'static str,
    value: Option<Value>,
    default: Option<Value>,
    /// Whether it is in your settings file.
    own: bool,
    /// What it does.
    description: &'static str,
    /// What it can be, in words.
    values: String,
}

impl Row {
    fn new(setting: &Setting, now: &Settings, usual: &Settings, cx: &Context) -> Result<Self> {
        Ok(Self {
            name: setting.name,
            value: setting.get(now)?,
            default: setting.get(usual)?,
            own: setting.is_own(&cx.paths)?,
            description: setting.description,
            values: setting.values(),
        })
    }
}

/// A value as `set` takes it, with one line for each entry of a list.
fn plain(value: Option<&Value>) -> String {
    let word = |value: &Value| match value {
        Value::String(text) => format!("{}\n", printable(text)),
        other => format!("{other}\n"),
    };
    match value {
        Some(Value::Array(entries)) => entries.iter().map(word).collect(),
        Some(value) => word(value),
        None => String::new(),
    }
}

fn list(cx: &Context) -> Result<()> {
    let (now, usual) = (Settings::load(&cx.paths)?, Settings::usual(&cx.paths)?);
    let rows = Setting::ALL.iter();
    let rows: Vec<_> = rows
        .map(|setting| Row::new(setting, &now, &usual, cx))
        .collect::<Result<_>>()?;
    let text = lines(&rows, |text, row| {
        let value = row.value.as_ref().map(ToString::to_string);
        let value = value.map_or_else(|| "(not set)".to_owned(), |value| printable(&value));
        let note = if row.own { "  (yours)" } else { "" };
        writeln!(text, "{} = {value}{note}", row.name)?;
        writeln!(text, "    {} Can be {}.", row.description, row.values)
    });
    cx.out.print(&rows, &text)
}

fn show(setting: &Setting, now: &Settings, cx: &Context) -> Result<()> {
    let row = Row::new(setting, now, &Settings::usual(&cx.paths)?, cx)?;
    let text = plain(row.value.as_ref());
    let is_empty = text.is_empty();
    cx.out.print(row, &text)?;
    if is_empty {
        cx.message(&format!("{} is not set.", setting.name));
    }
    Ok(())
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    match command {
        Command::List => list(cx)?,
        Command::Get { name } => show(&Setting::find(name)?, &Settings::load(&cx.paths)?, cx)?,
        Command::Set { name, value } => {
            let setting = Setting::find(name)?;
            show(&setting, &setting.change(&cx.paths, value)?, cx)?;
        }
        Command::Unset { name } => {
            let setting = Setting::find(name)?;
            show(&setting, &setting.unset(&cx.paths)?, cx)?;
        }
        Command::Path => cx.out.file(&cx.paths.settings_file())?,
    }
    Ok(Exit::Success)
}
