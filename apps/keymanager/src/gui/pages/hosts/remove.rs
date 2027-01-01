//! Removing a host from the SSH configuration.

use crate::activity::record;
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::pages::Shared;
use crate::gui::widgets::{delete_buttons, description, item_title, loaded};
use crate::gui::worker::Task;
use crate::messages::{printable, printable_lines};
use egui::{RichText, Ui};
use km_ssh::config::Document;
use km_ssh::config_file::ConfigFile;
use std::path::{Path, PathBuf};

/// A configuration file without one of its hosts. Nothing is written yet.
#[derive(Clone)]
struct Plan {
    file: ConfigFile,
    text: String,
    removed: String,
}

fn plan(path: &Path, host: &str) -> Result<Plan, String> {
    let file = ConfigFile::open(path).map_err(|error| error.to_string())?;
    if file.is_managed() {
        return Err(format!(
            "{} is read-only, so the host cannot be removed here. Remove it where that file is \
             made.",
            path.display()
        ));
    }
    let mut document = Document::parse(file.text());
    let removed = document.remove_host(host).map_err(|e| e.to_string())?;
    Ok(Plan {
        text: document.to_string(),
        file,
        removed,
    })
}

/// The question whether to remove a host.
pub(super) struct Remove {
    host: String,
    file: PathBuf,
    plan: Task<Result<Plan, String>>,
}

impl Remove {
    pub(super) fn new(ui: &Ui, host: &str, file: &Path) -> Self {
        let (name, path) = (host.to_owned(), file.to_owned());
        Self {
            host: host.to_owned(),
            file: file.to_owned(),
            plan: Task::spawn(ui.ctx(), move || plan(&path, &name)),
        }
    }
}

pub(super) fn dialog(ui: &Ui, dialogs: &mut Dialogs<Remove>, shared: &Shared) {
    dialogs.show(ui.ctx(), "remove-host", 480.0, |ui, remove| {
        ui.heading(format!("Remove {}?", printable(&remove.host)));
        ui.label(
            "This removes the host from your SSH configuration. Nothing changes on the server, \
             and your keys stay.",
        );
        let plan = loaded(ui, &mut remove.plan, "The configuration could not be read.");
        if let Some(plan) = plan {
            item_title(ui, "Lines to remove");
            let text = RichText::new(printable_lines(plan.removed.trim_end())).monospace();
            ui.add(egui::Label::new(text).wrap());
            description(ui, format!("In {}", remove.file.display()));
        }
        match (delete_buttons(ui, "Remove host", plan.is_some()), plan) {
            ((true, _), _) => Action::Close,
            ((_, true), Some(plan)) => {
                let Plan { mut file, text, .. } = plan.clone();
                let (host, paths) = (remove.host.clone(), shared.paths.clone());
                Action::Run(Task::action(ui.ctx(), move || {
                    file.save(&text).map_err(|error| error.to_string())?;
                    record(&paths, "Removed a host from the SSH configuration", &host);
                    Ok(format!(
                        "Removed {}. The file was copied to the folder backups first.",
                        printable(&host)
                    ))
                }))
            }
            _ => Action::None,
        }
    });
}
