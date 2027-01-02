//! What this program did.

use super::{Page, Shared, finish_work};
use crate::cli::log::matches;
use crate::dates;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    callout, card, delete_buttons, description, dialog, loaded, page_header, search_field,
};
use crate::gui::worker::{Task, Work};
use crate::messages::printable;
use egui::{Grid, Ui};
use egui_phosphor::regular as icon;
use km_core::activity::{Entry, Kind, Log};

/// More lines would make the window slow, and nobody reads them.
const SHOWN: usize = 300;

#[derive(Default)]
pub struct Activity {
    entries: Option<Task<Result<Vec<Entry>, String>>>,
    filter: String,
    clearing: bool,
    work: Option<Work>,
}

impl Activity {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.entries = None;
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if finish_work(&mut self.work, shared) {
            self.entries = None;
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Activity",
            "What this program did, without any contents. The list stays on this computer.",
        );
        if !shared.settings.activity.enabled {
            let text = "The log is turned off, so nothing is added.";
            callout(ui, Tone::Warning, text);
            if ui.button("Open the settings").clicked() {
                shared.requested = Some(Page::Settings);
            }
        }
        let log = Log::new(shared.paths.activity_log());
        let task = self.entries.get_or_insert_with(|| {
            let log = log.clone();
            Task::spawn(ui.ctx(), move || {
                let mut entries = log.entries().map_err(|e| e.to_string())?;
                entries.retain(|entry| entry.kind == Kind::UserAction);
                Ok(entries)
            })
        });
        let Some(entries) = loaded(ui, task, "The list could not be read.") else {
            return;
        };
        let mut reload = false;
        ui.horizontal_wrapped(|ui| {
            let button = format!("{}  Refresh", icon::ARROWS_CLOCKWISE);
            reload = ui.button(button).clicked();
            let button = egui::Button::new(format!("{}  Clear", icon::TRASH));
            if ui.add_enabled(!entries.is_empty(), button).clicked() {
                self.clearing = true;
            }
            search_field(ui, &mut self.filter);
        });
        list(ui, entries, &self.filter);
        if reload {
            self.entries = None;
        }
        if self.clearing {
            self.confirm(ui, log);
        }
    }

    fn confirm(&mut self, ui: &Ui, log: Log) {
        let (dismissed, (cancel, clear)) = dialog(ui.ctx(), "clear-activity", 380.0, |ui| {
            ui.heading("Delete all entries?");
            ui.label("Your keys are not affected.");
            delete_buttons(ui, "Delete entries", true)
        });
        if clear {
            self.work = Some(Task::action(ui.ctx(), move || {
                log.clear()
                    .map(|()| "The activity log is empty.".to_owned())
                    .map_err(|e| e.to_string())
            }));
        }
        if clear || cancel || dismissed {
            self.clearing = false;
        }
    }
}

/// An entry where three columns have no space.
fn narrow_line(ui: &mut Ui, entry: &Entry) {
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        description(ui, dates::format_time(entry.time));
        let text = format!("{}: {}", entry.action, entry.subject);
        ui.add(egui::Label::new(printable(&text)).wrap());
    });
}

fn list(ui: &mut Ui, entries: &[Entry], filter: &str) {
    if entries.is_empty() {
        card(ui, "Nothing yet", |ui| {
            description(ui, "Creating, changing and using keys will appear here.");
        });
        return;
    }
    let found: Vec<_> = entries
        .iter()
        .rev()
        .filter(|entry| matches(entry, filter))
        .collect();
    if found.is_empty() {
        description(ui, "No entry contains this text.");
        return;
    }
    card(ui, "Newest first", |ui| {
        let text = egui::TextStyle::Body.resolve(ui.style()).size;
        if ui.available_width() < text * 42.0 {
            for entry in found.iter().take(SHOWN) {
                narrow_line(ui, entry);
            }
            return;
        }
        Grid::new("activity")
            .num_columns(3)
            .spacing([20.0, 6.0])
            .show(ui, |ui| {
                for entry in found.iter().take(SHOWN) {
                    description(ui, dates::format_time(entry.time));
                    ui.label(printable(&entry.action));
                    // Paths can be longer than the window.
                    let subject = printable(&entry.subject);
                    ui.add(egui::Label::new(&subject).truncate())
                        .on_hover_text(&subject);
                    ui.end_row();
                }
            });
        if found.len() > SHOWN {
            let text = format!(
                "{} older entries are not shown. Use the search, or `keymanager log show`.",
                found.len() - SHOWN
            );
            description(ui, text);
        }
    });
}
