//! What the user did, and which programs were started for it.

use super::{Page, Shared, finish_work};
use crate::cli::log::matches;
use crate::dates;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    badge, callout, card, delete_buttons, description, dialog, loaded, page_header, search_field,
};
use crate::gui::worker::{Task, Work};
use crate::messages::{printable, printable_lines};
use egui::{Label, RichText, TextStyle, Ui};
use egui_phosphor::regular as icon;
use km_core::activity::{Entry, Kind, Log};
use std::collections::BTreeSet;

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
            "What you did, and which programs were started for it. Passwords are left out, and the \
             list stays on this computer.",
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
            Task::spawn(ui.ctx(), move || log.entries().map_err(|e| e.to_string()))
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
        list(
            ui,
            entries,
            &self.filter,
            &mut shared.settings.activity.hidden,
        );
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

const fn tone(kind: Kind) -> Tone {
    match kind {
        Kind::UserAction => Tone::Good,
        Kind::Command => Tone::Info,
        Kind::Discovery => Tone::Neutral,
    }
}

const fn explain(kind: Kind) -> &'static str {
    match kind {
        Kind::UserAction => "What you did with Key Manager",
        Kind::Command => "Programs that carried something out",
        Kind::Discovery => "Programs that only looked something up",
    }
}

/// Switches for the types, each with the number of its entries.
fn type_filter(ui: &mut Ui, found: &[&Entry], hidden: &mut BTreeSet<String>) {
    ui.horizontal_wrapped(|ui| {
        for kind in Kind::ALL {
            let count = found.iter().filter(|entry| entry.kind == kind).count();
            let mut is_shown = !hidden.contains(kind.id());
            let text = format!("{} ({count})", kind.label());
            let switch = ui.checkbox(&mut is_shown, text);
            if switch.on_hover_text(explain(kind)).changed() {
                if is_shown {
                    hidden.remove(kind.id());
                } else {
                    hidden.insert(kind.id().to_owned());
                }
            }
        }
    });
}

/// What happened. A command is complete, and can have several lines.
fn what(ui: &mut Ui, entry: &Entry) {
    let text = match entry.kind {
        Kind::UserAction => {
            RichText::new(printable(&format!("{}: {}", entry.action, entry.subject)))
        }
        Kind::Command | Kind::Discovery => {
            RichText::new(printable_lines(&entry.subject)).monospace()
        }
    };
    ui.add(Label::new(text).wrap());
}

/// The width that this text needs.
fn width(ui: &Ui, text: &str, style: &TextStyle) -> f32 {
    let font = style.resolve(ui.style());
    let color = ui.visuals().text_color();
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, color);
    galley.size().x
}

fn rows(ui: &mut Ui, entries: &[&Entry]) {
    let gap = 16.0;
    let widest = |texts: &mut dyn Iterator<Item = String>, style| {
        texts.fold(0.0_f32, |most, text| most.max(width(ui, &text, style)))
    };
    let mut times = entries.iter().map(|entry| dates::format_time(entry.time));
    let times = widest(&mut times, &TextStyle::Body) + gap;
    let mut kinds = Kind::ALL.iter().map(|kind| kind.label().to_owned());
    // With the margins of the tag.
    let kinds = widest(&mut kinds, &TextStyle::Small) + 16.0 + gap;
    let text = TextStyle::Body.resolve(ui.style()).size;
    let is_wide = ui.available_width() > times + kinds + text * 24.0;
    ui.spacing_mut().item_spacing.y = 8.0;
    for entry in entries {
        let time = dates::format_time(entry.time);
        if !is_wide {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal_wrapped(|ui| {
                    badge(ui, tone(entry.kind), entry.kind.label());
                    description(ui, time);
                });
                what(ui, entry);
            });
            continue;
        }
        ui.horizontal_top(|ui| {
            // Nothing here is clicked, so the lines can be as high as their text.
            ui.spacing_mut().interact_size.y = 0.0;
            ui.spacing_mut().item_spacing.x = 0.0;
            let left = ui.cursor().left();
            description(ui, time);
            ui.add_space(left + times - ui.cursor().left());
            badge(ui, tone(entry.kind), entry.kind.label());
            ui.add_space(left + times + kinds - ui.cursor().left());
            ui.vertical(|ui| what(ui, entry));
        });
    }
}

fn list(ui: &mut Ui, entries: &[Entry], filter: &str, hidden: &mut BTreeSet<String>) {
    if entries.is_empty() {
        card(ui, "Nothing yet", |ui| {
            description(ui, "Creating, changing and using keys will appear here.");
        });
        return;
    }
    let newest_first = entries.iter().rev();
    let mut found: Vec<_> = newest_first
        .filter(|entry| matches(entry, filter))
        .collect();
    type_filter(ui, &found, hidden);
    if found.is_empty() {
        description(ui, "No entry contains this text.");
        return;
    }
    found.retain(|entry| !hidden.contains(entry.kind.id()));
    if found.is_empty() {
        description(ui, "All of these entries have a type that is switched off.");
        return;
    }
    card(ui, "Newest first", |ui| {
        rows(ui, &found[..found.len().min(SHOWN)]);
        if found.len() > SHOWN {
            let text = format!(
                "{} older entries are not shown. Use the search, or `keymanager log show`.",
                found.len() - SHOWN
            );
            description(ui, text);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::Pages;
    use crate::gui::pages::testing::{open, wait};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable as _;
    use km_platform::paths::Paths;

    fn page(dir: &tempfile::TempDir) -> Harness<'static, Pages> {
        let paths = Paths::below(dir.path());
        let log = Log::new(paths.activity_log());
        log.record("Created an SSH key", "web").unwrap();
        log.record_command(Kind::Command, "ssh-keygen -C 'a\nb' -f /tmp/web")
            .unwrap();
        for host in ["web", "db"] {
            log.record_command(Kind::Discovery, &format!("ssh -G {host}"))
                .unwrap();
        }
        let mut harness = open(Page::Activity, paths);
        wait(&mut harness, |h| h.query_by_label("Command (1)").is_some());
        harness
    }

    fn shows(harness: &Harness<'_, Pages>, text: &str) -> bool {
        harness.query_by_label(text).is_some()
    }

    #[test]
    fn lookups_appear_only_when_they_are_switched_on() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = page(&dir);
        assert!(shows(&harness, "Created an SSH key: web"));
        // The whole command, with its lines.
        assert!(shows(&harness, "ssh-keygen -C 'a\nb' -f /tmp/web"));
        assert!(!shows(&harness, "ssh -G web"));
        harness.get_by_label("Discovery (2)").click();
        harness.run_steps(3);
        assert!(shows(&harness, "ssh -G web"));
        harness.get_by_label("Command (1)").click();
        harness.run_steps(3);
        assert!(!shows(&harness, "ssh-keygen -C 'a\nb' -f /tmp/web"));
        let hidden = &harness.state().shared.settings.activity.hidden;
        assert_eq!(*hidden, BTreeSet::from(["command".to_owned()]));
    }

    #[test]
    fn numbers_follow_the_search() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = page(&dir);
        "db".clone_into(&mut harness.state_mut().activity.filter);
        harness.run_steps(3);
        assert!(shows(&harness, "Discovery (1)") && shows(&harness, "User action (0)"));
        assert!(shows(
            &harness,
            "All of these entries have a type that is switched off."
        ));
    }
}
