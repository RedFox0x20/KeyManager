//! Offers what can be done with a file that was dropped on the window.

use super::commands::Intent;
use super::detect::FileKind;
use super::pages::{Page, Shared};
use super::widgets::dialog;
use super::worker::Task;
use crate::gui::widgets::item_title;
use egui::{Align2, FontId, RichText, Ui};
use egui_phosphor::regular as icon;
use std::io;
use std::path::{Path, PathBuf};

struct Offer {
    path: PathBuf,
    kind: Task<io::Result<FileKind>>,
    /// How many other files came with it.
    others: usize,
}

#[derive(Default)]
pub struct Dropped(Option<Offer>);

/// The private key next to a public one, if it is there.
fn private_key(public: &Path) -> Option<PathBuf> {
    let private = (public.extension()? == "pub").then(|| public.with_extension(""))?;
    private.is_file().then_some(private)
}

/// What can be done, the most likely first. The private key next to a public
/// one can be imported.
fn intents(kind: FileKind, path: &Path) -> Vec<Intent> {
    let mut intents = kind.intents().to_vec();
    if kind == FileKind::SshPublicKey && private_key(path).is_some() {
        intents.insert(0, Intent::ImportSshKey);
    }
    intents
}

/// The file that an action needs.
fn file_for(intent: Intent, kind: FileKind, path: PathBuf) -> PathBuf {
    let private = (intent == Intent::ImportSshKey && kind == FileKind::SshPublicKey)
        .then(|| private_key(&path));
    private.flatten().unwrap_or(path)
}

impl Dropped {
    /// Call this after the page was drawn: a page may take the file itself.
    pub fn show(&mut self, ui: &Ui, page: Page, shared: &mut Shared) {
        if ui.input(|input| !input.raw.hovered_files.is_empty()) {
            drop_hint(ui);
        }
        let mut files = ui.input_mut(|input| std::mem::take(&mut input.raw.dropped_files));
        let is_busy = !ui.memory(|memory| memory.allows_interaction(ui.layer_id()));
        if !files.is_empty() && is_busy && self.0.is_none() {
            // It may hold input that would be lost.
            let text = "Close the dialog first, then drop the file again.";
            shared.notices.error(text);
        } else if !files.is_empty() {
            let path = files.remove(0).path().to_owned();
            let file = path.clone();
            self.0 = Some(Offer {
                path,
                kind: Task::spawn(ui.ctx(), move || FileKind::of_file(&file)),
                others: files.len(),
            });
        }
        let Some(offer) = &mut self.0 else { return };
        offer.kind.poll();
        let kind = match &offer.kind {
            Task::Running(_) => return,
            Task::Done(Ok(kind)) => *kind,
            Task::Done(Err(error)) => {
                let text = format!("Cannot read {}: {error}", offer.path.display());
                shared.notices.error(text);
                self.0 = None;
                return;
            }
            Task::Failed => {
                shared.notices.error("The file could not be read.");
                self.0 = None;
                return;
            }
        };
        let intents = intents(kind, &offer.path);
        // On a page that can use the file, there is no need to ask.
        let mut here = intents.iter().filter(|intent| intent.page() == page);
        let chosen = match (here.next(), here.next()) {
            (Some(&intent), None) => Some(intent),
            _ => match ask(ui, offer, kind, &intents) {
                (_, Some(intent)) => Some(intent),
                (true, None) => {
                    self.0 = None;
                    return;
                }
                (false, None) => None,
            },
        };
        if let Some(intent) = chosen
            && let Some(offer) = self.0.take()
        {
            shared.start(intent, Some(file_for(intent, kind, offer.path)));
        }
    }
}

/// Returns whether the user closed the dialog, and what they chose.
fn ask(ui: &Ui, offer: &Offer, kind: FileKind, intents: &[Intent]) -> (bool, Option<Intent>) {
    let (dismissed, (cancel, chosen)) = dialog(ui.ctx(), "dropped-file", 420.0, |ui| {
        ui.heading("What do you want to do?");
        let name = offer.path.file_name().unwrap_or(offer.path.as_os_str());
        item_title(ui, crate::messages::printable(&name.to_string_lossy()));
        ui.label(format!("This is {}.", kind.description()));
        if offer.others > 0 {
            let text = "Several files were dropped. Only the first one is used.";
            ui.label(RichText::new(text).weak());
        }
        ui.add_space(4.0);
        let mut chosen = None;
        for intent in intents {
            let text = format!("{}  {}", intent.page().icon(), intent.title());
            let size = egui::vec2(ui.available_width(), 0.0);
            if ui.add(egui::Button::new(text).min_size(size)).clicked() {
                chosen = Some(*intent);
            }
        }
        ui.add_space(4.0);
        (ui.button("Cancel").clicked(), chosen)
    });
    (dismissed || cancel, chosen)
}

/// Covers the window while a file is held over it.
fn drop_hint(ui: &Ui) {
    let layer = egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("drop-hint"));
    let painter = ui.ctx().layer_painter(layer);
    let area = ui.ctx().content_rect();
    let visuals = ui.visuals();
    painter.rect_filled(area, 0.0, visuals.window_fill.gamma_multiply(0.9));
    let size = egui::TextStyle::Heading.resolve(ui.style()).size;
    painter.text(
        area.center(),
        Align2::CENTER_CENTER,
        format!("{}  Drop the file to open it", icon::FILE_ARROW_DOWN),
        FontId::new(size, super::theme::heading_family()),
        visuals.strong_text_color(),
    );
}
