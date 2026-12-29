//! Finds pages and actions by a few letters, with the keyboard alone.

use super::commands::{Command, fuzzy_score};
use super::pages::Page;
use super::theme;
use egui::{Align2, Key, Modifiers, RichText, Ui};
use std::collections::BTreeMap;

/// How many results fit without scrolling far.
const HEIGHT: f32 = 380.0;

#[derive(Default)]
pub struct Palette {
    query: String,
    /// Position of the highlighted result.
    current: usize,
}

/// What the user did.
pub enum Choice {
    None,
    Close,
    Run(Command),
}

/// The commands that fit, the best one first.
fn search(query: &str) -> Vec<Command> {
    let name = query.trim();
    let name = match name.get(..6) {
        Some(start) if start.eq_ignore_ascii_case("go to ") => &name[6..],
        _ => name,
    };
    let mut found: Vec<_> = Command::all()
        .filter(|command| *command != Command::Palette)
        .filter_map(|command| {
            let text = match command {
                // Lets the user find a section by its group, too.
                Command::Open(page) => {
                    format!("{} {} go to", page.title(), page.group().title())
                }
                Command::Start(intent) => format!("{} {}", intent.title(), intent.keywords()),
                _ => command.title(),
            };
            // `Certificates` is the page of that name before `SSH certificates`.
            let is_name = match command {
                Command::Open(page) => page.title().eq_ignore_ascii_case(name),
                _ => false,
            };
            Some(((is_name, fuzzy_score(query, &text)?), command))
        })
        .collect();
    if !query.trim().is_empty() {
        found.sort_by_key(|(score, _)| std::cmp::Reverse(*score));
    }
    found.into_iter().map(|(_, command)| command).collect()
}

fn icon(command: Command) -> &'static str {
    match command {
        Command::Open(page) => page.icon(),
        Command::Start(intent) => intent.page().icon(),
        _ => Page::Settings.icon(),
    }
}

impl Palette {
    pub fn show(&mut self, ctx: &egui::Context, shortcuts: &BTreeMap<String, String>) -> Choice {
        // Before the text field can react to these keys.
        let (down, up, enter) = ctx.input_mut(|input| {
            (
                input.consume_key(Modifiers::NONE, Key::ArrowDown),
                input.consume_key(Modifiers::NONE, Key::ArrowUp),
                input.consume_key(Modifiers::NONE, Key::Enter),
            )
        });
        let id = egui::Id::unique("command-palette");
        let area = egui::Modal::default_area(id).anchor(Align2::CENTER_TOP, [0.0, 70.0]);
        let frame = egui::Frame::popup(&ctx.global_style()).inner_margin(16);
        let response = egui::Modal::new(id)
            .area(area)
            .frame(frame)
            .show(ctx, |ui| {
                ui.set_width(520.0);
                let caption = ui.label("Search for a section or an action");
                let field = egui::TextEdit::singleline(&mut self.query)
                    .hint_text("For example: new key, encrypt, backup")
                    .desired_width(f32::INFINITY);
                let field = ui.add(field).labelled_by(caption.id);
                field.request_focus();
                if field.changed() {
                    self.current = 0;
                }
                let found = search(&self.query);
                let last = found.len().saturating_sub(1);
                if down {
                    self.current = if self.current >= last {
                        0
                    } else {
                        self.current + 1
                    };
                }
                if up {
                    self.current = self.current.checked_sub(1).unwrap_or(last);
                }
                self.current = self.current.min(last);
                let (clicked, current) = self.results(ui, &found, shortcuts, down || up);
                // The keyboard stays in the field, so say which result is chosen.
                if let Some(row) = current {
                    ui.ctx().accesskit_node_builder(field.id, |node| {
                        node.set_active_descendant(row.accesskit_id());
                    });
                }
                ui.add_space(4.0);
                let help = "Up and Down choose, Enter opens, Escape closes.";
                ui.label(RichText::new(help).weak().small());
                clicked.or_else(|| enter.then(|| found.get(self.current).copied()).flatten())
            });
        match response.inner {
            Some(command) => Choice::Run(command),
            None if response.should_close() => Choice::Close,
            None => Choice::None,
        }
    }

    /// Shows the results. Returns the clicked one, and the row that is
    /// highlighted.
    fn results(
        &self,
        ui: &mut Ui,
        found: &[Command],
        shortcuts: &BTreeMap<String, String>,
        moved: bool,
    ) -> (Option<Command>, Option<egui::Id>) {
        if found.is_empty() {
            ui.label("Nothing found. Try other words.");
            return (None, None);
        }
        let (mut clicked, mut highlighted) = (None, None);
        egui::ScrollArea::vertical()
            .max_height(HEIGHT)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                for (index, &command) in found.iter().enumerate() {
                    let current = index == self.current;
                    let text = format!("{}  {}", icon(command), command.title());
                    let mut button = egui::Button::selectable(current, text)
                        .min_size(egui::vec2(ui.available_width(), 0.0))
                        .wrap_mode(egui::TextWrapMode::Truncate);
                    if let Some(shortcut) = command.shortcut(shortcuts) {
                        let mut text = RichText::new(shortcut.to_string());
                        if current {
                            let fill = ui.visuals().selection.bg_fill;
                            text = text.color(theme::readable_on(fill));
                        } else {
                            text = text.weak();
                        }
                        button = button.right_text(text);
                    }
                    let row = ui.add(button);
                    if current {
                        highlighted = Some(row.id);
                        if moved {
                            row.scroll_to_me(None);
                        }
                    }
                    if row.clicked() {
                        clicked = Some(command);
                    }
                }
            });
        (clicked, highlighted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::commands::Intent;

    #[test]
    fn typical_searches_find_the_action_first() {
        for (query, command) in [
            ("new ssh", Command::Start(Intent::NewSshKey)),
            ("create cert", Command::Start(Intent::NewCertificate)),
            ("back up", Command::Start(Intent::BackUp)),
            ("decrypt file", Command::Start(Intent::Decrypt)),
            ("hosts", Command::Open(Page::Hosts)),
            ("Go to Certificates", Command::Open(Page::Certificates)),
            ("Go to Backup", Command::Open(Page::Backup)),
            ("go to ssh certificates", Command::Open(Page::SshCa)),
        ] {
            assert_eq!(search(query).first(), Some(&command), "{query}");
        }
        assert_eq!(search("zzz"), [] as [Command; 0]);
    }

    #[test]
    fn empty_search_lists_everything() {
        assert_eq!(search("").len(), Command::all().count() - 1);
    }
}
