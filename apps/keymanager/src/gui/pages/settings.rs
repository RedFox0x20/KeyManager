//! Appearance, default algorithms, the agent, and what fits nowhere else.

use super::Shared;
use super::agent::{choice, describe_lifetime};
use super::parts::{Browse, FileField};
use crate::gui::about;
use crate::gui::advisory::{self, Before};
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::facts::named;
use crate::gui::logo;
use crate::gui::theme::{self, Tone};
use crate::gui::widgets::{
    algorithm_label, algorithm_warning, callout, card, columns, delete_buttons, description,
    field_width, icon_button, item_title, labelled, page_header, section_gap, strength_badge,
    text_field,
};
use crate::gui::worker::Task;
use crate::new_keys;
use egui::{ComboBox, Grid, Slider, TextEdit, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::{CertAlgorithm, Family, PgpProfile, SshAlgorithm, Strength};
use km_core::settings::{
    Agent, Appearance, Defaults, Density, IconColors, ListView, NamedTheme, Settings,
    SettingsError, ThemeMode,
};
use std::collections::BTreeMap;

/// Width in which every line of a card fits, for the usual text size.
const COLUMN: f32 = 430.0;

#[derive(Default)]
pub struct SettingsPage {
    /// Whether the user is typing a value that is not complete yet.
    is_typing: bool,
    theme_name: String,
    theme_file: FileField,
    importing: Option<Task<Result<NamedTheme, SettingsError>>>,
    exporting: Option<crate::gui::worker::Work>,
    /// Asks before the theme with this name is deleted.
    dialogs: Dialogs<String>,
}

impl SettingsPage {
    /// Whether to wait with saving, because the user is typing a value.
    pub const fn is_typing(&self) -> bool {
        self.is_typing
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        super::finish_work(&mut self.exporting, shared);
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(ui, "Settings", "Changes are saved immediately.");
        let scale = shared.settings.appearance.font_size / Appearance::default().font_size;
        columns(ui, 2, COLUMN * scale, |ui, index| {
            if index == 0 {
                card(ui, "Appearance", |ui| {
                    let usual = &shared.usual_settings.appearance;
                    appearance(ui, &mut shared.settings.appearance, usual);
                    section_gap(ui);
                    self.themes(ui, shared);
                });
                return;
            }
            let settings = &mut shared.settings;
            card(ui, "Default algorithms", |ui| {
                defaults(ui, &mut settings.defaults);
            });
            section_gap(ui);
            card(ui, "Agent", |ui| agent(ui, &mut settings.agent));
            section_gap(ui);
            card(ui, "Other", |ui| self.is_typing = other(ui, settings));
            section_gap(ui);
            card(ui, about::TITLE, about::contents);
        });
    }

    fn themes(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.finish_theme_files(shared);
        let Settings {
            appearance, themes, ..
        } = &mut shared.settings;
        item_title(ui, "Saved themes");
        let mut deleted = None;
        // Without lines, a grid would still take space.
        if !themes.is_empty() {
            Grid::new("themes").num_columns(3).show(ui, |ui| {
                for (name, theme) in themes.iter() {
                    if ui.button(format!("Use {name}")).clicked() {
                        *appearance = theme.clone();
                    }
                    if icon_button(ui, icon::TRASH, &format!("Delete {name}"), true).clicked() {
                        deleted = Some(name.clone());
                    }
                    if theme == appearance {
                        ui.label(format!("{}  In use", icon::CHECK));
                    }
                    ui.end_row();
                }
            });
        }
        if let Some(name) = deleted {
            self.dialogs.open(name);
        }
        self.dialogs
            .show(ui.ctx(), "delete-theme", 380.0, |ui, name| {
                ui.heading(format!("Delete the theme {name}?"));
                ui.label("The colours and sizes in use now stay as they are.");
                match delete_buttons(ui, "Delete theme", true) {
                    (true, _) => Action::Close,
                    (_, true) => {
                        themes.remove(name);
                        Action::Close
                    }
                    _ => Action::None,
                }
            });
        let mut save = false;
        labelled(ui, "Name", |ui| {
            let line = ui.horizontal_wrapped(|ui| {
                // Leaves space for the button.
                let width = (ui.available_width() - 180.0).clamp(120.0, 260.0);
                let field = TextEdit::singleline(&mut self.theme_name)
                    .hint_text("My theme")
                    .desired_width(width);
                let field = ui.add(field);
                let name = self.theme_name.trim();
                let label = if themes.contains_key(name) {
                    "Replace this theme"
                } else {
                    "Save as theme"
                };
                let button = egui::Button::new(label);
                let button = ui.add_enabled(NamedTheme::is_valid_name(name), button);
                save = button
                    .on_hover_text("Keeps the current appearance under this name")
                    .clicked();
                field
            });
            line.inner
        });
        if save {
            let name = self.theme_name.trim().to_owned();
            themes.insert(name, appearance.clone());
            self.theme_name.clear();
        }
        self.theme_files(ui, shared);
    }

    fn theme_files(&mut self, ui: &mut Ui, shared: &Shared) {
        self.theme_file.show_for(
            ui,
            "Theme file",
            "/path/to/theme.toml",
            Browse::AnyFile,
            shared,
        );
        let ready = !self.theme_file.is_empty();
        let path = self.theme_file.path();
        ui.horizontal_wrapped(|ui| {
            let import = egui::Button::new(format!("{}  Import", icon::DOWNLOAD_SIMPLE));
            if ui.add_enabled(ready, import).clicked() {
                let path = path.clone();
                self.importing = Some(Task::spawn(ui.ctx(), move || NamedTheme::load(&path)));
            }
            let export = egui::Button::new(format!("{}  Export", icon::EXPORT));
            let export = ui
                .add_enabled(ready, export)
                .on_hover_text("Saves the current appearance to the file");
            if export.clicked() {
                let theme = NamedTheme {
                    name: exported_name(&shared.settings, &path),
                    appearance: shared.settings.appearance.clone(),
                };
                self.exporting = Some(Task::action(ui.ctx(), move || {
                    theme
                        .save(&path)
                        .map(|()| format!("Saved the theme as {}.", path.display()))
                        .map_err(|error| error.to_string())
                }));
            }
        });
    }

    fn finish_theme_files(&mut self, shared: &mut Shared) {
        if let Some(task) = &mut self.importing {
            task.poll();
        }
        match self.importing.take() {
            Some(Task::Done(Ok(theme))) => {
                let themes = &mut shared.settings.themes;
                let name = free_name(&theme.name, themes);
                themes.insert(name.clone(), theme.appearance);
                let text = format!("Imported the theme {name}. Choose Use to see it.");
                shared.notices.success(text);
            }
            Some(Task::Done(Err(error))) => shared.notices.error(error.to_string()),
            Some(Task::Failed) => shared.notices.error("The theme could not be read."),
            running => self.importing = running,
        }
    }
}

/// The name of the theme in use, or else the name of the file.
fn exported_name(settings: &Settings, path: &std::path::Path) -> String {
    let current = settings
        .themes
        .iter()
        .find(|(_, theme)| **theme == settings.appearance);
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let name = current.map_or_else(|| stem.into_owned(), |(name, _)| name.clone());
    if NamedTheme::is_valid_name(&name) {
        name
    } else {
        "Theme".to_owned()
    }
}

/// Adds a number to a name that is taken, so that no theme is lost.
fn free_name(name: &str, themes: &BTreeMap<String, Appearance>) -> String {
    std::iter::once(name.to_owned())
        .chain((2..=u32::MAX).map(|number| format!("{name} {number}")))
        .find(|name| !themes.contains_key(name))
        .unwrap_or_default()
}

/// How long the agent keeps keys, and which ones.
fn agent(ui: &mut Ui, agent: &mut Agent) {
    let mut minutes = vec![15, 60, 4 * 60, 8 * 60, 24 * 60, 0];
    // From a file that was edited by hand.
    if !minutes.contains(&agent.forget_after_minutes) {
        minutes.insert(0, agent.forget_after_minutes);
    }
    let texts = minutes.into_iter().map(|minutes| {
        let choice = Agent {
            forget_after_minutes: minutes,
            ..Agent::default()
        };
        (minutes, describe_lifetime(choice.lifetime()))
    });
    let texts: Vec<_> = texts.collect();
    let options: Vec<_> = texts.iter().map(|(m, text)| (*m, text.as_str())).collect();
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y /= 3.0;
        choice(
            ui,
            "Keep keys for",
            &mut agent.forget_after_minutes,
            &options,
        );
        let text = "For keys added later, unless you choose another time.";
        description(ui, text);
    });
    for (value, label, explanation) in [
        (
            &mut agent.forget_on_lock,
            "Forget keys on lock or sleep",
            "Forgets all keys when the screen is locked or the computer sleeps.",
        ),
        (
            &mut agent.keep_openpgp,
            "Keep OpenPGP keys after signing in git",
            "You type the password once, and the agent then keeps the key.",
        ),
        (
            &mut agent.offer_keys,
            "Offer all keys",
            "Offers all your keys, and asks for the password at the first use.",
        ),
    ] {
        ui.checkbox(value, label).on_hover_text(explanation);
    }
}

/// Returns whether the user is typing the terminal command.
fn other(ui: &mut Ui, settings: &mut Settings) -> bool {
    ui.horizontal_wrapped(|ui| {
        ui.label("Show lists as");
        for (value, name) in [(ListView::List, "Lines"), (ListView::Grid, "Cards")] {
            ui.selectable_value(&mut settings.lists.view, value, name);
        }
    });
    let trust = &mut settings.certificates.trust_system;
    ui.checkbox(trust, "Trust the authorities of this system")
        .on_hover_text(
            "They can vouch for certificates, signers and time servers, in addition to those \
             that you choose. You can exclude single ones on the page S/MIME.",
        );
    ui.checkbox(&mut settings.activity.enabled, "Keep an activity log")
        .on_hover_text(
            "Remembers what you did and which programs were started, on this computer only.",
        );
    let mut text = settings.terminal.clone().unwrap_or_default();
    let field = text_field(ui, "Terminal command", &mut text, "Found automatically")
        .on_hover_text("Opens a terminal and runs the program after it.");
    if field.changed() {
        settings.terminal = (!text.trim().is_empty()).then_some(text);
    }
    description(ui, "For example: kitty, foot, or alacritty -e");
    field.has_focus()
}

fn appearance(ui: &mut Ui, appearance: &mut Appearance, usual: &Appearance) {
    let names = [
        "Theme",
        "Accent colour",
        "Icon",
        "Spacing",
        "Text size",
        "Rounded corners",
    ];
    named(ui, &names, |ui, index, caption| match index {
        0 => {
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut appearance.theme, ThemeMode::System, "System");
                ui.selectable_value(&mut appearance.theme, ThemeMode::Light, "Light");
                ui.selectable_value(&mut appearance.theme, ThemeMode::Dark, "Dark");
            });
        }
        1 => {
            ui.color_edit_button_srgb(&mut appearance.accent)
                .labelled_by(caption);
        }
        2 => icon_colors(ui, &mut appearance.icon),
        3 => {
            let density = &mut appearance.density;
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(density, Density::Comfortable, "Comfortable");
                ui.selectable_value(density, Density::Compact, "Compact");
            });
        }
        4 => text_size(ui, &mut appearance.font_size, caption),
        _ => {
            let corners = 0..=Appearance::MAX_CORNER_RADIUS;
            fit_slider(ui);
            ui.add(Slider::new(&mut appearance.corner_radius, corners))
                .labelled_by(caption);
        }
    });
    accent_check(ui, appearance);
    if ui.button("Restore default appearance").clicked() {
        appearance.clone_from(usual);
    }
}

/// The icon in all its colours, to choose from.
fn icon_colors(ui: &mut Ui, chosen: &mut IconColors) {
    let size = egui::Vec2::splat(ui.text_style_height(&egui::TextStyle::Body) * 2.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::Vec2::splat(4.0);
        for colors in logo::ALL {
            let name = logo::name(colors);
            let is_chosen = *chosen == colors;
            let button = egui::Button::new("").selected(is_chosen);
            let response = ui.add_sized(size, button).on_hover_text(name);
            logo::paint(ui.painter(), response.rect.shrink(4.0), colors);
            response.widget_info(|| {
                let label = format!("{name} icon");
                egui::WidgetInfo::selected(egui::Role::Button, true, is_chosen, label)
            });
            if response.clicked() {
                *chosen = colors;
            }
        }
    });
}

/// Tells whether symbols in the accent colour are easy to see.
fn accent_check(ui: &mut Ui, appearance: &mut Appearance) {
    let accent = theme::accent(appearance);
    let mut weak = Vec::new();
    for (name, dark, other) in [
        ("light", false, ThemeMode::Dark),
        ("dark", true, ThemeMode::Light),
    ] {
        let contrast = theme::contrast_in_theme(accent, dark);
        if appearance.theme != other && contrast < theme::ENOUGH_CONTRAST {
            weak.push(format!("{name} background ({contrast:.1} : 1)"));
        }
    }
    if weak.is_empty() {
        return;
    }
    let text = format!(
        "The accent colour is hard to see on a {}.",
        weak.join(" and a ")
    );
    callout(ui, Tone::Warning, &text);
    if ui.button("Use a similar colour").clicked() {
        let [r, g, b, _] = theme::readable_shade(accent).to_array();
        appearance.accent = [r, g, b];
    }
}

/// Leaves space for the number beside a slider.
fn fit_slider(ui: &mut Ui) {
    let number = ui.spacing().interact_size.x * 1.6;
    let space = ui.available_width() - number;
    let width = &mut ui.spacing_mut().slider_width;
    *width = width.min(space.max(40.0));
}

/// Slider for the text size, which changes only when the user lets go.
///
/// A new size moves everything, including the slider. During a drag it would
/// slip away under the pointer.
fn text_size(ui: &mut Ui, size: &mut f32, caption: egui::Id) {
    let id = ui.scope_id().with("text-size-draft");
    let mut draft = ui.data(|data| data.get_temp(id)).unwrap_or(*size);
    fit_slider(ui);
    ui.add(
        Slider::new(&mut draft, Appearance::FONT_SIZES)
            .step_by(0.5)
            .update_while_editing(false),
    )
    .labelled_by(caption);
    if ui.input(|input| input.pointer.any_down()) {
        ui.data_mut(|data| data.insert_temp(id, draft));
    } else {
        *size = draft;
        ui.data_mut(|data| data.remove_temp::<f32>(id));
    }
}

/// Choice of an algorithm, with how strong the chosen one is.
fn algorithm(
    ui: &mut Ui,
    label: &str,
    chosen: &str,
    (strength, family): (Strength, Option<Family>),
    options: impl FnOnce(&mut Ui),
) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y /= 3.0;
        let caption = ui.horizontal_wrapped(|ui| {
            // Only as high as the badge.
            ui.spacing_mut().interact_size.y = 0.0;
            let caption = ui.label(label);
            strength_badge(ui, strength);
            advisory::badge(ui, family, Before::Nothing);
            caption
        });
        ComboBox::from_id_salt(label)
            .selected_text(chosen)
            .width(field_width(ui))
            .truncate()
            .show_ui(ui, options)
            .response
            .labelled_by(caption.inner.id);
    });
}

fn defaults(ui: &mut Ui, defaults: &mut Defaults) {
    const AUTOMATIC: &str = "The best that your other programs support.";
    let usual = Defaults::default();

    let best = new_keys::ssh(&usual).algorithm;
    let automatic = format!("Automatic: {}", best.label());
    let value = &mut defaults.ssh;
    let chosen = value.map_or(&*automatic, |algorithm| algorithm.label());
    let selected = value.unwrap_or(best);
    let rating = (selected.strength(), selected.family());
    algorithm(ui, "SSH keys", chosen, rating, |ui| {
        ui.selectable_value(value, None, &*automatic)
            .on_hover_text(AUTOMATIC);
        for a in SshAlgorithm::ALL {
            ui.selectable_value(
                value,
                Some(*a),
                algorithm_label(a.label(), new_keys::ssh_warning(*a)),
            )
            .on_hover_text(a.note());
        }
    });
    // The automatic choice always fits.
    algorithm_warning(ui, value.and_then(new_keys::ssh_warning));

    let best = new_keys::pgp(&usual).algorithm;
    let automatic = format!("Automatic: {}", best.label());
    let value = &mut defaults.pgp;
    let chosen = value.map_or(&*automatic, |profile| profile.label());
    let selected = value.unwrap_or(best);
    let rating = (selected.strength(), selected.family());
    algorithm(ui, "OpenPGP keys", chosen, rating, |ui| {
        ui.selectable_value(value, None, &*automatic)
            .on_hover_text(AUTOMATIC);
        for a in PgpProfile::ALL {
            ui.selectable_value(
                value,
                Some(*a),
                algorithm_label(a.label(), new_keys::pgp_warning(*a)),
            )
            .on_hover_text(a.note());
        }
    });
    // The automatic choice always fits.
    algorithm_warning(ui, value.and_then(new_keys::pgp_warning));

    let value = &mut defaults.certificate;
    let (chosen, rating) = (value.label(), (value.strength(), value.family()));
    algorithm(ui, "Certificates", chosen, rating, |ui| {
        for a in CertAlgorithm::SIGNING {
            ui.selectable_value(value, *a, a.label())
                .on_hover_text(a.note());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::Page;
    use crate::gui::pages::testing::open;
    use egui_kittest::kittest::Queryable;
    use km_platform::paths::Paths;

    #[test]
    fn theme_is_deleted_only_after_a_question() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::Settings, Paths::below(dir.path()));
        let themes = &mut harness.state_mut().shared.settings.themes;
        themes.insert("Sea".to_owned(), Appearance::default());
        harness.run_steps(2);
        for (answer, is_there) in [("Cancel", true), ("Delete theme", false)] {
            harness.get_by_label("Delete Sea").click_accesskit();
            harness.run_steps(3);
            assert_eq!(harness.state().shared.settings.themes.len(), 1);
            harness.get_by_label(answer).click_accesskit();
            harness.run_steps(3);
            let themes = &harness.state().shared.settings.themes;
            assert_eq!(themes.contains_key("Sea"), is_there, "{answer}");
            assert!(harness.query_by_label(answer).is_none());
        }
    }

    #[test]
    fn imported_theme_does_not_replace_another() {
        let themes = BTreeMap::from([("Sea".to_owned(), Appearance::default())]);
        assert_eq!(free_name("Sea", &themes), "Sea 2");
        assert_eq!(free_name("Sun", &themes), "Sun");
    }
}
