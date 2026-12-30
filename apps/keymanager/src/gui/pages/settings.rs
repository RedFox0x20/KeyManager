//! Appearance, sections, shortcuts and default algorithms.

use super::agent::{choice, describe_lifetime};
use super::dashboard::CARDS;
use super::parts::FileField;
use super::{Group, Page, Shared};
use crate::gui::commands::{Command, Shortcut, conflict, is_modifier};
use crate::gui::logo;
use crate::gui::theme;
use crate::gui::widgets::{
    card, icon_button, name_for_screen_readers, page_header, search_field, strength_badge,
    text_field,
};
use crate::gui::worker::Task;
use crate::new_keys;
use egui::{ComboBox, Event, Grid, Key, RichText, Slider, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::{CertAlgorithm, PgpProfile, SshAlgorithm};
use km_core::settings::{
    Agent, Appearance, Defaults, Density, IconColors, NamedTheme, Settings, SettingsError, Sidebar,
    ThemeMode,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct SettingsPage {
    /// The command that gets the next key combination as its shortcut.
    recording: Option<Command>,
    /// Why the last combination was refused.
    refused: bool,
    /// Whether to scroll to the shortcuts.
    find_shortcuts: bool,
    /// Whether the user is typing a value that is not complete yet.
    is_typing: bool,
    search: String,
    theme_name: String,
    theme_file: FileField,
    importing: Option<Task<Result<NamedTheme, SettingsError>>>,
    exporting: Option<crate::gui::worker::Work>,
}

impl SettingsPage {
    /// Whether to wait with saving, because the user is typing a value.
    pub const fn is_typing(&self) -> bool {
        self.is_typing
    }

    /// Whether the next key press is for a new shortcut.
    pub const fn is_recording(&self) -> bool {
        self.recording.is_some()
    }

    pub const fn stop_recording(&mut self) {
        self.recording = None;
    }

    /// Scrolls to the shortcuts when the page is drawn next.
    pub const fn show_shortcuts(&mut self) {
        self.find_shortcuts = true;
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Settings",
            "Changes take effect and are saved immediately.",
        );
        card(ui, "Appearance", |ui| {
            let usual = &shared.usual_settings.appearance;
            appearance(ui, &mut shared.settings.appearance, usual);
        });
        ui.add_space(4.0);
        card(ui, "Themes", |ui| self.themes(ui, shared));
        ui.add_space(4.0);
        let settings = &mut shared.settings;
        let usual = &shared.usual_settings;
        card(ui, "Default algorithms", |ui| {
            defaults(ui, &mut settings.defaults);
        });
        ui.add_space(4.0);
        card(ui, "Agent", |ui| agent(ui, &mut settings.agent));
        ui.add_space(4.0);
        card(ui, "Certificates", |ui| {
            let text = "Trust the authorities that this system trusts";
            ui.checkbox(&mut settings.certificates.trust_system, text);
            let text = "They can vouch for certificates, signers and time servers, in addition \
                        to those that you choose. You can exclude single ones on the page S/MIME.";
            ui.label(RichText::new(text).weak());
        });
        ui.add_space(4.0);
        card(ui, "Terminal", |ui| {
            self.is_typing = terminal(ui, &mut settings.terminal);
        });
        ui.add_space(4.0);
        card(ui, "Activity log", |ui| {
            let text = "Remember what this program did, on this computer only";
            ui.checkbox(&mut settings.activity.enabled, text);
        });
        ui.add_space(4.0);
        card(ui, "Sidebar", |ui| {
            sidebar(ui, &mut settings.sidebar, &usual.sidebar);
        });
        ui.add_space(4.0);
        card(ui, "Dashboard", |ui| {
            ui.label("Cards on the dashboard");
            for (id, title) in CARDS {
                visibility(ui, &mut settings.dashboard.hidden, id, title);
            }
        });
        ui.add_space(4.0);
        if std::mem::take(&mut self.find_shortcuts) {
            ui.scroll_to_cursor_animation(
                Some(egui::Align::TOP),
                egui::style::ScrollAnimation::none(),
            );
        }
        card(ui, "Keyboard shortcuts", |ui| {
            self.shortcuts(ui, &mut settings.shortcuts, &usual.shortcuts);
        });
    }

    fn themes(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.finish_theme_files(shared);
        let Settings {
            appearance, themes, ..
        } = &mut shared.settings;
        if themes.is_empty() {
            ui.label("Save the current appearance under a name to come back to it later.");
        }
        let mut deleted = None;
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
        if let Some(name) = deleted {
            themes.remove(&name);
        }
        text_field(ui, "Name", &mut self.theme_name, "My theme");
        let name = self.theme_name.trim();
        let label = if themes.contains_key(name) {
            "Replace this theme"
        } else {
            "Save as theme"
        };
        let save = ui.add_enabled(NamedTheme::is_valid_name(name), egui::Button::new(label));
        if save.clicked() {
            themes.insert(name.to_owned(), appearance.clone());
            self.theme_name.clear();
        }
        ui.add_space(4.0);
        self.theme_files(ui, shared);
    }

    fn theme_files(&mut self, ui: &mut Ui, shared: &Shared) {
        self.theme_file
            .show(ui, "Theme file", "/path/to/theme.toml", shared);
        let ready = !self.theme_file.is_empty();
        let path = self.theme_file.path();
        ui.horizontal(|ui| {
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
                self.exporting = Some(Task::spawn(ui.ctx(), move || {
                    theme
                        .save(&path)
                        .map(|()| format!("Saved the theme as {}.", path.display()))
                        .map_err(|error| error.to_string())
                }));
            }
        });
    }

    fn finish_theme_files(&mut self, shared: &mut Shared) {
        super::finish_work(&mut self.exporting, shared);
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

    fn shortcuts(
        &mut self,
        ui: &mut Ui,
        chosen: &mut BTreeMap<String, String>,
        usual: &BTreeMap<String, String>,
    ) {
        self.record(ui, chosen);
        ui.label("Choose a shortcut to change it, then press the new keys.");
        if self.refused {
            warning(ui, "Use Ctrl, Alt or a function key. Escape cancels.");
        }
        for command in Command::all() {
            if let Some(problem) = conflict(command, chosen) {
                warning(ui, &format!("{}: {problem}", command.title()));
            }
        }
        ui.horizontal(|ui| search_field(ui, &mut self.search));
        let search = self.search.to_lowercase();
        Grid::new("shortcuts").num_columns(4).show(ui, |ui| {
            for command in Command::all() {
                let title = command.title();
                if title.to_lowercase().contains(&search) {
                    ui.label(&title);
                    self.shortcut_row(ui, command, chosen);
                    ui.end_row();
                }
            }
        });
        let restore = egui::Button::new("Restore usual shortcuts");
        if ui.add_enabled(chosen != usual, restore).clicked() {
            chosen.clone_from(usual);
        }
    }

    fn shortcut_row(
        &mut self,
        ui: &mut Ui,
        command: Command,
        chosen: &mut BTreeMap<String, String>,
    ) {
        let title = command.title();
        let recording = self.recording == Some(command);
        let current = command.shortcut(chosen);
        let text = match current {
            _ if recording => "Press the new keys".to_owned(),
            Some(shortcut) => shortcut.to_string(),
            None => "None".to_owned(),
        };
        let button = egui::Button::new(&text).selected(recording);
        let button = ui.add(button.min_size(egui::vec2(150.0, 0.0)));
        name_for_screen_readers(&button, &format!("Shortcut for {title}: {text}"));
        if button.clicked() {
            self.recording = (!recording).then_some(command);
            self.refused = false;
        }
        let name = format!("Remove the shortcut for {title}");
        if icon_button(ui, icon::X, &name, current.is_some()).clicked() {
            command.set_shortcut(chosen, None);
        }
        if conflict(command, chosen).is_some() {
            ui.label(icon::WARNING)
                .on_hover_text("This shortcut has a conflict, see above.");
        }
    }

    /// Takes the next key combination as the new shortcut.
    fn record(&mut self, ui: &Ui, chosen: &mut BTreeMap<String, String>) {
        let Some(command) = self.recording else {
            self.refused = false;
            return;
        };
        let events = ui.input(|input| input.events.clone());
        for event in events {
            if let Some(shortcut) = Shortcut::from_event(&event) {
                command.set_shortcut(chosen, Some(shortcut));
                self.recording = None;
                return;
            }
            match event {
                Event::Key {
                    key: Key::Escape, ..
                } => {
                    self.recording = None;
                    return;
                }
                Event::Key {
                    key, pressed: true, ..
                } if !is_modifier(key) => self.refused = true,
                _ => {}
            }
        }
    }
}

fn warning(ui: &mut Ui, text: &str) {
    let text = format!("{}  {text}", icon::WARNING);
    ui.colored_label(ui.visuals().warn_fg_color, text);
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

/// Checkbox that shows or hides something.
fn visibility(ui: &mut Ui, hidden: &mut BTreeSet<String>, id: &str, title: &str) {
    let mut visible = !hidden.contains(id);
    if ui.checkbox(&mut visible, title).changed() {
        if visible {
            hidden.remove(id);
        } else {
            hidden.insert(id.to_owned());
        }
    }
}

fn sidebar(ui: &mut Ui, sidebar: &mut Sidebar, usual: &Sidebar) {
    ui.label("Choose which sections are visible, and their order.");
    let mut moved = None;
    Grid::new("sidebar").num_columns(3).show(ui, |ui| {
        for &group in Group::ALL {
            ui.label(RichText::new(group.title()).weak());
            ui.end_row();
            let pages = group.pages(sidebar);
            for (index, &page) in pages.iter().enumerate() {
                if page == Page::Settings {
                    ui.add_enabled(false, egui::Checkbox::new(&mut true, page.title()))
                        .on_disabled_hover_text("Always visible, so that you can come back here.");
                } else {
                    visibility(ui, &mut sidebar.hidden, page.id(), page.title());
                }
                let title = page.title();
                let up = icon_button(ui, icon::ARROW_UP, &format!("Move {title} up"), index > 0);
                if up.clicked() {
                    moved = Some((group, index, index - 1));
                }
                let below = index + 1 < pages.len();
                let name = format!("Move {title} down");
                if icon_button(ui, icon::ARROW_DOWN, &name, below).clicked() {
                    moved = Some((group, index, index + 1));
                }
                ui.end_row();
            }
        }
    });
    if let Some((group, from, to)) = moved {
        swap(sidebar, group, from, to);
    }
    let restore = egui::Button::new("Restore usual sidebar");
    let changed = sidebar != usual;
    if ui.add_enabled(changed, restore).clicked() {
        sidebar.clone_from(usual);
    }
}

/// Exchanges two sections of a group.
fn swap(sidebar: &mut Sidebar, moved: Group, from: usize, to: usize) {
    let mut order = Vec::new();
    for &group in Group::ALL {
        let mut pages = group.pages(sidebar);
        if group == moved {
            pages.swap(from, to);
        }
        order.extend(pages.into_iter().map(|page| page.id().to_owned()));
    }
    sidebar.order = order;
}

/// How long the agent keeps keys.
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
    let label = "Keep unlocked keys, unless you choose a time for a key";
    choice(ui, label, &mut agent.forget_after_minutes, &options);
    ui.label(RichText::new("A new time applies to keys that are added from now on.").weak());
    let text = "Forget all keys when the screen is locked or the computer sleeps";
    ui.checkbox(&mut agent.forget_on_lock, text);
    let text = "Keep an OpenPGP key after I type its passphrase to sign in git";
    ui.checkbox(&mut agent.keep_openpgp, text);
    let text = "Offer all my keys, and ask for the passphrase at the first use";
    ui.checkbox(&mut agent.offer_keys, text);
}

/// Returns whether the user is typing the command.
fn terminal(ui: &mut Ui, terminal: &mut Option<String>) -> bool {
    let mut text = terminal.clone().unwrap_or_default();
    let label = "Command that opens a terminal and runs the program after it";
    let field = text_field(ui, label, &mut text, "Found automatically");
    if field.changed() {
        *terminal = (!text.trim().is_empty()).then_some(text);
    }
    ui.label(egui::RichText::new("For example: kitty, foot, or alacritty -e").weak());
    field.has_focus()
}

fn appearance(ui: &mut Ui, appearance: &mut Appearance, usual: &Appearance) {
    Grid::new("appearance").num_columns(2).show(ui, |ui| {
        ui.label("Theme");
        ui.horizontal(|ui| {
            ui.selectable_value(&mut appearance.theme, ThemeMode::System, "System");
            ui.selectable_value(&mut appearance.theme, ThemeMode::Light, "Light");
            ui.selectable_value(&mut appearance.theme, ThemeMode::Dark, "Dark");
        });
        ui.end_row();

        let caption = ui.label("Accent colour");
        ui.color_edit_button_srgb(&mut appearance.accent)
            .labelled_by(caption.id);
        ui.end_row();

        ui.label("Icon");
        icon_colors(ui, &mut appearance.icon);
        ui.end_row();

        ui.label("Spacing");
        ui.horizontal(|ui| {
            ui.selectable_value(&mut appearance.density, Density::Comfortable, "Comfortable");
            ui.selectable_value(&mut appearance.density, Density::Compact, "Compact");
        });
        ui.end_row();

        let caption = ui.label("Text size");
        text_size(ui, &mut appearance.font_size, caption.id);
        ui.end_row();

        let caption = ui.label("Rounded corners");
        let corners = 0..=Appearance::MAX_CORNER_RADIUS;
        ui.add(Slider::new(&mut appearance.corner_radius, corners))
            .labelled_by(caption.id);
        ui.end_row();
    });
    accent_check(ui, appearance);
    if ui.button("Restore default appearance").clicked() {
        appearance.clone_from(usual);
    }
}

/// The icon in all its colours, to choose from.
fn icon_colors(ui: &mut Ui, chosen: &mut IconColors) {
    let size = egui::Vec2::splat(ui.text_style_height(&egui::TextStyle::Body) * 2.0);
    ui.horizontal(|ui| {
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
        let text = format!("{}  The accent colour is easy to see.", icon::CHECK);
        ui.label(RichText::new(text).weak());
        return;
    }
    let text = format!(
        "{}  The accent colour is hard to see on a {}",
        icon::WARNING,
        weak.join(" and a ")
    );
    ui.label(text);
    if ui.button("Use a similar colour").clicked() {
        let [r, g, b, _] = theme::readable_shade(accent).to_array();
        appearance.accent = [r, g, b];
    }
}

/// Slider for the text size, which changes only when the user lets go.
///
/// A new size moves everything, including the slider. During a drag it would
/// slip away under the pointer.
fn text_size(ui: &mut Ui, size: &mut f32, caption: egui::Id) {
    let id = ui.scope_id().with("text-size-draft");
    let mut draft = ui.data(|data| data.get_temp(id)).unwrap_or(*size);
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

fn defaults(ui: &mut Ui, defaults: &mut Defaults) {
    let width = (ui.available_width() - 260.0).clamp(140.0, 320.0);
    macro_rules! choice {
        ($ui:ident, $label:literal, $choices:expr, $value:expr) => {
            let caption = $ui.label($label);
            ComboBox::from_id_salt($label)
                .selected_text($value.label())
                .width(width)
                .truncate()
                .show_ui($ui, |ui| {
                    for a in $choices {
                        ui.selectable_value(&mut $value, *a, a.label())
                            .on_hover_text(a.note());
                    }
                })
                .response
                .labelled_by(caption.id);
            strength_badge($ui, $value.strength());
            $ui.end_row();
        };
    }
    // The same with a first entry that leaves the choice to this program.
    macro_rules! automatic {
        ($ui:ident, $label:literal, $choices:expr, $value:expr, $usual:expr) => {
            let caption = $ui.label($label);
            let auto = format!("Automatic: {}", $usual.label());
            ComboBox::from_id_salt($label)
                .selected_text($value.map_or(&*auto, |value| value.label()))
                .width(width)
                .truncate()
                .show_ui($ui, |ui| {
                    ui.selectable_value(&mut $value, None, &*auto)
                        .on_hover_text("The best that your other programs support.");
                    for a in $choices {
                        ui.selectable_value(&mut $value, Some(*a), a.label())
                            .on_hover_text(a.note());
                    }
                })
                .response
                .labelled_by(caption.id);
            strength_badge($ui, $value.unwrap_or($usual).strength());
            $ui.end_row();
        };
    }
    let usual = Defaults::default();
    let (ssh, pgp) = (new_keys::ssh(&usual), new_keys::pgp(&usual));
    Grid::new("default-algorithms")
        .num_columns(3)
        .show(ui, |ui| {
            automatic!(
                ui,
                "SSH keys",
                SshAlgorithm::ALL,
                defaults.ssh,
                ssh.algorithm
            );
            automatic!(
                ui,
                "OpenPGP keys",
                PgpProfile::ALL,
                defaults.pgp,
                pgp.algorithm
            );
            choice!(
                ui,
                "Certificates",
                CertAlgorithm::SIGNING,
                defaults.certificate
            );
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moved_sections_keep_their_new_place() {
        let mut order = Sidebar::default();
        let before = Group::Ssh.pages(&order);
        swap(&mut order, Group::Ssh, 0, 1);
        let after = Group::Ssh.pages(&order);
        assert_eq!((after[0], after[1]), (before[1], before[0]));
        assert_eq!(after[2..], before[2..]);
        swap(&mut order, Group::Ssh, 0, 1);
        assert_eq!(Group::Ssh.pages(&order), before);
    }

    #[test]
    fn unknown_sections_in_the_settings_are_ignored() {
        let order = Sidebar {
            order: vec!["from-the-future".to_owned(), "backup".to_owned()],
            ..Sidebar::default()
        };
        let pages = Group::Care.pages(&order);
        assert_eq!(pages[0], Page::Backup);
        assert_eq!(pages.len(), 4);
    }

    #[test]
    fn imported_theme_does_not_replace_another() {
        let themes = BTreeMap::from([("Sea".to_owned(), Appearance::default())]);
        assert_eq!(free_name("Sea", &themes), "Sea 2");
        assert_eq!(free_name("Sun", &themes), "Sun");
    }
}
