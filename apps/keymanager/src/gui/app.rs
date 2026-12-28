//! The main window: a sidebar for navigation, and the current page.

use super::pages::{Page, Pages};
use super::theme;
use super::widgets::dialog;
use egui::{Align, FontId, Layout, RichText, Ui};
use egui_phosphor::regular as icon;
use km_core::settings::{Appearance, Settings};
use km_platform::paths::Paths;

const PAGE_KEY: &str = "page";

/// Reads which page was open in the previous session.
pub fn restore_page(storage: &dyn eframe::Storage) -> Option<Page> {
    eframe::get_value(storage, PAGE_KEY)
}

pub struct App {
    page: Page,
    content: Pages,
    /// Settings that the window currently shows.
    applied: Option<Settings>,
    /// Settings that are stored on disk.
    saved: Settings,
    problem: Option<String>,
    /// Why the settings file could not be read. It is left alone then, so that
    /// the user can repair it.
    unreadable: Option<String>,
    /// Whether to ask about unsaved changes before closing.
    closing: bool,
}

fn section_label(page: Page) -> String {
    format!("{}  {}", page.icon(), page.title())
}

const NAME: &str = "Key Manager";
/// Follows the name of a section with unsaved changes.
const UNSAVED: &str = " *";

fn name_font(appearance: &Appearance) -> FontId {
    FontId::new(appearance.font_size * 1.15, theme::heading_family())
}

fn symbol_font(appearance: &Appearance) -> FontId {
    FontId::proportional(appearance.font_size * 1.7)
}

/// Width at which every line of the sidebar fits, in the current text size.
fn sidebar_width(ui: &Ui, appearance: &Appearance) -> f32 {
    let width = |text: String, font| {
        let color = egui::Color32::PLACEHOLDER;
        ui.painter().layout_no_wrap(text, font, color).size().x
    };
    let body = egui::TextStyle::Button.resolve(ui.style());
    let sections = Page::ALL
        .iter()
        .map(|&page| width(section_label(page) + UNSAVED, body.clone()))
        .fold(0.0, f32::max);
    let logo = width(icon::SHIELD_CHECK.to_owned(), symbol_font(appearance))
        + appearance.font_size * 0.5
        + width(NAME.to_owned(), name_font(appearance));
    let margin = egui::Frame::side_top_panel(ui.style())
        .total_margin()
        .sum()
        .x;
    // One point more, so that rounding cannot break a line.
    (sections + 2.0 * ui.spacing().button_padding.x)
        .max(logo)
        .ceil()
        + margin
        + 1.0
}

/// Symbol and name of the application, centred on the widest section below.
fn logo(ui: &mut Ui, appearance: &Appearance) {
    let painter = ui.painter().clone();
    let layout = |text: String, font, color| painter.layout_no_wrap(text, font, color);
    let color = ui.visuals().strong_text_color();
    let name_font = name_font(appearance);
    let symbol = layout(
        icon::SHIELD_CHECK.to_owned(),
        symbol_font(appearance),
        theme::accent(appearance),
    );
    let name = layout(NAME.to_owned(), name_font.clone(), color);
    // Line boxes include empty space, so go by what is visible. Capitals decide
    // about the middle of the text; the tails of `y` and `g` would lower it.
    let shield = symbol.mesh_bounds;
    let capital = layout("K".to_owned(), name_font, color).mesh_bounds;

    let gap = appearance.font_size * 0.5;
    let width = shield.width() + gap + name.size().x;
    let height = shield.height().max(name.size().y);
    let (area, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), height),
        egui::Sense::hover(),
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, NAME));

    let body = egui::TextStyle::Button.resolve(ui.style());
    let widest = Page::ALL
        .iter()
        .map(|&page| layout(section_label(page), body.clone(), color).size().x)
        .fold(0.0, f32::max);
    let middle = area.left() + ui.spacing().button_padding.x + widest / 2.0;
    let left = (middle - width / 2.0).max(area.left());
    let centre = area.center().y;
    let symbol_pos = egui::pos2(left - shield.left(), centre - shield.center().y);
    let name_pos = egui::pos2(left + shield.width() + gap, centre - capital.center().y);
    ui.painter().galley(symbol_pos, symbol, color);
    ui.painter().galley(name_pos, name, color);
}

impl App {
    /// `unreadable` tells why the settings are not the ones from the file.
    pub fn new(
        paths: Paths,
        settings: Settings,
        unreadable: Option<String>,
        page: Option<Page>,
    ) -> Self {
        Self {
            page: page.unwrap_or(Page::Dashboard),
            content: Pages::new(paths, settings.clone()),
            applied: None,
            saved: settings,
            problem: unreadable.clone(),
            unreadable,
            closing: false,
        }
    }

    /// Keeps the application from opening windows of other programs.
    #[cfg(feature = "offscreen")]
    pub const fn forbid_windows(&mut self) {
        self.content.shared.may_open_windows = false;
    }

    fn show_page(&mut self, page: Page) {
        self.content.opened(page);
        self.page = page;
    }

    /// Writes changed settings, once the user has let go of the mouse.
    fn save_settings(&mut self, ui: &Ui) {
        if self.content.shared.settings == self.saved || ui.input(|i| i.pointer.any_down()) {
            return;
        }
        self.saved = self.content.shared.settings.clone();
        if let Some(error) = &self.unreadable {
            self.problem = Some(format!(
                "Your change is not saved, because that would overwrite a settings file with a \
                 mistake in it. Correct the file, then start the program again. {error}"
            ));
            return;
        }
        self.problem = self
            .saved
            .save(&self.content.shared.paths.settings_file())
            .err()
            .map(|error| error.to_string());
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        ui.add_space(16.0);
        logo(ui, &self.content.shared.settings.appearance);
        ui.add_space(16.0);

        ui.with_layout(Layout::top_down_justified(Align::Min), |ui| {
            for &page in Page::ALL {
                let unsaved = self.content.has_unsaved_changes(page);
                let marker = if unsaved { UNSAVED } else { "" };
                let text = section_label(page) + marker;
                if ui.selectable_label(self.page == page, text).clicked() {
                    self.show_page(page);
                }
            }
        });
    }

    /// Keeps the window open while the SSH configuration has unsaved changes.
    fn confirm_close(&mut self, ui: &Ui) {
        let ctx = ui.ctx();
        if ctx.input(|i| i.viewport().close_requested())
            && !self.closing
            && self.content.ssh_config.has_changes()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.closing = true;
        }
        if !self.closing {
            return;
        }
        let (dismissed, (back, discard)) = dialog(ctx, "confirm-close", 380.0, |ui| {
            ui.heading("Close without saving?");
            ui.label("Your changes to the SSH configuration are not saved yet.");
            ui.horizontal(|ui| {
                let back = ui.button("Back to the editor").clicked();
                (back, ui.button("Discard changes and close").clicked())
            })
            .inner
        });
        if discard {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else if back || dismissed {
            self.closing = false;
            self.show_page(Page::SshConfig);
        }
    }

    fn problem_bar(&mut self, ui: &mut Ui) {
        let Some(problem) = &self.problem else { return };
        let mut dismissed = false;
        egui::Panel::top("problem").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let color = ui.visuals().error_fg_color;
                ui.label(RichText::new(icon::WARNING).color(color));
                ui.label(problem);
                dismissed = ui.button("Dismiss").clicked();
            });
        });
        if dismissed {
            self.problem = None;
        }
    }

    /// Draws the whole window.
    pub fn draw(&mut self, ui: &mut Ui) {
        if self.applied.as_ref() != Some(&self.content.shared.settings) {
            theme::apply(ui.ctx(), &self.content.shared.settings.appearance);
            self.applied = Some(self.content.shared.settings.clone());
        }
        // Also the minimum, for a width that was chosen with smaller text.
        let width = sidebar_width(ui, &self.content.shared.settings.appearance);
        egui::Panel::left("sidebar")
            .resizable(true)
            .default_size(width.max(200.0))
            .min_size(width)
            .show(ui, |ui| self.sidebar(ui));
        self.problem_bar(ui);

        let frame = egui::Frame::central_panel(ui.style()).inner_margin(20);
        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            // Every page keeps its own scroll position.
            egui::ScrollArea::vertical()
                .id_salt(self.page)
                .auto_shrink(false)
                .show(ui, |ui| self.content.show(ui, self.page));
        });

        if let Some(page) = self.content.shared.requested.take() {
            self.show_page(page);
        }
        self.content.shared.notices.show(ui);
        self.confirm_close(ui);
        self.save_settings(ui);
    }
}

#[cfg(feature = "offscreen")]
impl super::offscreen::View for App {
    fn draw(&mut self, ui: &mut Ui) {
        Self::draw(self, ui);
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, PAGE_KEY, &self.page);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use km_core::algorithm::SshAlgorithm;

    /// Runs the window with its files in a temporary directory.
    fn harness(dir: &tempfile::TempDir) -> Harness<'static, App> {
        let paths = Paths::below(dir.path());
        window(App::new(paths, Settings::default(), None, None))
    }

    fn window(app: App) -> Harness<'static, App> {
        let mut harness = Harness::builder()
            .with_size([1100.0, 1400.0])
            .with_max_steps(200)
            .with_context_setup(theme::install_fonts)
            .build_ui_state(|ui, app: &mut App| app.draw(ui), app);
        // The dashboard shows a spinner until the system check finishes.
        harness.run_steps(5);
        harness
    }

    fn open(harness: &mut Harness<'static, App>, page: Page) {
        harness.state_mut().show_page(page);
        harness.run_steps(5);
    }

    #[test]
    fn dashboard_opens_first() {
        let dir = tempfile::tempdir().unwrap();
        let harness = harness(&dir);
        assert_eq!(harness.state().page, Page::Dashboard);
    }

    #[test]
    fn sidebar_opens_the_settings() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        harness.get_by_label_contains("  Settings").click();
        harness.run_steps(5);
        assert_eq!(harness.state().page, Page::Settings);
    }

    #[test]
    fn algorithms_page_marks_the_post_quantum_default() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::Algorithms);
        assert!(
            harness
                .query_by_label(SshAlgorithm::MlDsa44Ed25519.label())
                .is_some()
        );
    }

    #[test]
    fn changed_settings_are_written_to_disk() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        harness.state_mut().content.shared.settings.defaults.ssh = SshAlgorithm::Ed25519;
        harness.run_steps(2);
        let file = Paths::below(dir.path()).settings_file();
        let stored = Settings::load(&file).unwrap();
        assert_eq!(stored.defaults.ssh, SshAlgorithm::Ed25519);
    }

    #[test]
    fn unreadable_settings_file_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let file = paths.settings_file();
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "terminal = kitty\n").unwrap();
        let error = Settings::load(&file).unwrap_err().to_string();
        let app = App::new(paths, Settings::default(), Some(error), None);
        let mut harness = window(app);
        harness.state_mut().content.shared.settings.defaults.ssh = SshAlgorithm::Ed25519;
        harness.run_steps(2);
        assert_eq!(std::fs::read(&file).unwrap(), b"terminal = kitty\n");
        assert!(
            harness
                .query_by_label_contains("Your change is not saved")
                .is_some()
        );
    }

    #[test]
    fn text_size_changes_only_when_the_slider_is_released() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::Settings);
        let slider = |harness: &Harness<'static, App>| {
            harness
                .get_by_role_and_label(egui::Role::Slider, "Text size")
                .rect()
        };
        let text = |harness: &Harness<'static, App>| {
            egui::TextStyle::Body
                .resolve(&harness.ctx.global_style())
                .size
        };
        let (before, old_text) = (slider(&harness), text(&harness));
        harness.drag_at(before.center());
        harness.run_steps(2);
        for x in [before.right() - 20.0, before.right() - 2.0] {
            harness.hover_at(egui::pos2(x, before.center().y));
            harness.run_steps(2);
            assert_eq!(slider(&harness), before);
            assert_eq!(text(&harness), old_text);
        }
        harness.drop_at(egui::pos2(before.right() - 2.0, before.center().y));
        harness.run_steps(3);
        assert!(text(&harness) > old_text);
    }

    #[test]
    fn sidebar_shows_every_section_on_one_line() {
        for size in [10.0, 14.0, 18.0, 24.0] {
            let dir = tempfile::tempdir().unwrap();
            let mut harness = harness(&dir);
            // Starts with the width that belongs to the usual text size.
            harness
                .state_mut()
                .content
                .shared
                .settings
                .appearance
                .font_size = size;
            harness.run_steps(5);
            let body = egui::TextStyle::Button.resolve(&harness.ctx.global_style());
            for &page in Page::ALL {
                let label = section_label(page);
                let needed = harness.ctx.fonts_mut(|fonts| {
                    let color = egui::Color32::PLACEHOLDER;
                    fonts.layout_no_wrap(label.clone(), body.clone(), color)
                });
                let button = harness.get_by_label(&label).rect();
                let padding = 2.0 * harness.ctx.global_style().spacing.button_padding;
                assert!(
                    button.width() >= needed.size().x + padding.x,
                    "{size}: {label}"
                );
                let one_line = needed.size().y + padding.y;
                let lowest = harness.ctx.global_style().spacing.interact_size.y;
                assert!(
                    button.height() <= one_line.max(lowest) + 1.0,
                    "{size}: {label}"
                );
            }
        }
    }

    #[test]
    fn opening_the_window_does_not_write_settings() {
        let dir = tempfile::tempdir().unwrap();
        let _harness = harness(&dir);
        assert!(!Paths::below(dir.path()).settings_file().exists());
    }

    fn type_into(harness: &mut Harness<'static, App>, label: &str, text: &str) {
        harness.get_by_label(label).focus();
        harness.run_steps(2);
        harness.get_by_label(label).type_text(text);
        harness.run_steps(2);
    }

    #[test]
    fn new_key_form_creates_a_protected_post_quantum_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::SshKeys);
        harness.get_by_label_contains("New key").click();
        harness.run_steps(3);
        type_into(&mut harness, "Passphrase", "correct horse");
        type_into(&mut harness, "Repeat the passphrase", "correct horse");
        harness.get_by_label("Create key").click();
        let store = km_ssh::store::KeyStore::new(dir.path().join("ssh"));
        for _ in 0..500 {
            harness.run_steps(1);
            if !store.list().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let key = &store.list().unwrap()[0];
        assert_eq!(key.algorithm, "ML-DSA-44 + Ed25519");
        assert_eq!(key.private, km_ssh::store::PrivatePart::Encrypted);
    }

    #[test]
    fn git_page_shows_the_changes_before_it_saves_them() {
        if km_platform::tools::find_program("git").is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let file = paths.git_config().unwrap();
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let before = "[user]\n\temail = me@example.org\n";
        std::fs::write(&file, before).unwrap();
        km_ssh::store::KeyStore::new(paths.ssh())
            .generate("id", SshAlgorithm::default(), "", None)
            .unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::Git);
        wait_for(&mut harness, |harness| {
            harness.query_by_label("Save changes").is_some()
        });
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
        harness.get_by_label("Save changes").click();
        wait_for(&mut harness, move |_| {
            let text = std::fs::read_to_string(&file).unwrap_or_default();
            text.contains("format = ssh") && text.contains("allowedSignersFile")
        });
    }

    #[test]
    fn long_passphrases_are_not_cut_off() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::SshKeys);
        harness.get_by_label_contains("New key").click();
        harness.run_steps(3);
        let long = "correct horse ".repeat(20);
        type_into(&mut harness, "Passphrase", &long);
        type_into(&mut harness, "Repeat the passphrase", &long);
        harness.get_by_label("Create key").click();
        let store = km_ssh::store::KeyStore::new(dir.path().join("ssh"));
        let list = store.clone();
        wait_for(&mut harness, move |_| !list.list().unwrap().is_empty());
        let name = &store.list().unwrap()[0].name;
        store.load(name, Some(&long.into())).unwrap();
    }

    #[test]
    fn use_for_a_host_chooses_that_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = km_ssh::store::KeyStore::new(dir.path().join("ssh"));
        for name in ["first", "second"] {
            store
                .generate(name, SshAlgorithm::Ed25519, "", None)
                .unwrap();
        }
        let mut harness = harness(&dir);
        open(&mut harness, Page::SshKeys);
        wait_for(&mut harness, |h| {
            h.query_by_label_contains("  second").is_some()
        });
        harness.get_by_label_contains("  second").click();
        harness.run_steps(3);
        harness.get_by_label_contains("Use for a host").click();
        harness.run_steps(3);
        assert_eq!(harness.state().page, Page::Hosts);
        let chosen = |h: &Harness<'static, App>| {
            h.query_by_role(egui::Role::ComboBox)
                .and_then(|node| node.value())
        };
        assert_eq!(chosen(&harness).as_deref(), Some("second"));
    }

    #[test]
    fn new_openpgp_key_is_post_quantum_and_protected() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::OpenPgp);
        harness.get_by_label_contains("New key").click();
        harness.run_steps(3);
        type_into(&mut harness, "Name", "Me");
        type_into(&mut harness, "Email address", "me@example.org");
        type_into(&mut harness, "Passphrase", "correct horse");
        type_into(&mut harness, "Repeat the passphrase", "correct horse");
        harness.get_by_label("Create key").click();
        let store = km_pgp::store::KeyStore::new(Paths::below(dir.path()).openpgp());
        for _ in 0..500 {
            harness.run_steps(1);
            if !store.list().unwrap().keys.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let key = &store.list().unwrap().keys[0];
        assert_eq!(key.info.name(), "Me <me@example.org>");
        assert!(key.info.strength.unwrap().is_quantum_safe());
        assert!(key.info.expires.is_some());
        assert_eq!(key.secret, km_pgp::store::SecretPart::Encrypted);
    }

    #[test]
    fn sidebar_works_right_after_a_dialog_was_closed() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::SshKeys);
        harness.get_by_label_contains("New key").click();
        harness.run_steps(3);
        harness.input_mut().events.push(egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
        // Draws only as many frames as the window asks for, like a desktop.
        harness.run();
        let target = harness.get_by_label_contains("  Hosts").rect().center();
        let button = |pressed| egui::Event::PointerButton {
            pos: target,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        // All in one frame, which a quick click on a slow display produces.
        let events = [
            egui::Event::PointerMoved(target),
            button(true),
            button(false),
        ];
        harness.input_mut().events.extend(events);
        harness.run_steps(3);
        assert_eq!(harness.state().page, Page::Hosts);
    }

    /// Opens the configuration and adds a host in the editor.
    fn edit_config(dir: &tempfile::TempDir) -> (Harness<'static, App>, std::path::PathBuf) {
        let path = dir.path().join("ssh/config");
        std::fs::create_dir(dir.path().join("ssh")).unwrap();
        std::fs::write(&path, "Host old\n").unwrap();
        let mut harness = harness(dir);
        open(&mut harness, Page::SshConfig);
        type_into(&mut harness, "New host", "fresh");
        harness.get_by_label_contains("  Add").click();
        harness.run_steps(3);
        assert!(harness.state().content.ssh_config.has_changes());
        assert!(harness.query_by_label_contains("SSH config *").is_some());
        (harness, path)
    }

    #[test]
    fn config_edits_do_not_touch_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let (_harness, path) = edit_config(&dir);
        assert_eq!(std::fs::read_to_string(path).unwrap(), "Host old\n");
    }

    #[test]
    fn home_manager_options_follow_unsaved_edits() {
        let dir = tempfile::tempdir().unwrap();
        let (harness, _path) = edit_config(&dir);
        let label = "The file contents above for your Nix configuration.";
        let options = harness.get_by_role_and_label(egui::Role::MultilineTextInput, label);
        assert!(options.value().unwrap().contains("fresh"));
    }

    #[test]
    fn config_is_saved_with_a_backup_after_review() {
        let dir = tempfile::tempdir().unwrap();
        let (mut harness, path) = edit_config(&dir);
        harness.get_by_label_contains("Review and save").click();
        harness.run_steps(3);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "Host old\n");
        harness.get_by_label("Back up and save").click();
        harness.run_steps(3);
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("Host fresh")
        );
        let backups = std::fs::read_dir(dir.path().join("ssh/backups")).unwrap();
        assert_eq!(backups.count(), 1);
    }

    /// Draws frames until `done`, while background work goes on.
    #[track_caller]
    fn wait_for(
        harness: &mut Harness<'static, App>,
        done: impl Fn(&Harness<'static, App>) -> bool,
    ) {
        for _ in 0..1000 {
            harness.run_steps(1);
            if done(harness) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the expected change did not happen");
    }

    fn press(harness: &mut Harness<'static, App>, label: &str) {
        harness
            .get_by_role_and_label(egui::Role::Button, label)
            .click();
    }

    fn output(harness: &Harness<'static, App>, label: &str) -> Option<String> {
        harness
            .query_by_role_and_label(egui::Role::MultilineTextInput, label)
            .and_then(|node| node.value())
    }

    fn create_own_key(dir: &tempfile::TempDir) {
        km_pgp::store::KeyStore::new(Paths::below(dir.path()).openpgp())
            .generate(Settings::default().defaults.pgp, "Me", None, None)
            .unwrap();
    }

    #[test]
    fn text_is_signed_and_checked() {
        let dir = tempfile::tempdir().unwrap();
        create_own_key(&dir);
        let mut harness = harness(&dir);
        open(&mut harness, Page::Signing);
        wait_for(&mut harness, |h| h.query_by_label("Sign with").is_some());
        type_into(&mut harness, "Text or file to sign", "hello");
        press(&mut harness, "Sign");
        wait_for(&mut harness, |h| output(h, "Signed").is_some());
        let signed = output(&harness, "Signed").unwrap();
        type_into(&mut harness, "Signed text or signature file", &signed);
        press(&mut harness, "Check");
        let valid = |h: &Harness<'static, App>| {
            h.query_by_label_contains("Valid signature by Me.")
                .is_some()
        };
        wait_for(&mut harness, valid);
        // The result is about the text before, not about this one.
        type_into(&mut harness, "Signed text or signature file", "x");
        assert!(!valid(&harness));
    }

    #[test]
    fn text_is_encrypted_and_decrypted() {
        let dir = tempfile::tempdir().unwrap();
        create_own_key(&dir);
        let mut harness = harness(&dir);
        open(&mut harness, Page::Encryption);
        wait_for(&mut harness, |h| h.query_by_label("Me (you)").is_some());
        type_into(&mut harness, "Text or file to encrypt", "hello");
        // Nobody is chosen yet, so nothing may happen.
        press(&mut harness, "Encrypt");
        harness.run_steps(5);
        assert_eq!(output(&harness, "Encrypted"), None);
        harness.get_by_label("Me (you)").click();
        harness.run_steps(3);
        press(&mut harness, "Encrypt");
        wait_for(&mut harness, |h| output(h, "Encrypted").is_some());
        let message = output(&harness, "Encrypted").unwrap();
        assert!(message.starts_with("-----BEGIN PGP MESSAGE"), "{message}");
        type_into(&mut harness, "Encrypted text or file", &message);
        wait_for(&mut harness, |h| {
            h.query_by_label("Opens with the key of Me.").is_some()
        });
        press(&mut harness, "Decrypt");
        wait_for(&mut harness, |h| output(h, "Decrypted").is_some());
        assert_eq!(output(&harness, "Decrypted").unwrap(), "hello");
        type_into(&mut harness, "Encrypted text or file", "x");
        assert_eq!(output(&harness, "Decrypted"), None);
    }
}
