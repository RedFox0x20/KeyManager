//! The main window: a sidebar for navigation, and the current page.

mod sidebar;

use super::about;
use super::accessible::hide_icons;
use super::advisory::{self, Before};
use super::clipboard::{Clipboard, Outcome, take_copied};
use super::commands::Command;
use super::dropped::Dropped;
use super::logo;
use super::pages::{Page, Pages};
use super::palette::{Choice, Palette};
use super::theme;
use super::widgets::{came_back, dialog, follow_focus, forget_secrets, item_title, scroll_to_card};
use super::worker;
use crate::ssh_include;
use egui::{Event, Key, RichText, Ui};
use egui_phosphor::regular as icon;
use km_core::settings::{Settings, SettingsError};
use km_platform::paths::Paths;
#[cfg(feature = "offscreen")]
use km_ssh::tailscale::Tailscale;
use sidebar::{MenuFocus, sidebar_width, visible_pages};

const PAGE_KEY: &str = "page";

/// Reads which page was open in the previous session.
pub fn restore_page(storage: &dyn eframe::Storage) -> Option<Page> {
    eframe::get_value(storage, PAGE_KEY)
}

/// How far the question before closing the window is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Closing {
    NotAsked,
    Asked,
    /// The user agreed to lose something.
    Agreed,
}

/// How far the way from a form to an advisory is, which has this title.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leaving {
    Asked(&'static str),
    /// The user agreed, so the form closes in the next frame.
    Agreed(&'static str),
}

pub struct App {
    page: Page,
    /// The page whose fields may hold passphrases.
    secrets_of: Page,
    /// The page whose name the sidebar has already scrolled to.
    shown_in_sidebar: Option<Page>,
    menu_focus: MenuFocus,
    content: Pages,
    /// Settings that the window currently shows.
    applied: Option<Settings>,
    /// Settings that are stored on disk, as far as the window knows.
    saved: Settings,
    /// Settings that could not be saved, so that this is not tried in every
    /// frame.
    unsaved: Option<Settings>,
    /// Whether the file may have changed while the user was elsewhere.
    outdated: bool,
    /// What is wrong with the settings.
    problem: Option<String>,
    closing: Closing,
    leaving: Option<Leaving>,
    /// The command palette while it is open.
    palette: Option<Palette>,
    help: bool,
    dropped: Dropped,
    /// Where secrets are copied to. There is none without a real window.
    clipboard: Option<Clipboard>,
}

/// Removes a typed question mark, and tells whether there was one. Its key
/// differs between keyboards, so the text counts.
fn take_question_mark(input: &mut egui::InputState) -> bool {
    let before = input.events.len();
    input
        .events
        .retain(|event| !matches!(event, Event::Text(text) if text == "?"));
    input.events.len() != before
}

fn help_table(ui: &mut Ui) {
    let general = [
        ("Tab".to_owned(), "Next control"),
        ("Shift+Tab".to_owned(), "Previous control"),
        (Key::Space.name().to_owned(), "Use the control"),
        (Key::Escape.name().to_owned(), "Close a dialog"),
        ("Shift+F10".to_owned(), "Move or hide a section"),
        ("?".to_owned(), "Show the shortcuts"),
    ];
    // Nothing here is clicked, so the lines can be close to each other.
    ui.spacing_mut().interact_size.y = 0.0;
    let grid = egui::Grid::new("help").num_columns(2).spacing([24.0, 6.0]);
    grid.show(ui, |ui| {
        let mut row = |keys: &str, title: &str| {
            item_title(ui, keys);
            ui.label(title);
            ui.end_row();
        };
        for command in Command::all() {
            if let Some(shortcut) = command.shortcut() {
                row(&shortcut.to_string(), &command.title());
            }
        }
        for (keys, title) in general {
            row(&keys, title);
        }
    });
}

/// Part of the margin of a page that its scroll bar uses.
const SCROLL_BAR_SPACE: i8 = 14;

impl App {
    /// `problem` tells why the settings are not the ones from the file.
    pub fn new(
        paths: Paths,
        settings: Settings,
        problem: Option<String>,
        page: Option<Page>,
    ) -> Self {
        let page = page.unwrap_or(Page::Dashboard);
        Self {
            page,
            secrets_of: page,
            shown_in_sidebar: None,
            menu_focus: MenuFocus::default(),
            content: Pages::new(paths, settings.clone()),
            applied: None,
            saved: settings,
            unsaved: None,
            outdated: false,
            problem,
            closing: Closing::NotAsked,
            leaving: None,
            palette: None,
            help: false,
            dropped: Dropped::default(),
            clipboard: None,
        }
    }

    /// Lets the user copy secrets to this clipboard.
    pub fn use_clipboard(&mut self, clipboard: Clipboard) {
        self.clipboard = Some(clipboard);
    }

    /// Lets OpenSSH read the hosts that this program keeps, the first time that it runs.
    pub fn include_hosts(&mut self) {
        let shared = &mut self.content.shared;
        match ssh_include::include_once(&shared.paths) {
            Ok(true) => shared.notices.success(
                "Key Manager keeps your hosts in ~/.ssh/keymanager.conf. One line in \
                 ~/.ssh/config now includes that file. Nothing else has changed there.",
            ),
            Ok(false) => {}
            Err(error) => shared.notices.error(format!(
                "~/.ssh/config could not be changed, so OpenSSH does not find the hosts of Key \
                 Manager. {error:#}"
            )),
        }
    }

    /// Copies the secret that the user wanted to have, and says what became of it.
    fn copy_secrets(&mut self, ui: &Ui) {
        let notices = &mut self.content.shared.notices;
        let secret = take_copied(ui.ctx());
        let Some(clipboard) = &self.clipboard else {
            if secret.is_some() {
                notices.error("The clipboard cannot be used.");
            }
            return;
        };
        if let Some(secret) = secret {
            clipboard.copy(secret);
        }
        while let Some(outcome) = clipboard.outcome() {
            match outcome {
                Outcome::Copied => {
                    notices.success("Copied. It stays in the clipboard for one minute.");
                }
                Outcome::Unreachable(secret) => {
                    ui.ctx().copy_text(secret.to_string());
                    notices.success(
                        "Copied. It cannot be removed later, so copy something else after you \
                         used it.",
                    );
                }
                Outcome::Failed(error) => notices.error(format!("Not copied: {error}")),
            }
        }
    }

    /// Keeps the application from opening windows of other programs, and from
    /// asking the user's Tailscale. A sample can be in the home it works with.
    #[cfg(feature = "offscreen")]
    pub fn forbid_windows(&mut self) {
        self.content.shared.may_open_windows = false;
        // The devices of the user do not belong into a picture.
        let sample = self.content.shared.paths.home().join("bin/tailscale");
        self.content.shared.tailscale = Tailscale::at(sample);
    }

    fn show_page(&mut self, page: Page) {
        let sidebar = &mut self.content.shared.settings.sidebar;
        if page.is_visible(sidebar) {
            sidebar.collapsed.remove(page.group().id());
        }
        self.content.opened(page);
        self.page = page;
    }

    /// Erases what was typed as a passphrase once another page is open.
    fn forget_secrets(&mut self, ui: &Ui) {
        if std::mem::replace(&mut self.secrets_of, self.page) != self.page {
            forget_secrets(ui.ctx());
        }
    }

    /// Whether the user is still changing a setting, with the mouse or by typing.
    fn is_changing(&self, ui: &Ui) -> bool {
        let is_typing = self.page == Page::Settings && self.content.settings.is_typing();
        ui.input(|input| {
            // Nothing may be lost when the window closes, or while it waits.
            let stays = input.focused && !input.viewport().close_requested();
            stays && (input.pointer.any_down() || is_typing)
        })
    }

    /// Writes changed settings, once the user has finished the change, and takes
    /// over what other processes changed.
    fn sync_settings(&mut self, ui: &Ui) {
        if came_back(ui) {
            self.outdated = true;
            // The user may have installed another version of a program meanwhile.
            let context = ui.ctx().clone();
            crate::new_keys::refresh(false, move || context.request_repaint());
        }
        if self.is_changing(ui) {
            return;
        }
        let shared = &mut self.content.shared;
        let outdated = std::mem::take(&mut self.outdated);
        let stored = if shared.settings != self.saved {
            if !outdated && self.unsaved.as_ref() == Some(&shared.settings) {
                return;
            }
            shared.settings.save_changes(&self.saved, &shared.paths)
        } else if outdated {
            Settings::load(&shared.paths)
        } else {
            return;
        };
        match stored {
            Ok(settings) => {
                self.saved = settings.clone();
                self.unsaved = None;
                self.problem = None;
                shared.settings = settings;
            }
            // The file is left alone, so that the user can repair it.
            Err(
                error @ (SettingsError::Read { .. }
                | SettingsError::Parse { .. }
                | SettingsError::Combine(_)),
            ) if shared.settings != self.saved => {
                self.problem = Some(format!(
                    "Your change is not saved, because the settings file cannot be used. Correct \
                     the file, then come back to this window. {error}"
                ));
                self.unsaved = Some(shared.settings.clone());
            }
            Err(error) => {
                self.problem = Some(error.to_string());
                self.unsaved = Some(shared.settings.clone());
            }
        }
    }

    /// Carries out the command whose shortcut was pressed.
    fn react_to_keys(&mut self, ui: &Ui) {
        // A dialog may hold input that would be lost.
        let dialog_open = !ui.memory(|memory| memory.allows_interaction(ui.layer_id()));
        if dialog_open {
            return;
        }
        let command = ui.input_mut(Command::pressed);
        if let Some(command) = command {
            self.run(command);
        } else if !ui.ctx().text_edit_focused() && ui.input_mut(take_question_mark) {
            self.run(Command::Help);
        }
    }

    fn run(&mut self, command: Command) {
        match command {
            Command::Palette => self.palette = Some(Palette::default()),
            Command::Help => self.help = true,
            Command::NextPage => self.move_by(1),
            Command::PreviousPage => self.move_by(-1),
            Command::Open(page) => self.show_page(page),
            Command::Start(intent) => self.content.shared.start(intent, None),
        }
    }

    /// Goes to a section further down or up, and round at the ends.
    fn move_by(&mut self, step: isize) {
        let pages = visible_pages(&self.content.shared.settings.sidebar);
        let current = pages.iter().position(|page| *page == self.page);
        let next = match current {
            Some(current) => current
                .checked_add_signed(step)
                .unwrap_or(pages.len().saturating_sub(1)),
            None => 0,
        };
        if let Some(&page) = pages.get(next).or(pages.first()) {
            self.show_page(page);
        }
    }

    fn palette(&mut self, ui: &Ui) {
        let Some(palette) = &mut self.palette else {
            return;
        };
        match palette.show(ui.ctx()) {
            Choice::None => {}
            Choice::Close => self.palette = None,
            Choice::Run(command) => {
                self.palette = None;
                self.run(command);
            }
        }
    }

    fn help(&mut self, ui: &Ui) {
        if !self.help {
            return;
        }
        let (dismissed, close) = dialog(ui.ctx(), "help", 460.0, |ui| {
            ui.heading("Keyboard shortcuts");
            egui::ScrollArea::vertical()
                .max_height(ui.ctx().content_rect().height() * 0.6)
                .show(ui, help_table);
            ui.add_space(8.0);
            ui.button("Close").clicked()
        });
        self.help = !(dismissed || close);
    }

    /// Goes to the advisory that the user wants to read. A form closes first, if the user
    /// agrees.
    fn open_advisory(&mut self, ui: &Ui) {
        let ctx = ui.ctx();
        if let Some(Leaving::Agreed(title)) = self.leaving {
            // The form was just drawn for the last time.
            self.leaving = None;
            advisory::close_forms(ctx, false);
            self.show_advisory(ui, title);
            return;
        }
        if let Some(wish) = advisory::take_wish(ctx) {
            match wish.before {
                Before::Nothing => self.show_advisory(ui, wish.title),
                Before::Question => self.leaving = Some(Leaving::Asked(wish.title)),
            }
        }
        let Some(Leaving::Asked(title)) = self.leaving else {
            return;
        };
        let (dismissed, (stay, go)) = dialog(ctx, "leave-form", 380.0, |ui| {
            ui.heading("Leave this form?");
            ui.label("The advisory is on another page. What you entered here will be lost.");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                (
                    ui.button("Stay").clicked(),
                    ui.button("Read the advisory").clicked(),
                )
            })
            .inner
        });
        if go {
            self.leaving = Some(Leaving::Agreed(title));
            ctx.request_repaint();
        } else if stay || dismissed {
            self.leaving = None;
        }
    }

    fn show_advisory(&mut self, ui: &Ui, title: &'static str) {
        self.show_page(Page::Advisories);
        scroll_to_card(ui, title);
        ui.ctx().request_repaint();
    }

    /// Asks before something is lost by closing the window.
    fn confirm_close(&mut self, ui: &Ui) {
        let ctx = ui.ctx();
        let is_requested = ctx.input(|input| input.viewport().close_requested());
        match self.closing {
            Closing::NotAsked if !is_requested => return,
            Closing::NotAsked | Closing::Asked => {}
            Closing::Agreed => return,
        }
        let has_changes = self.content.ssh_config.has_changes();
        let has_secrets = self.content.has_new_secrets();
        let is_acting = worker::is_acting(ctx);
        if !(has_changes || has_secrets || is_acting) {
            self.closing = Closing::NotAsked;
            return;
        }
        self.closing = Closing::Asked;
        if is_requested {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        let (title, back, close) = if has_changes {
            let close = "Discard changes and close";
            ("Close without saving?", "Back to the editor", close)
        } else {
            ("Close the window?", "Back", "Close anyway")
        };
        let (dismissed, (back, close)) = dialog(ctx, "confirm-close", 380.0, |ui| {
            ui.heading(title);
            if has_changes {
                ui.label("Your changes to the SSH configuration are not saved yet.");
            }
            if has_secrets {
                ui.label(
                    "The secrets of your new backup are still on the screen. Without them, \
                     nobody can open it, and they are not stored anywhere.",
                );
            }
            if is_acting {
                ui.label("Something is still running. Closing the window stops it.");
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| (ui.button(back).clicked(), ui.button(close).clicked()))
                .inner
        });
        if close {
            self.closing = Closing::Agreed;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else if back || dismissed {
            self.closing = Closing::NotAsked;
            if has_changes {
                self.show_page(Page::SshConfig);
            } else if has_secrets {
                self.show_page(Page::Backup);
            }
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
            let appearance = &self.content.shared.settings.appearance;
            theme::apply(ui.ctx(), appearance);
            // The window opens with the icon from the settings.
            if let Some(before) = &self.applied
                && before.appearance.icon != appearance.icon
            {
                let picture = logo::window_icon(appearance.icon);
                let command = egui::ViewportCommand::Icon(Some(picture.into()));
                ui.ctx().send_viewport_cmd(command);
            }
            self.applied = Some(self.content.shared.settings.clone());
        }
        self.react_to_keys(ui);
        // Also the minimum, for a width that was chosen with smaller text.
        let width = sidebar_width(ui, &self.content.shared.settings.appearance);
        egui::Panel::left("sidebar")
            .resizable(true)
            .default_size(width.max(200.0))
            .min_size(width)
            .show(ui, |ui| self.sidebar(ui));
        // After the sidebar, which the keyboard has to reach first.
        about::line(ui);
        self.problem_bar(ui);
        self.forget_secrets(ui);
        self.content.collect();
        if matches!(self.leaving, Some(Leaving::Agreed(_))) {
            advisory::close_forms(ui.ctx(), true);
        }

        let mut margin = egui::Margin::same(20);
        if !self.page.scrolls_itself() {
            // The scroll bar goes there, or it would cover the edges of the cards.
            margin.right -= SCROLL_BAR_SPACE;
        }
        let frame = egui::Frame::central_panel(ui.style()).inner_margin(margin);
        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            if self.page.scrolls_itself() {
                self.content.show(ui, self.page);
                return;
            }
            // Every page keeps its own scroll position.
            egui::ScrollArea::vertical()
                .id_salt(self.page)
                .auto_shrink(false)
                .show(ui, |ui| {
                    ui.set_max_width(ui.available_width() - f32::from(SCROLL_BAR_SPACE));
                    self.content.show(ui, self.page);
                    follow_focus(ui);
                });
        });
        // An action that the page did not take must not start later.
        if self.content.shared.requested.is_none() {
            self.content.shared.take_request(self.page);
        }
        self.dropped.show(ui, self.page, &mut self.content.shared);
        self.palette(ui);
        self.help(ui);
        self.open_advisory(ui);

        if let Some(page) = self.content.shared.requested.take() {
            self.show_page(page);
        }
        self.forget_secrets(ui);
        self.copy_secrets(ui);
        self.content.shared.notices.show(ui);
        self.confirm_close(ui);
        self.sync_settings(ui);
        theme::show_focus(ui.ctx());
        hide_icons(ui.ctx());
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

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(clipboard) = self.clipboard.take() {
            clipboard.finish();
        }
    }
}

#[cfg(test)]
mod tests {
    mod advisory;
    mod clipboard;
    mod closing;
    mod layout;
    mod sidebar;
    mod ssh_ca;
    #[cfg(unix)]
    mod tailnet;
    mod walk;
    mod wiring;

    use super::sidebar::section_label;
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use km_core::algorithm::{PgpProfile, SshAlgorithm};
    use km_core::settings::{IconColors, Sidebar};

    /// Runs the window with its files in a temporary directory.
    fn harness(dir: &tempfile::TempDir) -> Harness<'static, App> {
        let paths = Paths::below(dir.path());
        let mut settings = Settings::default();
        // Otherwise they depend on the programs of this computer.
        settings.defaults.ssh = Some(SshAlgorithm::default());
        settings.defaults.pgp = Some(PgpProfile::default());
        window(App::new(paths, settings, None, None))
    }

    fn window(mut app: App) -> Harness<'static, App> {
        app.content.shared.may_open_windows = false;
        app.content.shared.tailscale = None;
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

    /// Opens the form for a new SSH key, which waits until the existing ones are read.
    fn open_new_ssh_key(harness: &mut Harness<'static, App>) {
        open(harness, Page::SshKeys);
        harness.get_by_label_contains("New key").click();
        wait_for(harness, |h| h.query_by_label("Create key").is_some());
    }

    #[test]
    fn dashboard_opens_first() {
        let dir = tempfile::tempdir().unwrap();
        let harness = harness(&dir);
        assert_eq!(harness.state().page, Page::Dashboard);
    }

    #[test]
    fn sidebar_shows_on_every_page_that_something_runs() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        let (end, ended) = std::sync::mpsc::channel::<()>();
        let work = worker::Task::action(&harness.ctx, move || ended.recv().is_ok());
        open(&mut harness, Page::Algorithms);
        assert!(harness.query_by_label_contains("Working").is_none());
        wait_for(&mut harness, |h| {
            h.query_by_label_contains("Working").is_some()
        });
        open(&mut harness, Page::Settings);
        assert!(harness.query_by_label_contains("Working").is_some());
        end.send(()).unwrap();
        wait_for(&mut harness, |h| {
            h.query_by_label_contains("Working").is_none()
        });
        drop(work);
    }

    #[test]
    fn sidebar_opens_the_settings() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        harness.get_by_label("Settings").click();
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
        harness.state_mut().content.shared.settings.defaults.ssh = Some(SshAlgorithm::Ed25519);
        harness.run_steps(2);
        let stored = Settings::load(&Paths::below(dir.path())).unwrap();
        assert_eq!(stored.defaults.ssh, Some(SshAlgorithm::Ed25519));
    }

    #[test]
    fn unreadable_settings_file_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let file = paths.settings_file();
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "terminal = kitty\n").unwrap();
        let error = Settings::load(&paths).unwrap_err().to_string();
        let app = App::new(paths, Settings::default(), Some(error), None);
        let mut harness = window(app);
        harness.state_mut().content.shared.settings.defaults.ssh = Some(SshAlgorithm::Ed25519);
        harness.run_steps(2);
        assert_eq!(std::fs::read(&file).unwrap(), b"terminal = kitty\n");
        assert!(
            harness
                .query_by_label_contains("Your change is not saved")
                .is_some()
        );
        // Once it is correct, the change goes there without a new start.
        std::fs::write(&file, "terminal = \"kitty\"\n").unwrap();
        come_back(&mut harness);
        assert!(harness.state().problem.is_none());
        let stored = Settings::load(&Paths::below(dir.path())).unwrap();
        assert_eq!(stored.terminal.as_deref(), Some("kitty"));
        assert_eq!(stored.defaults.ssh, Some(SshAlgorithm::Ed25519));
        assert_eq!(harness.state().content.shared.settings, stored);
    }

    #[test]
    fn typed_setting_is_saved_when_it_is_complete() {
        let field = "Terminal command";
        for way in ["enter", "other page", "other window", "close"] {
            let dir = tempfile::tempdir().unwrap();
            let mut harness = harness(&dir);
            open(&mut harness, Page::Settings);
            harness.get_by_label(field).focus();
            harness.run_steps(2);
            harness.get_by_label(field).type_text("kitty");
            harness.run_steps(2);
            let stored = || Settings::load(&Paths::below(dir.path())).unwrap().terminal;
            assert_eq!(stored(), None, "{way}");
            match way {
                "enter" => harness.key_press(Key::Enter),
                "other page" => harness.state_mut().show_page(Page::Dashboard),
                "other window" => harness.input_mut().focused = false,
                _ => {
                    let input = harness.input_mut();
                    let viewport = input.viewports.entry(input.viewport_id).or_default();
                    viewport.events.push(egui::ViewportEvent::Close);
                }
            }
            harness.run_steps(2);
            assert_eq!(stored().as_deref(), Some("kitty"), "{way}");
        }
    }

    fn come_back(harness: &mut Harness<'static, App>) {
        harness.event(Event::WindowFocused(true));
        harness.run_steps(2);
    }

    #[test]
    fn settings_changed_on_the_command_line_are_kept_and_shown() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let mut harness = harness(&dir);
        let join = |name: &str| {
            Settings::update(&paths, |settings| {
                settings.agent.add(std::path::Path::new(name));
            })
            .unwrap()
        };
        join("/run/a");
        harness.state_mut().content.shared.settings.defaults.ssh = Some(SshAlgorithm::Ed25519);
        harness.run_steps(2);
        let stored = Settings::load(&paths).unwrap();
        assert_eq!(stored.agent.join.len(), 1);
        assert_eq!(stored.defaults.ssh, Some(SshAlgorithm::Ed25519));
        assert_eq!(harness.state().content.shared.settings, stored);
        let stored = join("/run/b");
        come_back(&mut harness);
        assert_eq!(harness.state().content.shared.settings, stored);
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
                let button = harness.get_by_role_and_label(egui::Role::Button, page.title());
                let button = button.rect();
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
    fn leaving_a_page_erases_only_passphrases() {
        const TEXT: &str = "Text or file to encrypt";
        const CHOICE: &str = "Can be opened with a password";
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::Encryption);
        wait_for(&mut harness, |harness| {
            harness.query_by_label(CHOICE).is_some()
        });
        harness.get_by_label(CHOICE).click();
        harness.run_steps(3);
        type_into(&mut harness, "Password", "correct horse");
        type_into(&mut harness, TEXT, "some text");
        let value = |harness: &Harness<'static, App>, label: &str| {
            let node = harness.get_by_label(label).accesskit_node();
            node.value().unwrap_or_default()
        };
        // The page that is open already.
        harness
            .get_by_role_and_label(egui::Role::Button, "Encrypt & decrypt")
            .click();
        harness.run_steps(2);
        // The keys are read again first.
        wait_for(&mut harness, |h| h.query_by_label("Password").is_some());
        assert_ne!(value(&harness, "Password"), "");
        harness.get_by_label("Settings").click();
        harness.run_steps(2);
        open(&mut harness, Page::Encryption);
        wait_for(&mut harness, |h| h.query_by_label("Password").is_some());
        assert_eq!(value(&harness, "Password"), "");
        assert_eq!(value(&harness, TEXT), "some text");
    }

    #[test]
    fn secrets_are_copied_apart_from_other_texts() {
        let copied = |harness: &Harness<'static, App>| {
            let commands = &harness.output().platform_output.commands;
            commands.iter().any(|command| {
                use egui::OutputCommand::{CopyText, TextSelectionSettled};
                matches!(command, CopyText(_) | TextSelectionSettled(_))
            })
        };
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(Paths::below(dir.path()), Settings::default(), None, None);
        let show = |ui: &mut Ui, app: &mut App| {
            crate::gui::pages::parts::secret_box(ui, "Decrypted", "secret text");
            app.copy_secrets(ui);
            app.content.shared.notices.show(ui);
        };
        let mut harness = Harness::builder()
            .with_context_setup(theme::install_fonts)
            .build_ui_state(show, app);
        let board = crate::gui::clipboard::fake::Fake::default();
        let lifetime = std::time::Duration::from_secs(600);
        let clipboard = board.start(&harness.ctx, lifetime);
        harness.state_mut().use_clipboard(clipboard);
        for with_button in [true, false] {
            board.copy_elsewhere("");
            if with_button {
                harness.get_by_label_contains("Copy").click();
            } else {
                harness.get_by_label("Decrypted").focus();
                harness.run_steps(2);
                harness.key_press_modifiers(egui::Modifiers::COMMAND, Key::A);
                harness.step();
                harness.event(Event::Copy);
            }
            for _ in 0..500 {
                harness.step();
                assert!(!copied(&harness));
                std::thread::sleep(std::time::Duration::from_millis(1));
                if board.content().as_deref() == Some("secret text") {
                    break;
                }
            }
            assert_eq!(board.content().as_deref(), Some("secret text"));
        }
        let clipboard = harness.state_mut().clipboard.take().unwrap();
        clipboard.finish();
        assert_eq!(board.content(), None);
    }

    #[test]
    fn key_that_openssh_cannot_use_has_a_warning_until_openssh_changes() {
        let openssh = |keys: &str| {
            let support = km_platform::tools::SshSupport::parse(keys, "");
            crate::new_keys::SAMPLE.set(Some(support));
        };
        let warning = "Your OpenSSH cannot use this kind of key. It needs version 10.6 or newer.";
        openssh("ssh-ed25519\nssh-mldsa44-ed25519@openssh.com");
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        harness.state_mut().content.shared.settings.defaults.ssh = Some(SshAlgorithm::default());
        open_new_ssh_key(&mut harness);
        assert!(harness.query_by_label(warning).is_some());
        harness.get_by_label("Algorithm").click();
        harness.run_steps(3);
        assert!(
            harness
                .query_by_label("ML-DSA-44 + Ed25519 (not supported here)")
                .is_some()
        );
        // An upgrade, while the form stays open.
        openssh("ssh-ed25519\nssh-mldsa44-ed25519");
        harness.run_steps(3);
        assert!(harness.query_by_label(warning).is_none());
        assert!(
            harness
                .query_by_label("ML-DSA-44 + Ed25519 (not supported here)")
                .is_none()
        );
        crate::new_keys::SAMPLE.set(None);
    }

    #[test]
    fn new_key_form_creates_a_protected_post_quantum_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open_new_ssh_key(&mut harness);
        type_into(&mut harness, "Password", "correct horse");
        type_into(&mut harness, "Repeat password", "correct horse");
        harness.get_by_label("Create key").click();
        let store = km_ssh::store::KeyStore::new(dir.path().join("ssh"));
        wait_for(&mut harness, |_| !store.list().unwrap().is_empty());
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
        // The page shows the whole key. A long one could push the button out of the window,
        // depending on where its random letters allow a new line.
        km_ssh::store::KeyStore::new(paths.ssh())
            .generate("id", SshAlgorithm::Ed25519, "", None)
            .unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::Git);
        wait_for(&mut harness, |harness| {
            harness
                .query_by_label("Save to global configuration")
                .is_some()
        });
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
        harness.get_by_label("Save to global configuration").click();
        wait_for(&mut harness, move |_| {
            let text = std::fs::read_to_string(&file).unwrap_or_default();
            text.contains("format = ssh") && text.contains("allowedSignersFile")
        });
    }

    #[test]
    fn buttons_of_a_host_fit_beside_each_other_on_its_card() {
        for size in [12.0, 15.0, 18.0, 22.0] {
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::below(dir.path());
            km_ssh::store::KeyStore::new(paths.ssh())
                .generate("id", SshAlgorithm::Ed25519, "", None)
                .unwrap();
            std::fs::write(paths.ssh_config(), "Host web\n").unwrap();
            let mut harness = harness(&dir);
            let settings = &mut harness.state_mut().content.shared.settings;
            settings.appearance.font_size = size;
            settings.lists.view = km_core::settings::ListView::Grid;
            open(&mut harness, Page::Hosts);
            wait_for(&mut harness, |harness| {
                harness.query_by_label("Both ways").is_some()
            });
            let last = harness.get_by_label("Both ways").rect();
            let install = harness.get_by_label("Install key").rect();
            assert!((last.top() - install.top()).abs() < 1.0, "at {size}");
        }
    }

    #[test]
    fn long_passphrases_are_not_cut_off() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open_new_ssh_key(&mut harness);
        let long = "correct horse ".repeat(20);
        type_into(&mut harness, "Password", &long);
        type_into(&mut harness, "Repeat password", &long);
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
        std::fs::write(dir.path().join("ssh/config"), "Host web\n").unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::SshKeys);
        wait_for(&mut harness, |h| h.query_by_label("second").is_some());
        let buttons = harness.query_all_by_label_contains("Use for a host");
        buttons.last().unwrap().click();
        harness.run_steps(3);
        assert_eq!(harness.state().page, Page::Hosts);
        let chosen = |h: &Harness<'static, App>| {
            h.query_by_role(egui::Role::ComboBox)
                .and_then(|node| node.value())
        };
        let has = |h: &Harness<'static, App>, text| h.query_by_label_contains(text).is_some();
        wait_for(&mut harness, |h| {
            has(h, "Choose a host to install second") && has(h, "Install key")
        });
        harness.get_by_label_contains("Install key").click();
        wait_for(&mut harness, |h| chosen(h).as_deref() == Some("second"));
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
        type_into(&mut harness, "Password", "correct horse");
        type_into(&mut harness, "Repeat password", "correct horse");
        harness.get_by_label("Create key").click();
        let store = km_pgp::store::KeyStore::new(Paths::below(dir.path()).openpgp());
        wait_for(&mut harness, |_| !store.list().unwrap().keys.is_empty());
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
        open_new_ssh_key(&mut harness);
        harness.input_mut().events.push(egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
        // Draws only as many frames as the window asks for, like a desktop.
        harness.run();
        let target = harness.get_by_label("Hosts").rect().center();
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
        harness.get_by_label("Add").click();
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
        wait_for(&mut harness, |h| {
            !h.state().content.ssh_config.has_changes()
        });
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("Host fresh")
        );
        let backups = std::fs::read_dir(dir.path().join("ssh/backups")).unwrap();
        assert_eq!(backups.count(), 1);
    }

    /// Opens the form for the host `alpha`, and types a user name without
    /// leaving the field.
    fn type_user(dir: &tempfile::TempDir) -> Harness<'static, App> {
        std::fs::create_dir(dir.path().join("ssh")).unwrap();
        let text = "Host alpha\n  User me\nHost beta\n  User you\n";
        std::fs::write(dir.path().join("ssh/config"), text).unwrap();
        let mut harness = harness(dir);
        open(&mut harness, Page::SshConfig);
        click_at(&mut harness, "alpha");
        type_into(&mut harness, "User name", "2");
        harness
    }

    /// Clicks with the pointer, which takes the focus away from a field.
    fn click_at(harness: &mut Harness<'static, App>, label: &str) {
        let mut nodes = harness.query_all_by_label_contains(label);
        let target = nodes.next().unwrap().rect().center();
        drop(nodes);
        harness.drag_at(target);
        harness.run_steps(1);
        harness.drop_at(target);
        harness.run_steps(3);
    }

    fn config_text(harness: &Harness<'static, App>) -> String {
        output(harness, "File contents").unwrap()
    }

    #[test]
    fn typed_field_survives_a_click_above_the_form() {
        let typed = "Host alpha\n  User me2\nHost beta\n  User you\n";
        for button in ["beta", "alpha", "Review and save"] {
            let dir = tempfile::tempdir().unwrap();
            let mut harness = type_user(&dir);
            click_at(&mut harness, button);
            assert_eq!(config_text(&harness), typed, "{button}");
        }
    }

    #[test]
    fn typed_field_survives_adding_a_host() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = type_user(&dir);
        type_into(&mut harness, "New host", "gamma");
        // Back in the field, so that the click has to take the focus away.
        type_into(&mut harness, "User name", "3");
        click_at(&mut harness, "Add");
        let text = config_text(&harness);
        assert!(text.contains("User me23\n"), "{text}");
        assert!(text.contains("Host gamma\n"), "{text}");
    }

    #[test]
    fn typed_field_can_be_undone() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = type_user(&dir);
        click_at(&mut harness, "Undo");
        assert!(config_text(&harness).contains("User me\n"));
        click_at(&mut harness, "Redo");
        assert!(config_text(&harness).contains("User me2\n"));
    }

    #[test]
    fn typed_field_counts_as_unsaved_and_survives_leaving_the_page() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = type_user(&dir);
        assert!(harness.query_by_label("Discard and reload").is_some());
        click_at(&mut harness, "Hosts");
        assert_eq!(harness.state().page, Page::Hosts);
        assert!(harness.state().content.ssh_config.has_changes());
        open(&mut harness, Page::SshConfig);
        assert!(config_text(&harness).contains("User me2\n"));
    }

    #[test]
    fn refused_field_keeps_its_host_open() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = type_user(&dir);
        type_into(&mut harness, "User name", "\"");
        click_at(&mut harness, "beta");
        let field = harness.get_by_role_and_label(egui::Role::TextInput, "User name");
        assert!(field.value().unwrap().contains('"'));
        assert!(harness.query_by_label_contains("Remove alpha").is_some());
    }

    /// Draws frames until `done`, while background work goes on. That can take long
    /// if other tests keep the computer busy, so the limit is only for real mistakes.
    #[track_caller]
    fn wait_for(
        harness: &mut Harness<'static, App>,
        done: impl Fn(&Harness<'static, App>) -> bool,
    ) {
        for _ in 0..6000 {
            harness.run_steps(1);
            if done(harness) {
                // What is new has its final place only after some frames, and a click
                // could miss it before.
                harness.run_steps(3);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the expected change did not happen");
    }

    #[test]
    fn keys_made_elsewhere_are_there_when_a_page_opens_again() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let mut harness = harness(&dir);
        for (page, empty) in [
            (Page::SshKeys, "No SSH keys yet"),
            (Page::OpenPgp, "No OpenPGP keys yet"),
        ] {
            open(&mut harness, page);
            wait_for(&mut harness, |h| h.query_by_label(empty).is_some());
        }
        let ssh = km_ssh::store::KeyStore::new(paths.ssh());
        ssh.generate("made", SshAlgorithm::Ed25519, "", None)
            .unwrap();
        let pgp = km_pgp::store::KeyStore::new(paths.openpgp());
        pgp.generate(PgpProfile::GnupgCompatible, "Anna", None, None)
            .unwrap();
        for (page, name) in [(Page::SshKeys, "made"), (Page::OpenPgp, "Anna")] {
            open(&mut harness, page);
            wait_for(&mut harness, |h| {
                h.query_all_by_label(name).next().is_some()
            });
        }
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
            .generate(
                crate::new_keys::pgp(&Settings::default().defaults).algorithm,
                "Me",
                None,
                None,
            )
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
        let tab = harness.get_by_role_and_label(egui::Role::Tab, "Decrypt");
        tab.click();
        harness.run_steps(3);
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

    fn press_key(harness: &mut Harness<'static, App>, modifiers: egui::Modifiers, key: Key) {
        harness.key_press_modifiers(modifiers, key);
        harness.run_steps(3);
    }

    #[derive(Debug)]
    struct TestFile(std::path::PathBuf);

    impl egui::DroppedFile for TestFile {
        fn path(&self) -> &std::path::Path {
            &self.0
        }

        fn bytes(&self) -> Result<Vec<u8>, String> {
            std::fs::read(&self.0).map_err(|error| error.to_string())
        }
    }

    fn drop_file(harness: &mut Harness<'static, App>, path: &std::path::Path) {
        let file = std::sync::Arc::new(TestFile(path.to_owned()));
        harness.input_mut().dropped_files.push(file);
        harness.run_steps(1);
    }

    #[test]
    fn command_palette_works_with_the_keyboard_alone() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        press_key(&mut harness, egui::Modifiers::COMMAND, Key::K);
        harness.event(Event::Text("new openpgp".to_owned()));
        harness.run_steps(3);
        press_key(&mut harness, egui::Modifiers::NONE, Key::Enter);
        harness.run_steps(3);
        assert_eq!(harness.state().page, Page::OpenPgp);
        assert!(harness.query_by_label("Create key").is_some());
        assert!(harness.state().palette.is_none());
    }

    #[test]
    fn arrow_keys_choose_another_result() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        press_key(&mut harness, egui::Modifiers::COMMAND, Key::K);
        harness.event(Event::Text("signature".to_owned()));
        harness.run_steps(3);
        press_key(&mut harness, egui::Modifiers::NONE, Key::ArrowDown);
        press_key(&mut harness, egui::Modifiers::NONE, Key::Enter);
        harness.run_steps(3);
        assert_eq!(harness.state().page, Page::Files);
    }

    #[test]
    fn escape_closes_the_command_palette() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        press_key(&mut harness, egui::Modifiers::COMMAND, Key::K);
        assert!(harness.state().palette.is_some());
        press_key(&mut harness, egui::Modifiers::NONE, Key::Escape);
        assert!(harness.state().palette.is_none());
        assert_eq!(harness.state().page, Page::Dashboard);
    }

    #[test]
    fn question_mark_shows_the_shortcuts_but_can_be_typed() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::SshKeys);
        type_into(&mut harness, "Search", "?");
        assert!(!harness.state().help);
        assert_eq!(harness.get_by_label("Search").value().unwrap(), "?");
        open(&mut harness, Page::Algorithms);
        harness.event(Event::Text("?".to_owned()));
        harness.run_steps(3);
        assert!(harness.query_by_label("Keyboard shortcuts").is_some());
    }

    #[test]
    fn shortcuts_go_through_the_visible_sections() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        let sidebar = &mut harness.state_mut().content.shared.settings.sidebar;
        sidebar.hidden.insert(Page::Agent.id().to_owned());
        press_key(&mut harness, egui::Modifiers::COMMAND, Key::PageDown);
        assert_eq!(harness.state().page, Page::Hardware);
        press_key(&mut harness, egui::Modifiers::COMMAND, Key::PageUp);
        press_key(&mut harness, egui::Modifiers::COMMAND, Key::PageUp);
        assert_eq!(harness.state().page, Page::Settings);
        press_key(&mut harness, egui::Modifiers::COMMAND, Key::PageDown);
        assert_eq!(harness.state().page, Page::Dashboard);
    }

    #[test]
    fn shortcuts_wait_while_a_dialog_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::SshKeys);
        press_key(&mut harness, egui::Modifiers::COMMAND, Key::N);
        wait_for(&mut harness, |h| h.query_by_label("Create key").is_some());
        press_key(&mut harness, egui::Modifiers::COMMAND, Key::Num1);
        assert_eq!(harness.state().page, Page::SshKeys);
    }

    #[test]
    fn dropped_ssh_key_can_be_imported() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::Algorithms);
        let file = dir.path().join("id_other");
        std::fs::write(&file, "-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();
        drop_file(&mut harness, &file);
        wait_for(&mut harness, |h| {
            h.query_by_label("This is an SSH private key.").is_some()
        });
        harness.get_by_label("Import an SSH key").click();
        harness.run_steps(4);
        assert_eq!(harness.state().page, Page::SshKeys);
        let path = harness.get_by_label("Private key file").value().unwrap();
        assert_eq!(path, file.display().to_string());
    }

    #[test]
    fn dropped_signature_is_filled_in_where_it_can_be_checked() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::Signing);
        let file = dir.path().join("a.txt.asc");
        std::fs::write(&file, "-----BEGIN PGP SIGNATURE-----\n").unwrap();
        drop_file(&mut harness, &file);
        let label = "Signed text or signature file";
        wait_for(&mut harness, |h| {
            h.get_by_label(label).value() == Some(file.display().to_string())
        });
    }

    #[test]
    fn dropped_file_that_is_missing_gives_a_message() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        drop_file(&mut harness, &dir.path().join("gone"));
        wait_for(&mut harness, |h| {
            h.query_by_label_contains("Cannot read").is_some()
        });
    }

    #[test]
    fn action_without_a_reaction_does_not_start_later() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        harness
            .state_mut()
            .run(Command::Start(super::super::commands::Intent::TestHost));
        harness.run_steps(3);
        assert_eq!(harness.state().page, Page::Hosts);
        assert_eq!(harness.state().content.shared.request, None);
    }

    #[test]
    fn hidden_card_comes_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        harness.get_by_label("Hide Often used").click();
        harness.run_steps(3);
        assert!(harness.query_by_label("Often used").is_none());
        assert!(harness.query_by_label("First steps").is_some());
        harness.get_by_label("Show hidden cards").click();
        // The tooltip of the button names the card, too, and goes first.
        harness.hover_at(egui::Pos2::ZERO);
        harness.run_steps(5);
        assert!(harness.query_by_label("Often used").is_some());
        assert!(harness.query_by_label("Show hidden cards").is_none());
    }

    #[test]
    fn saved_theme_can_be_used_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::Settings);
        let appearance =
            |h: &Harness<'static, App>| h.state().content.shared.settings.appearance.clone();
        let usual = appearance(&harness);
        type_into(&mut harness, "Name", "Usual");
        harness.get_by_label("Save as theme").click_accesskit();
        harness.run_steps(3);
        let settings = &mut harness.state_mut().content.shared.settings;
        settings.appearance.corner_radius = 0;
        harness.run_steps(3);
        harness.get_by_label("Use Usual").click_accesskit();
        harness.run_steps(3);
        assert_eq!(appearance(&harness), usual);
    }

    #[test]
    fn icon_can_have_other_colors() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::Settings);
        harness.get_by_label("Pink icon").click_accesskit();
        harness.run_steps(3);
        let stored = Settings::load(&Paths::below(dir.path())).unwrap();
        assert_eq!(stored.appearance.icon, IconColors::Pink);
    }

    #[test]
    fn theme_goes_through_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        open(&mut harness, Page::Settings);
        let settings = &mut harness.state_mut().content.shared.settings;
        settings.appearance.accent = [0, 120, 140];
        let file = dir.path().join("Sea.toml");
        type_into(&mut harness, "Theme file", &file.display().to_string());
        harness.get_by_label("Export").click_accesskit();
        wait_for(&mut harness, |_| file.exists());
        harness.get_by_label("Import").click_accesskit();
        let themes = |h: &Harness<'static, App>| h.state().content.shared.settings.themes.clone();
        wait_for(&mut harness, |h| !themes(h).is_empty());
        assert_eq!(themes(&harness)["Sea"].accent, [0, 120, 140]);
    }

    /// Controls without a name, as `role at position`.
    fn unnamed_controls<S>(harness: &Harness<'_, S>) -> Vec<String> {
        use egui::Role;
        use egui::accesskit::Action;
        use egui_kittest::kittest::NodeT;
        let readable = |text: &str| text.chars().any(char::is_alphanumeric);
        harness
            .root()
            .children_recursive()
            .filter_map(|node| {
                let access = node.accesskit_node();
                let role = access.role();
                let control = matches!(
                    role,
                    Role::Button
                        | Role::CheckBox
                        | Role::ColorWell
                        | Role::ComboBox
                        | Role::DisclosureTriangle
                        | Role::Link
                        | Role::MultilineTextInput
                        | Role::PasswordInput
                        | Role::RadioButton
                        | Role::Slider
                        | Role::SpinButton
                        | Role::TextInput
                );
                let supported = |action| access.data().supports_action(action);
                let named = access.label().is_some_and(|label| readable(&label));
                (control && (supported(Action::Click) || supported(Action::Focus)) && !named)
                    .then(|| format!("{role:?} at {:?}", node.rect()))
            })
            .collect()
    }

    #[test]
    fn unnamed_controls_are_found() {
        let harness = Harness::builder()
            .with_context_setup(theme::install_fonts)
            .with_accessibility_check(false)
            .build_ui(|ui| {
                let _ = ui.button(icon::X);
                ui.text_edit_singleline(&mut String::new());
            });
        assert_eq!(unnamed_controls(&harness).len(), 2);
    }

    #[test]
    fn sidebar_scrolls_to_a_section_that_was_opened_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(Paths::below(dir.path()), Settings::default(), None, None);
        let mut harness = window(app);
        harness.set_size(egui::vec2(900.0, 420.0));
        open(&mut harness, Page::Settings);
        harness.run_steps(30);
        let name = Page::Settings.title();
        let entry = harness.get_by_role_and_label(egui::Role::Button, name);
        assert!(entry.rect().bottom() <= 420.0, "{:?}", entry.rect());
    }

    #[test]
    fn tab_reaches_every_section_and_keeps_it_in_view() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(Paths::below(dir.path()), Settings::default(), None, None);
        let mut harness = Harness::builder()
            .with_size([900.0, 420.0])
            .with_max_steps(200)
            .with_context_setup(theme::install_fonts)
            .build_ui_state(|ui, app: &mut App| app.draw(ui), app);
        harness.run_steps(5);
        let mut group = None;
        for page in visible_pages(&Sidebar::default()) {
            if group.replace(page.group()) != Some(page.group()) {
                // The title of the group, which folds it.
                press_key(&mut harness, egui::Modifiers::NONE, Key::Tab);
            }
            press_key(&mut harness, egui::Modifiers::NONE, Key::Tab);
            // Scrolling is animated.
            harness.run_steps(30);
            let section = harness.get_by_role_and_label(egui::Role::Button, page.title());
            assert!(section.is_focused(), "{page:?}");
            let window = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 420.0));
            assert!(window.contains_rect(section.rect()), "{page:?}");
        }
        press_key(&mut harness, egui::Modifiers::NONE, Key::Enter);
        assert_eq!(harness.state().page, Page::Settings);
    }
}
