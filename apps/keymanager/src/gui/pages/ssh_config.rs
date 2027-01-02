//! Editor for the OpenSSH configuration. It writes only when asked to.

use super::Shared;
use super::parts::{Browse, Picker};
use crate::activity::record;
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    buttons, callout, came_back, card, columns, description, diff_lines, field_width, icon_button,
    labelled, name_for_screen_readers, page_header, primary_button, section_gap, text_field,
    working,
};
use crate::gui::worker::{Latest, Task};
use crate::messages::printable_lines;
use crate::ssh_include;
use egui::{ComboBox, Response, RichText, TextEdit, Ui};
use egui_phosphor::regular as icon;
use km_platform::paths::Paths;
use km_ssh::config::{Document, Scope, to_home_manager};
use km_ssh::config_file::ConfigFile;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};

/// Options offered as form fields, with an example for each.
const FIELDS: [(&str, &str, &str); 6] = [
    ("HostName", "Address", "server.example.org"),
    ("User", "User name", "me"),
    ("Port", "Port", "22"),
    ("IdentityFile", "Key file", "~/.ssh/id_mldsa44_ed25519"),
    ("ProxyJump", "Jump host", "gateway.example.org"),
    (KEEP, "Keep key in the agent", "30m"),
];

/// The option that gives a key to the agent at its first use.
const KEEP: &str = "AddKeysToAgent";

/// Common values of [`KEEP`]. Without one, OpenSSH does not give keys to the agent.
const KEEP_FOR: [(&str, &str); 6] = [
    ("", "Not set"),
    ("yes", "Usual time"),
    ("1h", "1 hour"),
    ("4h", "4 hours"),
    ("8h", "8 hours"),
    ("24h", "24 hours"),
];

/// Number of changes that can be undone.
const HISTORY: usize = 200;

pub struct Editor {
    file: ConfigFile,
    text: String,
    undo: Vec<String>,
    redo: Vec<String>,
    host: Option<String>,
    /// Text of the form fields for the selected host.
    fields: [String; FIELDS.len()],
    /// Looks for the key file.
    picker: Picker,
    /// Whether the user types how long the agent keeps the key.
    has_own_time: bool,
    /// The form field that had the focus when it was last drawn.
    typing: Option<usize>,
    new_host: String,
    /// Asks before the file is saved.
    dialogs: Dialogs<()>,
    /// Gets the file once it was saved, or why that failed.
    saved: Option<Receiver<Result<ConfigFile, String>>>,
    /// Why the last attempt to save failed, until the text changes.
    problem: Option<String>,
    /// Whether to look if another program has changed the file.
    is_outdated: bool,
    check: Option<Task<Result<ConfigFile, String>>>,
    /// Whether the file has changed while there were edits.
    differs: bool,
    backups: Latest<Vec<PathBuf>>,
    /// The text that was converted last, and the options for home-manager.
    nix: Option<(String, String)>,
}

impl Editor {
    fn open(path: PathBuf) -> Result<Self, String> {
        let file = ConfigFile::open(path).map_err(|e| e.to_string())?;
        Ok(Self {
            text: file.text().to_owned(),
            file,
            undo: Vec::new(),
            redo: Vec::new(),
            host: None,
            fields: Default::default(),
            picker: Picker::default(),
            has_own_time: false,
            typing: None,
            new_host: String::new(),
            dialogs: Dialogs::new(),
            saved: None,
            problem: None,
            is_outdated: false,
            check: None,
            differs: false,
            backups: Latest::default(),
            nix: None,
        })
    }

    /// The text as options for home-manager. Converting it again in every frame would make
    /// the page slow with many hosts.
    fn nix_options(&mut self) -> &str {
        let known = self.nix.take().filter(|(text, _)| *text == self.text);
        let known = known.unwrap_or_else(|| {
            let options = to_home_manager(&Document::parse(&self.text));
            (self.text.clone(), options)
        });
        &self.nix.insert(known).1
    }

    /// Takes the result of saving.
    fn collect(&mut self, shared: &mut Shared) {
        self.dialogs.collect(&mut shared.notices);
        let saved = self.saved.as_ref().and_then(|saved| saved.try_recv().ok());
        let Some(result) = saved else { return };
        self.saved = None;
        self.backups.refresh();
        match result {
            Ok(file) => self.file = file,
            // It names the line, which takes longer to correct than the dialog is open.
            Err(error) => self.problem = Some(printable_lines(&error)),
        }
    }

    /// Takes over what other programs have changed in the file. Edits stay.
    fn follow_file(&mut self, ui: &Ui) {
        if self.saved.is_some() {
            return;
        }
        if self.differs && self.check.is_none() && !self.has_changes() {
            // The user has taken the edits back.
            self.is_outdated = true;
        }
        if std::mem::take(&mut self.is_outdated) {
            self.backups.refresh();
            let path = self.file.path().to_owned();
            self.check = Some(Task::spawn(ui.ctx(), move || {
                ConfigFile::open(path).map_err(|error| error.to_string())
            }));
        }
        if let Some(check) = &mut self.check {
            check.poll();
        }
        let is_done = |check: &mut Task<_>| !matches!(check, Task::Running(_));
        match self.check.take_if(is_done) {
            Some(Task::Done(Ok(file))) => {
                let is_same = file.text() == self.file.text();
                self.differs = !is_same && self.has_changes();
                if !self.differs {
                    let text = file.text().to_owned();
                    self.file = file;
                    if !is_same {
                        self.change(text);
                    }
                }
            }
            Some(Task::Done(Err(error))) => {
                self.problem = Some(printable_lines(&error));
                // Or it would be read again at once.
                self.differs = false;
            }
            _ => {}
        }
    }

    /// Counts what was typed into the form but is not in the text yet.
    pub fn has_changes(&self) -> bool {
        self.text != self.file.text() || self.has_typed()
    }

    /// Whether a form field differs from the text.
    fn has_typed(&self) -> bool {
        let Some(host) = &self.host else {
            return false;
        };
        let section = Document::parse(&self.text).host(host);
        FIELDS
            .iter()
            .zip(&self.fields)
            .any(|((option, ..), field)| {
                let current = section.as_ref().and_then(|s| s.get(option));
                field.trim() != current.unwrap_or_default().trim()
            })
    }

    /// Replaces the text and remembers the old one.
    fn change(&mut self, text: String) {
        if text != self.text {
            let previous = std::mem::replace(&mut self.text, text);
            self.remember(previous);
            self.load_fields();
        }
    }

    fn remember(&mut self, previous: String) {
        self.problem = None;
        self.undo.push(previous);
        if self.undo.len() > HISTORY {
            self.undo.remove(0);
        }
        self.redo.clear();
    }

    fn step_back(&mut self) {
        if let Some(text) = self.undo.pop() {
            self.problem = None;
            self.redo.push(std::mem::replace(&mut self.text, text));
            self.load_fields();
        }
    }

    fn step_forward(&mut self) {
        if let Some(text) = self.redo.pop() {
            self.problem = None;
            self.undo.push(std::mem::replace(&mut self.text, text));
            self.load_fields();
        }
    }

    fn load_fields(&mut self) {
        let document = Document::parse(&self.text);
        let section = self.host.as_deref().and_then(|name| document.host(name));
        if section.is_none() {
            self.host = None;
        }
        for (field, (option, ..)) in self.fields.iter_mut().zip(FIELDS) {
            section
                .as_ref()
                .and_then(|s| s.get(option))
                .unwrap_or_default()
                .clone_into(field);
        }
    }

    fn select(&mut self, host: Option<String>) {
        self.host = host;
        self.has_own_time = false;
        self.load_fields();
    }

    /// Transfers a form field into the text.
    fn apply_field(&mut self, index: usize) -> Result<(), String> {
        let Some(host) = self.host.clone() else {
            return Ok(());
        };
        let (option, ..) = FIELDS[index];
        let value = self.fields[index].trim();
        let mut document = Document::parse(&self.text);
        let section = document.host(&host);
        let current = section.as_ref().and_then(|s| s.get(option));
        if value == current.unwrap_or_default().trim() {
            // The user only passed through the field.
            return Ok(());
        }
        // The form shows only the first of several key files.
        if value.is_empty() {
            document.unset_first(&host, option).map(drop)
        } else {
            document.set_first(&host, option, value)
        }
        .map_err(|e| e.to_string())?;
        // Other fields may hold text that is not transferred yet.
        let mut fields = self.fields.clone();
        self.change(document.to_string());
        fields[index].clone_from(&self.fields[index]);
        self.fields = fields;
        Ok(())
    }

    /// Transfers all form fields. Necessary before anything that fills the form
    /// again or uses the text: a click takes the focus away from a field only
    /// when the field is drawn, and buttons above it come first.
    fn apply_fields(&mut self) -> Result<(), String> {
        self.typing = None;
        let results: Vec<_> = (0..FIELDS.len())
            .map(|index| self.apply_field(index))
            .collect();
        results.into_iter().collect()
    }

    fn edit(
        &mut self,
        edit: impl FnOnce(&mut Document) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut document = Document::parse(&self.text);
        edit(&mut document)?;
        self.change(document.to_string());
        Ok(())
    }
}

#[derive(Default)]
pub struct SshConfig {
    main: Option<Result<Editor, String>>,
    hosts: Option<Result<Editor, String>>,
    show_hosts: bool,
    /// What the user has to do so that OpenSSH reads the separate file, if anything.
    advice: Option<String>,
    /// Whether that was looked up since the last change.
    knows_advice: bool,
}

impl SshConfig {
    /// Whether closing the window would lose edits.
    pub fn has_changes(&self) -> bool {
        [&self.main, &self.hosts]
            .into_iter()
            .any(|e| matches!(e, Some(Ok(editor)) if editor.has_changes()))
    }

    /// Looks for changes by other programs the next time the page is visible.
    pub fn refresh(&mut self) {
        self.knows_advice = false;
        for slot in [&mut self.main, &mut self.hosts] {
            match slot {
                Some(Ok(editor)) => editor.is_outdated = true,
                _ => *slot = None,
            }
        }
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        for editor in [&mut self.main, &mut self.hosts]
            .into_iter()
            .flatten()
            .flatten()
        {
            editor.collect(shared);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "SSH config",
            "Nothing changes until you save, and every save makes a backup.",
        );
        if std::mem::take(&mut shared.ssh_config_changed) || came_back(ui) {
            self.refresh();
        }
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.show_hosts, false, "Main file");
            ui.selectable_value(&mut self.show_hosts, true, "Separate hosts file")
                .on_hover_text("Where Key Manager adds hosts");
        });
        let (slot, path) = if self.show_hosts {
            (&mut self.hosts, shared.paths.ssh_hosts())
        } else {
            (&mut self.main, shared.paths.ssh_config())
        };
        let reload = match slot.get_or_insert_with(|| Editor::open(path.clone())) {
            Ok(editor) => {
                if !std::mem::replace(&mut self.knows_advice, true) {
                    self.advice = ssh_include::advice(&shared.paths);
                }
                let advice = self.advice.as_deref().filter(|_| self.show_hosts);
                editor_ui(ui, editor, shared, advice)
            }
            Err(error) => {
                callout(ui, Tone::Error, error);
                ui.button("Try again").clicked()
            }
        };
        if reload {
            *slot = None;
        }
    }
}

/// Draws the editor. Returns whether the file should be read again.
fn editor_ui(ui: &mut Ui, editor: &mut Editor, shared: &mut Shared, advice: Option<&str>) -> bool {
    editor.follow_file(ui);
    let managed = editor.file.is_managed();
    let path = editor.file.path().display().to_string();
    ui.add(egui::Label::new(RichText::new(path).monospace().weak()).wrap());
    if managed {
        callout(
            ui,
            Tone::Warning,
            "This file is read-only. Another program, such as home-manager, creates it. Copy the \
             options into your Nix configuration, or keep hosts in the separate hosts file.",
        );
        copy_nix_button(ui, editor, shared);
    }
    if let Some(advice) = advice {
        callout(ui, Tone::Warning, advice);
    }
    let mut reload = false;
    if !managed {
        reload = toolbar(ui, editor, shared);
        if let Some(problem) = &editor.problem {
            callout(ui, Tone::Error, problem);
        }
        if editor.differs {
            let text = "Another program has changed this file. Your edits are still here, but they \
                        cannot be saved. Copy what you need, then discard them.";
            callout(ui, Tone::Warning, text);
        }
        host_form(ui, editor, shared);
        section_gap(ui);
    }
    card(ui, "File contents", |ui| {
        let previous = editor.text.clone();
        let edit = TextEdit::multiline(&mut editor.text)
            .code_editor()
            .desired_width(f32::INFINITY)
            .desired_rows(14)
            .interactive(!managed);
        let field = ui.add(edit);
        name_for_screen_readers(&field, "File contents");
        if field.changed() {
            editor.remember(previous);
            editor.load_fields();
        }
    });
    section_gap(ui);
    nix_options(ui, editor);
    if !managed {
        section_gap(ui);
        history(ui, editor, shared);
    }
    review(ui, editor, shared);
    reload
}

/// Shows the current text as home-manager options, which can be selected but not
/// edited.
fn nix_options(ui: &mut Ui, editor: &mut Editor) {
    card(ui, "home-manager options", |ui| {
        let caption = description(ui, "The file contents above for your Nix configuration.");
        let mut options = editor.nix_options();
        ui.add(
            TextEdit::multiline(&mut options)
                .id_salt("home-manager-options")
                .code_editor()
                .desired_width(f32::INFINITY)
                .desired_rows(4),
        )
        .labelled_by(caption.id);
    });
}

fn copy_nix_button(ui: &mut Ui, editor: &mut Editor, shared: &mut Shared) {
    if ui
        .button(format!("{}  Copy as home-manager options", icon::COPY))
        .clicked()
    {
        if let Err(error) = editor.apply_fields() {
            shared.notices.error(error);
            return;
        }
        ui.ctx().copy_text(editor.nix_options().to_owned());
        shared.notices.success("Copied the home-manager options.");
    }
}

fn toolbar(ui: &mut Ui, editor: &mut Editor, shared: &mut Shared) -> bool {
    let mut reload = false;
    ui.horizontal_wrapped(|ui| {
        let changed = editor.has_changes();
        let idle = !editor.dialogs.is_working();
        if primary_button(
            ui,
            format!("{}  Review and save", icon::FLOPPY_DISK),
            changed && idle,
        ) {
            match editor.apply_fields() {
                Ok(()) => editor.dialogs.open(()),
                Err(error) => shared.notices.error(error),
            }
        }
        let undo = !editor.undo.is_empty() || editor.has_typed();
        if icon_button(ui, icon::ARROW_U_UP_LEFT, "Undo", undo).clicked() {
            match editor.apply_fields() {
                Ok(()) => editor.step_back(),
                Err(error) => shared.notices.error(error),
            }
        }
        // Typed text is a new change, after which there is nothing to redo.
        let redo = !editor.redo.is_empty() && !editor.has_typed();
        if icon_button(ui, icon::ARROW_U_UP_RIGHT, "Redo", redo).clicked() {
            editor.step_forward();
        }
        let label = if changed {
            "Discard and reload"
        } else {
            "Reload"
        };
        reload = ui.add_enabled(idle, egui::Button::new(label)).clicked();
        copy_nix_button(ui, editor, shared);
        if changed {
            let color = ui.visuals().warn_fg_color;
            ui.label(RichText::new("Unsaved changes").color(color));
        }
        if !idle {
            working(ui, "Working");
        }
    });
    reload
}

fn host_form(ui: &mut Ui, editor: &mut Editor, shared: &mut Shared) {
    card(ui, "Hosts", |ui| {
        let names: Vec<_> = Document::parse(&editor.text)
            .sections()
            .into_iter()
            .filter_map(|section| match section.scope {
                Scope::Host(names) if names.len() == 1 => names.into_iter().next(),
                _ => None,
            })
            .collect();
        if names.is_empty() {
            ui.label("This file names no hosts yet.");
        } else {
            ui.horizontal_wrapped(|ui| {
                for name in names {
                    let selected = editor.host.as_ref() == Some(&name);
                    if ui.selectable_label(selected, &name).clicked() {
                        match editor.apply_fields() {
                            Ok(()) => editor.select((!selected).then_some(name)),
                            Err(error) => shared.notices.error(error),
                        }
                    }
                }
            });
        }
        if new_host(ui, editor) {
            let name = editor.new_host.trim().to_owned();
            let added = editor
                .apply_fields()
                .and_then(|()| editor.edit(|d| d.add_host(&name).map_err(|e| e.to_string())));
            match added {
                Ok(()) => {
                    editor.select(Some(name));
                    editor.new_host.clear();
                }
                Err(error) => shared.notices.error(error),
            }
        }
        let Some(host) = editor.host.clone() else {
            return;
        };
        ui.separator();
        columns(ui, FIELDS.len(), 250.0, |ui, index| {
            let (option, label, hint) = FIELDS[index];
            let field = &mut editor.fields[index];
            let mut is_chosen = false;
            let response = match option {
                "IdentityFile" => {
                    let picker = &mut editor.picker;
                    picker.show(ui, label, field, hint, Browse::File, shared)
                }
                KEEP => {
                    let response;
                    (response, is_chosen) =
                        keep_field(ui, (label, hint), field, &mut editor.has_own_time);
                    response
                }
                _ => text_field(ui, label, field, hint),
            };
            // `lost_focus` would miss that the user left the page or the file.
            if response.has_focus() && !is_chosen {
                editor.typing = Some(index);
            } else if editor.typing == Some(index) || response.changed() || is_chosen {
                editor.typing = None;
                if let Err(error) = editor.apply_field(index) {
                    shared.notices.error(error);
                }
            }
        });
        if ui
            .button(format!("{}  Remove {host}", icon::TRASH))
            .clicked()
            && let Err(error) =
                editor.edit(|d| d.remove_host(&host).map(drop).map_err(|e| e.to_string()))
        {
            shared.notices.error(error);
        }
    });
}

/// Lets the user choose how long the agent keeps the key, or type a value. Returns what
/// has the focus if it is typed, and whether another value was chosen.
fn keep_field(
    ui: &mut Ui,
    (label, hint): (&str, &str),
    value: &mut String,
    has_own: &mut bool,
) -> (Response, bool) {
    let known = KEEP_FOR
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(value.trim()));
    *has_own |= known.is_none();
    let current = match known {
        Some((_, text)) if !*has_own => text,
        _ => "Another value",
    };
    let mut is_chosen = false;
    let mut response = labelled(ui, label, |ui| {
        ComboBox::from_id_salt(label)
            .selected_text(current)
            .width(field_width(ui))
            // All of them without scrolling.
            .height(f32::INFINITY)
            .show_ui(ui, |ui| {
                for (known, text) in KEEP_FOR {
                    if ui.selectable_label(current == text, text).clicked() {
                        known.clone_into(value);
                        *has_own = false;
                        is_chosen = true;
                    }
                }
                *has_own |= ui
                    .selectable_label(*has_own, "Another value")
                    .on_hover_text("A time such as 30m, or ask, confirm or no")
                    .clicked();
            })
            .response
    });
    if *has_own {
        let field = TextEdit::singleline(value).hint_text(hint);
        response = ui.add(field.desired_width(field_width(ui)));
        name_for_screen_readers(&response, "Time in the agent");
    }
    description(
        ui,
        "The usual time of Key Manager's agent is in Settings > Agent > Keep keys for.",
    );
    (response, is_chosen)
}

/// Field for the name of a new host. Returns whether its button was clicked.
fn new_host(ui: &mut Ui, editor: &mut Editor) -> bool {
    let mut is_clicked = false;
    labelled(ui, "New host", |ui| {
        ui.horizontal(|ui| {
            let width = (field_width(ui) - 100.0).clamp(120.0, 260.0);
            let field = TextEdit::singleline(&mut editor.new_host).hint_text("server");
            let field = ui.add(field.desired_width(width));
            is_clicked = ui.button(format!("{}  Add", icon::PLUS)).clicked();
            field
        })
        .inner
    });
    is_clicked
}

fn history(ui: &mut Ui, editor: &mut Editor, shared: &mut Shared) {
    ui.collapsing("Backups", |ui| {
        let file = &editor.file;
        let (backups, _) = editor.backups.get(|| {
            let file = file.clone();
            Task::spawn(ui.ctx(), move || file.backups())
        });
        let backups = match backups {
            Task::Done(backups) => backups.clone(),
            Task::Failed => Vec::new(),
            Task::Running(_) => {
                working(ui, "Looking for earlier versions");
                return;
            }
        };
        if backups.is_empty() {
            description(
                ui,
                "There are no backups yet. Saving creates the first one.",
            );
        }
        for path in backups {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(file_name(&path)).monospace());
                if ui.button("Load into editor").clicked() {
                    match std::fs::read_to_string(&path) {
                        Ok(text) => {
                            editor.change(text);
                            shared
                                .notices
                                .success("Loaded the backup. Save to restore it.");
                        }
                        Err(error) => shared.notices.error(error.to_string()),
                    }
                }
            });
        }
    });
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned())
}

/// Shows what would change, and saves on confirmation.
fn review(ui: &Ui, editor: &mut Editor, shared: &Shared) {
    let Editor {
        dialogs,
        file,
        text,
        saved,
        check,
        ..
    } = editor;
    dialogs.show(ui.ctx(), "review-config", 620.0, |ui, ()| {
        ui.heading("Save these changes?");
        description(
            ui,
            "The current file is copied to the backups folder first.",
        );
        egui::ScrollArea::vertical()
            .max_height(360.0)
            .show(ui, |ui| {
                diff_lines(ui, file.text(), text);
            });
        match buttons(ui, "Back up and save", true) {
            (true, _) => Action::Close,
            (_, true) => {
                // It would show the file as it was before.
                *check = None;
                let (sender, receiver) = channel();
                *saved = Some(receiver);
                let (file, text, paths) = (file.clone(), text.clone(), shared.paths.clone());
                Action::Run(Task::action(ui.ctx(), move || {
                    let result = save(file, &text, &paths);
                    let (file, done) = match result {
                        Ok((file, done)) => (Ok(file), Ok(done)),
                        Err(error) => (Err(error.clone()), Err(error)),
                    };
                    // Nobody wants it any more if the window was closed.
                    let _ = sender.send(file);
                    done
                }))
            }
            _ => Action::None,
        }
    });
}

/// Saves the file, for which OpenSSH checks it. Returns it as it is then, and what to say.
fn save(mut file: ConfigFile, text: &str, paths: &Paths) -> Result<(ConfigFile, String), String> {
    let saved = file.save(text).map_err(|error| error.to_string())?;
    let path = file.path().display().to_string();
    record(paths, "Changed the SSH configuration", &path);
    let done = saved.backup.map_or_else(
        || "Saved.".to_owned(),
        |path| format!("Saved. Backup: {}", file_name(&path)),
    );
    Ok((file, done))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::testing::{open, wait};
    use crate::gui::pages::{Page, Pages};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    const TEXT: &str = "Host a\n  User old\n";

    fn editor(dir: &tempfile::TempDir) -> Editor {
        let path = dir.path().join("config");
        std::fs::write(&path, TEXT).unwrap();
        let mut editor = Editor::open(path).unwrap();
        editor.select(Some("a".to_owned()));
        editor
    }

    #[test]
    fn form_fields_change_the_text_but_not_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut editor = editor(&dir);
        editor.fields[1] = "new".to_owned();
        editor.apply_field(1).unwrap();
        assert_eq!(editor.text, "Host a\n  User new\n");
        assert_eq!(std::fs::read_to_string(editor.file.path()).unwrap(), TEXT);
    }

    #[test]
    fn time_in_the_agent_is_chosen_or_typed() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        std::fs::create_dir(paths.ssh()).unwrap();
        let unusual = "Host a\n  AddKeysToAgent confirm 1h\nHost b\n";
        std::fs::write(paths.ssh_config(), unusual).unwrap();
        let mut harness = open(Page::SshConfig, paths);
        harness.run_steps(3);
        let text = |h: &Harness<'_, Pages>| {
            let Some(Ok(editor)) = &h.state().ssh_config.main else {
                panic!("the file was not opened");
            };
            editor.text.clone()
        };
        let click = |h: &mut Harness<'_, Pages>, label: &str| {
            h.get_by_label(label).click();
            h.run_steps(4);
        };
        click(&mut harness, "a");
        let field = harness.get_by_label("Time in the agent");
        assert_eq!(field.value().as_deref(), Some("confirm 1h"));
        // Looking at it changes nothing.
        click(&mut harness, "b");
        assert_eq!(text(&harness), unusual);
        assert!(harness.query_by_label("Time in the agent").is_none());

        click(&mut harness, "Keep key in the agent");
        click(&mut harness, "8 hours");
        let chosen = "Host a\n  AddKeysToAgent confirm 1h\nHost b\n  AddKeysToAgent 8h\n";
        assert_eq!(text(&harness), chosen);

        click(&mut harness, "Keep key in the agent");
        click(&mut harness, "Another value");
        let field = harness.get_by_label("Time in the agent");
        field.focus();
        harness.run_steps(2);
        harness.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
        harness.get_by_label("Time in the agent").type_text("30m");
        harness.run_steps(2);
        click(&mut harness, "a");
        assert_eq!(text(&harness), chosen.replace("8h", "30m"));

        click(&mut harness, "Keep key in the agent");
        click(&mut harness, "Not set");
        assert_eq!(text(&harness), "Host a\nHost b\n  AddKeysToAgent 30m\n");
    }

    #[test]
    fn leaving_a_field_unchanged_keeps_the_text() {
        let dir = tempfile::tempdir().unwrap();
        let mut editor = editor(&dir);
        let text = "Host a\n  User \"old\"\n  IdentityFile x\n  IdentityFile y\n";
        editor.change(text.to_owned());
        for index in 0..FIELDS.len() {
            editor.apply_field(index).unwrap();
        }
        assert_eq!(editor.text, text);
        editor.fields[3] = "z".to_owned();
        editor.apply_field(3).unwrap();
        assert_eq!(editor.text, text.replace("File x", "File z"));
    }

    #[test]
    fn undo_restores_the_text_and_the_form() {
        let dir = tempfile::tempdir().unwrap();
        let mut editor = editor(&dir);
        editor.fields[1] = "new".to_owned();
        editor.apply_field(1).unwrap();
        editor.step_back();
        assert!(!editor.has_changes());
        assert_eq!(editor.fields[1], "old");
    }

    #[test]
    fn a_refused_field_keeps_what_was_typed() {
        let dir = tempfile::tempdir().unwrap();
        let mut editor = editor(&dir);
        editor.fields[0] = "a\"b".to_owned();
        editor.fields[1] = "new".to_owned();
        editor.fields[2] = "2222".to_owned();
        assert!(editor.apply_fields().is_err());
        assert_eq!(editor.text, "Host a\n  User new\n  Port 2222\n");
        assert_eq!(editor.fields[0], "a\"b");
        assert!(editor.has_typed());
    }

    #[test]
    fn rejected_text_names_its_line_until_it_changes() {
        if !km_testkit::have_tools(&["ssh"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let paths = km_platform::paths::Paths::below(dir.path());
        std::fs::create_dir(paths.ssh()).unwrap();
        std::fs::write(paths.ssh_config(), TEXT).unwrap();
        let mut harness = open(Page::SshConfig, paths.clone());
        harness.run_steps(3);
        let editor = |harness: &mut Harness<'static, Pages>, act: &dyn Fn(&mut Editor)| {
            let Some(Ok(editor)) = &mut harness.state_mut().ssh_config.main else {
                panic!("the file was not opened");
            };
            act(editor);
        };
        let wrong = format!("{TEXT}  Nonsense yes\n");
        editor(&mut harness, &|editor| editor.change(wrong.clone()));
        harness.run_steps(3);
        harness.get_by_label_contains("Review and save").click();
        harness.run_steps(3);
        harness.get_by_label("Back up and save").click();
        // OpenSSH checks it in the background. The dialog says what is wrong, and the page
        // still does so after that.
        wait(&mut harness, |h| {
            h.query_all_by_label_contains("line 3").count() == 2
        });
        harness.get_by_label("Cancel").click();
        harness.run_steps(3);
        assert!(harness.query_by_label_contains("line 3").is_some());
        assert_eq!(std::fs::read_to_string(paths.ssh_config()).unwrap(), TEXT);
        editor(&mut harness, &|editor| editor.change(TEXT.to_owned()));
        harness.run_steps(3);
        assert!(harness.query_by_label_contains("line 3").is_none());
    }

    #[test]
    fn changes_of_other_programs_are_taken_over_unless_there_are_edits() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        std::fs::create_dir(paths.ssh()).unwrap();
        std::fs::write(paths.ssh_config(), TEXT).unwrap();
        let mut harness = open(Page::SshConfig, paths.clone());
        harness.run_steps(3);
        let text = |h: &Harness<'_, Pages>| {
            let Some(Ok(editor)) = &h.state().ssh_config.main else {
                panic!("the file was not opened");
            };
            (editor.text.clone(), editor.has_changes())
        };
        let other = "Host b\n";
        std::fs::write(paths.ssh_config(), other).unwrap();
        harness.event(egui::Event::WindowFocused(true));
        wait(&mut harness, |h| text(h) == (other.to_owned(), false));
        let Some(Ok(editor)) = &mut harness.state_mut().ssh_config.main else {
            panic!("the file was not opened");
        };
        editor.change("Host mine\n".to_owned());
        std::fs::write(paths.ssh_config(), TEXT).unwrap();
        // As when the user opens the page.
        harness.state_mut().opened(Page::SshConfig);
        let warning = "Another program has changed this file.";
        wait(&mut harness, |h| {
            h.query_by_label_contains(warning).is_some()
        });
        assert_eq!(text(&harness), ("Host mine\n".to_owned(), true));
        // Without the edits, nothing keeps the new contents away.
        harness.get_by_label("Undo").click();
        wait(&mut harness, |h| text(h) == (TEXT.to_owned(), false));
        harness.run_steps(3);
        assert!(harness.query_by_label_contains(warning).is_none());
    }

    #[test]
    fn options_for_home_manager_follow_the_text() {
        let dir = tempfile::tempdir().unwrap();
        let mut editor = editor(&dir);
        for text in ["", "Host a\n  Port 1\n", "Host a\n  Port 2\n"] {
            editor.change(text.to_owned());
            let expected = to_home_manager(&Document::parse(text));
            assert_eq!(editor.nix_options(), expected);
        }
    }

    #[test]
    fn an_emptied_field_removes_the_option() {
        let dir = tempfile::tempdir().unwrap();
        let mut editor = editor(&dir);
        editor.fields[1].clear();
        editor.apply_field(1).unwrap();
        assert_eq!(editor.text, "Host a\n");
    }
}
