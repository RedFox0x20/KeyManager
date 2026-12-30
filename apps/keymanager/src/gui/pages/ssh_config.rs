//! Editor for the OpenSSH configuration. It writes only when asked to.

use super::Shared;
use crate::activity::record;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    callout, card, columns, description, dialog, diff_lines, field_width, icon_button, labelled,
    name_for_screen_readers, page_header, primary_button, section_gap, text_field,
};
use crate::messages::printable_lines;
use egui::{RichText, TextEdit, Ui};
use egui_phosphor::regular as icon;
use km_ssh::config::{Document, Scope, to_home_manager};
use km_ssh::config_file::ConfigFile;
use std::path::{Path, PathBuf};

/// Options offered as form fields, with an example for each.
const FIELDS: [(&str, &str, &str); 5] = [
    ("HostName", "Address", "server.example.org"),
    ("User", "User name", "me"),
    ("Port", "Port", "22"),
    ("IdentityFile", "Key file", "~/.ssh/id_mldsa44_ed25519"),
    ("ProxyJump", "Jump host", "gateway.example.org"),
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
    /// The form field that had the focus when it was last drawn.
    typing: Option<usize>,
    new_host: String,
    reviewing: bool,
    /// Why the last attempt to save failed, until the text changes.
    problem: Option<String>,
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
            typing: None,
            new_host: String::new(),
            reviewing: false,
            problem: None,
        })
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
}

impl SshConfig {
    /// Whether closing the window would lose edits.
    pub fn has_changes(&self) -> bool {
        [&self.main, &self.hosts]
            .into_iter()
            .any(|e| matches!(e, Some(Ok(editor)) if editor.has_changes()))
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "SSH config",
            "Nothing changes until you save, and every save makes a backup.",
        );
        if std::mem::take(&mut shared.ssh_config_changed) {
            // Edits stay; saving them reports that the file has changed.
            for slot in [&mut self.main, &mut self.hosts] {
                slot.take_if(|editor| !matches!(editor, Ok(editor) if editor.has_changes()));
            }
        }
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.show_hosts, false, "Main file");
            ui.selectable_value(&mut self.show_hosts, true, "Separate hosts file")
                .on_hover_text("For systems where the main file is read-only");
        });
        let (slot, path) = if self.show_hosts {
            (&mut self.hosts, shared.paths.ssh_hosts())
        } else {
            (&mut self.main, shared.paths.ssh_config())
        };
        let reload = match slot.get_or_insert_with(|| Editor::open(path.clone())) {
            Ok(editor) => editor_ui(ui, editor, shared),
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
fn editor_ui(ui: &mut Ui, editor: &mut Editor, shared: &mut Shared) -> bool {
    let managed = editor.file.is_managed();
    let path = editor.file.path().display().to_string();
    ui.add(egui::Label::new(RichText::new(path).monospace().weak()).wrap());
    if managed {
        callout(
            ui,
            Tone::Warning,
            "This file is read-only. Another program, such as home-manager, creates it. Copy the \
             options into your Nix configuration, or keep hosts in the separate hosts file and \
             include it once.",
        );
        copy_nix_button(ui, editor, shared);
    }
    if editor.file.path() == shared.paths.ssh_hosts() {
        callout(
            ui,
            Tone::Info,
            "OpenSSH reads this file only if the main file includes it:\n\
             Include keymanager.conf\n\
             In home-manager: programs.ssh.includes = [ \"keymanager.conf\" ];",
        );
    }
    let mut reload = false;
    if !managed {
        reload = toolbar(ui, editor, shared);
        if let Some(problem) = &editor.problem {
            callout(ui, Tone::Error, problem);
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
fn nix_options(ui: &mut Ui, editor: &Editor) {
    card(ui, "home-manager options", |ui| {
        let caption = description(ui, "The file contents above for your Nix configuration.");
        let options = to_home_manager(&Document::parse(&editor.text));
        ui.add(
            TextEdit::multiline(&mut options.as_str())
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
        ui.ctx()
            .copy_text(to_home_manager(&Document::parse(&editor.text)));
        shared.notices.success("Copied the home-manager options.");
    }
}

fn toolbar(ui: &mut Ui, editor: &mut Editor, shared: &mut Shared) -> bool {
    let mut reload = false;
    ui.horizontal_wrapped(|ui| {
        let changed = editor.has_changes();
        if primary_button(
            ui,
            format!("{}  Review and save", icon::FLOPPY_DISK),
            changed,
        ) {
            match editor.apply_fields() {
                Ok(()) => editor.reviewing = true,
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
        reload = ui.button(label).clicked();
        copy_nix_button(ui, editor, shared);
        if changed {
            let color = ui.visuals().warn_fg_color;
            ui.label(RichText::new("Unsaved changes").color(color));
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
            let (_, label, hint) = FIELDS[index];
            let response = text_field(ui, label, &mut editor.fields[index], hint);
            // `lost_focus` would miss that the user left the page or the file.
            if response.has_focus() {
                editor.typing = Some(index);
            } else if editor.typing == Some(index) {
                editor.typing = None;
                if let Err(error) = editor.apply_field(index) {
                    shared.notices.error(error);
                }
            }
        });
        if ui
            .button(format!("{}  Remove {host}", icon::TRASH))
            .clicked()
            && let Err(error) = editor.edit(|d| d.remove_host(&host).map_err(|e| e.to_string()))
        {
            shared.notices.error(error);
        }
    });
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
        let backups = editor.file.backups();
        if backups.is_empty() {
            description(
                ui,
                "There are no backups yet. Saving creates the first one.",
            );
        }
        for path in backups {
            ui.horizontal(|ui| {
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
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Shows what would change, and saves on confirmation.
fn review(ui: &Ui, editor: &mut Editor, shared: &mut Shared) {
    if !editor.reviewing {
        return;
    }
    let (dismissed, (cancel, save)) = dialog(ui.ctx(), "review-config", 620.0, |ui| {
        ui.heading("Save these changes?");
        description(
            ui,
            "The current file is copied to the backups folder first.",
        );
        egui::ScrollArea::vertical()
            .max_height(360.0)
            .show(ui, |ui| {
                diff_lines(ui, editor.file.text(), &editor.text);
            });
        ui.horizontal(|ui| {
            let cancel = ui.button("Cancel").clicked();
            let save = primary_button(ui, "Back up and save", true);
            (cancel, save)
        })
        .inner
    });
    if cancel || dismissed {
        editor.reviewing = false;
    }
    if save {
        editor.reviewing = false;
        let text = editor.text.clone();
        match editor.file.save(&text) {
            Ok(saved) => {
                let path = editor.file.path().display().to_string();
                record(&shared.paths, "Changed the SSH configuration", &path);
                shared.notices.success(saved.backup.map_or_else(
                    || "Saved.".to_owned(),
                    |path| format!("Saved. Backup: {}", file_name(&path)),
                ));
            }
            // It names the line, which takes longer to correct than a notice
            // stays.
            Err(error) => editor.problem = Some(printable_lines(&error.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::testing::open;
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
        harness.run_steps(3);
        assert!(harness.query_by_label_contains("line 3").is_some());
        assert_eq!(std::fs::read_to_string(paths.ssh_config()).unwrap(), TEXT);
        editor(&mut harness, &|editor| editor.change(TEXT.to_owned()));
        harness.run_steps(3);
        assert!(harness.query_by_label_contains("line 3").is_none());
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
