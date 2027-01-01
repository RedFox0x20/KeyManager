//! Fields for files and folders of this computer, with buttons to look for them.

use super::pages::Shared;
use super::widgets::{Caption, WIDEST_FIELD, button_width, labelled};
use super::worker::Task;
use egui::{Response, TextEdit, Ui};
use egui_phosphor::regular as icon;
use std::path::{Path, PathBuf};

/// What the user looks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Folder,
    /// A file that will be written.
    NewFile,
}

/// What a field is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Browse {
    File,
    Folder,
    /// Either one. No system has a dialog for both.
    FileOrFolder,
    /// A file that will be written.
    NewFile,
    /// A file that is read or written.
    AnyFile,
}

impl Browse {
    /// The buttons for it, each with its text.
    fn buttons(self) -> Vec<(Kind, String)> {
        let browse = |kind, symbol| vec![(kind, format!("{symbol}  Browse"))];
        match self {
            Self::File => browse(Kind::File, icon::FOLDER_OPEN),
            Self::Folder => browse(Kind::Folder, icon::FOLDER_OPEN),
            Self::NewFile => browse(Kind::NewFile, icon::FLOPPY_DISK),
            Self::FileOrFolder => vec![
                (Kind::File, format!("{}  Choose file", icon::FILE)),
                (Kind::Folder, format!("{}  Choose folder", icon::FOLDER)),
            ],
            Self::AnyFile => vec![
                (Kind::File, format!("{}  Browse", icon::FOLDER_OPEN)),
                (Kind::NewFile, format!("{}  New file", icon::FILE_PLUS)),
            ],
        }
    }
}

/// Where the dialog starts: a folder that exists, and the name of a new file.
fn start(current: &str, hint: &str, home: &Path) -> (Option<PathBuf>, Option<String>) {
    let current = current.trim();
    let text = if current.is_empty() { hint } else { current };
    let path = match text.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(text),
    };
    let folder = path.ancestors().find(|folder| folder.is_dir());
    // Without a path, the system knows a better place than `/`.
    let is_known = !current.is_empty() || text.starts_with("~/");
    let folder = folder.filter(|folder| is_known && !folder.as_os_str().is_empty());
    let name = path.file_name().filter(|_| !path.is_dir());
    (
        folder.map(Path::to_owned),
        name.map(|name| name.to_string_lossy().into_owned()),
    )
}

/// A dialog of the system in which the user looks for something.
#[derive(Default)]
pub struct Picker(Option<Task<Option<PathBuf>>>);

impl Picker {
    /// What the user has just chosen.
    fn take(&mut self) -> Option<PathBuf> {
        let running = self.0.as_mut()?;
        running.poll();
        if matches!(running, Task::Running(_)) {
            return None;
        }
        match self.0.take()? {
            Task::Done(chosen) => chosen,
            _ => None,
        }
    }

    fn open(&mut self, ui: &Ui, kind: Kind, (folder, name): (Option<PathBuf>, Option<String>)) {
        let mut dialog = rfd::AsyncFileDialog::new();
        if let Some(folder) = folder {
            dialog = dialog.set_directory(folder);
        }
        let wait = |path: Option<rfd::FileHandle>| path.map(|file| file.path().to_owned());
        // Some systems insist on starting this in the main thread. The waiting must not
        // happen there.
        self.0 = Some(match kind {
            Kind::File => {
                let choice = dialog.pick_file();
                Task::spawn(ui.ctx(), move || wait(pollster::block_on(choice)))
            }
            Kind::Folder => {
                let choice = dialog.pick_folder();
                Task::spawn(ui.ctx(), move || wait(pollster::block_on(choice)))
            }
            Kind::NewFile => {
                if let Some(name) = name {
                    dialog = dialog.set_file_name(name);
                }
                let choice = dialog.save_file();
                Task::spawn(ui.ctx(), move || wait(pollster::block_on(choice)))
            }
        });
    }

    /// Shows a field for a path with its buttons. In a narrow column, they go below it.
    pub fn show<'a>(
        &mut self,
        ui: &mut Ui,
        label: impl Into<Caption<'a>>,
        path: &mut String,
        hint: &str,
        browse: Browse,
        shared: &Shared,
    ) -> Response {
        let chosen = self.take();
        let is_chosen = chosen.is_some();
        if let Some(chosen) = chosen {
            *path = chosen.display().to_string();
        }
        let buttons = browse.buttons();
        let gap = ui.spacing().item_spacing.x;
        let beside: f32 = buttons
            .iter()
            .map(|(_, text)| button_width(ui, text) + gap)
            .sum();
        let space = ui.available_width();
        let width = if space - beside < 120.0 {
            space
        } else {
            space - beside
        };
        let mut response = labelled(ui, label, |ui| {
            let row = ui.horizontal_wrapped(|ui| {
                let field = TextEdit::singleline(path).hint_text(hint);
                let field = ui.add(field.desired_width(width.min(WIDEST_FIELD)));
                let ready = self.0.is_none() && shared.may_open_windows;
                for (kind, text) in buttons {
                    if ui.add_enabled(ready, egui::Button::new(text)).clicked() {
                        self.open(ui, kind, start(path, hint, shared.paths.home()));
                    }
                }
                field
            });
            row.inner
        });
        if is_chosen {
            response.mark_changed();
        }
        response
    }
}

/// A path that the user types or looks for.
#[derive(Default)]
pub struct FileField {
    pub path: String,
    picker: Picker,
}

impl FileField {
    /// A field that suggests a path.
    pub fn at(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            picker: Picker::default(),
        }
    }

    /// For a file that is read.
    pub fn show(&mut self, ui: &mut Ui, label: &str, hint: &str, shared: &Shared) {
        self.show_for(ui, label, hint, Browse::File, shared);
    }

    /// The same for something else. The response says if the path changed.
    pub fn show_for(
        &mut self,
        ui: &mut Ui,
        label: &str,
        hint: &str,
        browse: Browse,
        shared: &Shared,
    ) -> Response {
        self.picker
            .show(ui, label, &mut self.path, hint, browse, shared)
    }

    pub fn path(&self) -> PathBuf {
        PathBuf::from(self.path.trim())
    }

    pub fn is_empty(&self) -> bool {
        self.path.trim().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::Pages;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use km_core::settings::Settings;
    use km_platform::paths::Paths;

    #[test]
    fn dialog_starts_where_the_path_leads() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name).display().to_string();
        let here = Some(dir.path().to_owned());
        let new = Some("key.asc".to_owned());
        let start = |current: &str, hint| start(current, hint, dir.path());
        assert_eq!(start(&path("key.asc"), ""), (here.clone(), new.clone()));
        // A folder that does not exist yet.
        assert_eq!(start(&path("no/key.asc"), ""), (here.clone(), new.clone()));
        assert_eq!(start(&path(""), "/path/to/other"), (here.clone(), None));
        assert_eq!(start("", "~/key.asc"), (here, new.clone()));
        assert_eq!(start(" ", "/path/to/key.asc"), (None, new));
    }

    #[test]
    fn chosen_path_goes_into_the_field() {
        let mut picker = Picker(Some(Task::Done(Some(PathBuf::from("/a/b")))));
        assert_eq!(picker.take(), Some(PathBuf::from("/a/b")));
        assert!(picker.take().is_none());
        // The user closed the dialog.
        assert!(Picker(Some(Task::Done(None))).take().is_none());
    }

    #[test]
    fn chosen_path_replaces_the_typed_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut pages = Pages::new(Paths::below(dir.path()), Settings::default());
        pages.shared.may_open_windows = false;
        let mut field = FileField::at("typed");
        field.picker = Picker(Some(Task::Done(Some(PathBuf::from("/chosen")))));
        let mut changes = Vec::new();
        let builder = Harness::builder().with_context_setup(crate::gui::theme::install_fonts);
        let mut harness = builder.build_ui(|ui| {
            let response = field.show_for(ui, "Place", "", Browse::AnyFile, &pages.shared);
            changes.push(response.changed());
        });
        harness.run_steps(2);
        assert_eq!(harness.get_by_label("Place").value().unwrap(), "/chosen");
        for button in ["Browse", "New file"] {
            let button = harness.get_by_label_contains(button);
            assert!(button.accesskit_node().is_disabled());
        }
        drop(harness);
        assert!(changes[0]);
        assert!(!changes.last().unwrap());
    }
}
