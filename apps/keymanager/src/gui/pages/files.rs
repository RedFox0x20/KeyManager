//! Files & releases: age, minisign and signed lists of files.

mod age;
mod keys;
mod minisign;
mod releases;

use super::parts::collect;
use super::{Page, Shared};
use crate::gui::commands::Intent;
use crate::gui::theme;
use crate::gui::widgets::{
    card, columns, description, page_header, scroll_to_card, section_gap, working,
};
use crate::gui::worker::Task;
use anyhow::Result;
use egui::{RichText, Ui};
use egui_phosphor::regular as icon;
use km_files::progress::Progress;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Work that shows how far it is, and can be stopped.
struct Slow<T> {
    task: Option<Task<Result<Option<T>>>>,
    progress: Progress,
    /// Whether it only reads something.
    is_check: bool,
}

impl<T> Default for Slow<T> {
    fn default() -> Self {
        Self {
            task: None,
            progress: Progress::default(),
            is_check: false,
        }
    }
}

impl<T: Send + 'static> Slow<T> {
    const fn is_running(&self) -> bool {
        self.task.is_some()
    }

    fn start(&mut self, ui: &Ui, work: impl FnOnce(&Progress) -> Result<T> + Send + 'static) {
        let work = self.prepare(work);
        self.is_check = false;
        self.task = Some(Task::action(ui.ctx(), work));
    }

    /// Like [`Self::start`], for work that only reads something.
    fn start_check(&mut self, ui: &Ui, work: impl FnOnce(&Progress) -> Result<T> + Send + 'static) {
        let work = self.prepare(work);
        self.is_check = true;
        self.task = Some(Task::spawn(ui.ctx(), work));
    }

    fn prepare<F>(&mut self, work: F) -> impl FnOnce() -> Result<Option<T>> + Send + use<T, F>
    where
        F: FnOnce(&Progress) -> Result<T> + Send + 'static,
    {
        self.progress = Progress::default();
        let progress = self.progress.clone();
        move || match work(&progress) {
            Err(_) if progress.is_cancelled() => Ok(None),
            result => result.map(Some),
        }
    }

    /// Forgets a check whose result nobody wants any more, and stops it.
    fn abandon(&mut self) {
        if self.is_check {
            self.progress.cancel();
            self.task = None;
        }
    }

    /// Returns the result once it is there. Errors go to the notices.
    fn collect(&mut self, shared: &mut Shared) -> Option<T> {
        let result = collect(&mut self.task, shared)?;
        if result.is_none() {
            shared.notices.success(if self.is_check {
                "Cancelled."
            } else {
                "Cancelled. Nothing was changed."
            });
        }
        result
    }

    /// Shows the progress next to the button that started the work.
    fn show(&self, ui: &mut Ui) {
        if !self.is_running() {
            return;
        }
        match self.progress.fraction() {
            Some(fraction) => {
                let bar = egui::ProgressBar::new(fraction).show_percentage();
                ui.add(bar.desired_width(200.0));
            }
            None => {
                working(ui, "Working");
            }
        }
        let stopping = self.progress.is_cancelled();
        if ui
            .add_enabled(!stopping, egui::Button::new("Cancel"))
            .clicked()
        {
            self.progress.cancel();
        }
        ui.ctx().request_repaint_after(Duration::from_millis(100));
    }
}

/// Button to look for a folder.
#[derive(Default)]
struct FolderButton(Option<Task<Option<PathBuf>>>);

impl FolderButton {
    /// Returns the folder that the user has just chosen.
    fn show(&mut self, ui: &mut Ui, shared: &Shared) -> Option<PathBuf> {
        let mut chosen = None;
        if let Some(picker) = &mut self.0 {
            picker.poll();
            if !matches!(picker, Task::Running(_))
                && let Some(Task::Done(folder)) = self.0.take()
            {
                chosen = folder;
            }
        }
        let button = egui::Button::new(format!("{}  Choose a folder", icon::FOLDER));
        let ready = self.0.is_none() && shared.may_open_windows;
        if ui.add_enabled(ready, button).clicked() {
            // Some systems insist on starting this in the main thread. The
            // waiting must not happen there.
            let choice = rfd::AsyncFileDialog::new().pick_folder();
            self.0 = Some(Task::spawn(ui.ctx(), move || {
                pollster::block_on(choice).map(|folder| folder.path().to_owned())
            }));
        }
        chosen
    }
}

/// A part of the page that can be folded away.
fn section(ui: &mut Ui, open: &mut bool, title: &str, about: &str, contents: impl FnOnce(&mut Ui)) {
    let arrow = if *open {
        icon::CARET_DOWN
    } else {
        icon::CARET_RIGHT
    };
    // Larger than the titles of the cards in it.
    let size = egui::TextStyle::Heading.resolve(ui.style()).size * 0.85;
    let label = RichText::new(format!("{arrow}  {title}")).family(theme::heading_family());
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        // In line with the text and the cards below.
        ui.spacing_mut().button_padding.x = 0.0;
        if ui.selectable_label(false, label.size(size)).clicked() {
            *open = !*open;
        }
        description(ui, about);
    });
    if *open {
        // The sections show the same kinds of tables.
        ui.push_id(title, contents);
    }
    section_gap(ui);
}

pub struct Files {
    age: age::Age,
    minisign: minisign::Minisign,
    releases: releases::Releases,
    /// Which sections are unfolded.
    open: [bool; 3],
}

impl Default for Files {
    fn default() -> Self {
        Self {
            age: age::Age::default(),
            minisign: minisign::Minisign::default(),
            releases: releases::Releases::default(),
            open: [true, false, false],
        }
    }
}

impl Files {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.age.refresh();
        self.minisign.refresh();
        self.releases.refresh();
    }

    /// Unfolds the part for what was started elsewhere, or by dropping a file.
    /// Returns the title of its card, unless a dialog opens.
    fn start(&mut self, intent: Intent, file: Option<&Path>) -> Option<&'static str> {
        let (section, title) = match intent {
            Intent::ImportAgeKey => {
                self.age.import_key(file);
                (0, None)
            }
            Intent::DecryptAge => {
                file.inspect(|file| self.age.open(file));
                (0, Some("Decrypt"))
            }
            Intent::ImportMinisignKey => {
                self.minisign.import_key(file);
                (1, None)
            }
            Intent::SignMinisign => {
                file.inspect(|file| self.minisign.sign(file));
                (1, Some("Sign a file"))
            }
            Intent::VerifyMinisign => {
                file.inspect(|file| self.minisign.check(file));
                (1, Some("Check a file"))
            }
            Intent::SignRelease => {
                file.inspect(|file| self.releases.sign(file));
                (2, Some("Sign a release"))
            }
            Intent::VerifyRelease => {
                file.inspect(|file| self.releases.check(file));
                (2, Some("Check a release"))
            }
            _ => {
                file.inspect(|file| self.age.encrypt(file));
                (0, Some("Encrypt"))
            }
        };
        self.open[section] = true;
        title
    }

    /// Takes the results of work that has ended, also in folded sections.
    pub fn collect(&mut self, shared: &mut Shared) {
        self.age.collect(shared);
        if self.minisign.collect(shared) {
            // It offers the same keys.
            self.releases.refresh_keys();
        }
        self.releases.collect(shared);
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Files & releases",
            "Encrypt files and folders, and sign downloads.",
        );
        if let Some(request) = shared.take_request(Page::Files) {
            let title = self.start(request.intent, request.file.as_deref());
            title.inspect(|title| scroll_to_card(ui, title));
        }
        let [age, minisign, releases] = &mut self.open;
        section(
            ui,
            age,
            "Encryption with age",
            "For files and whole folders. Post-quantum by default.",
            |ui| self.age.show(ui, shared),
        );
        section(
            ui,
            minisign,
            "Signatures with minisign",
            "For single files. SLH-DSA keys are post-quantum, Ed25519 keys are not.",
            |ui| self.minisign.show(ui, shared),
        );
        section(
            ui,
            releases,
            "Releases",
            "One signed list with the hashes of all files, which sha256sum can check too.",
            |ui| self.releases.show(ui, shared),
        );
    }
}

/// Two cards, beside each other if there is space.
fn two_cards(ui: &mut Ui, titles: [&str; 2], mut contents: impl FnMut(&mut Ui, usize)) {
    columns(ui, 2, 380.0, |ui, index| {
        card(ui, titles[index], |ui| contents(ui, index));
    });
}
