//! Timestamps from a server.

use super::fields::{MoreFiles, WeakChoice, reports, warning};
use crate::activity;
use crate::gui::detect::FileKind;
use crate::gui::pages::Shared;
use crate::gui::pages::parts::{FileField, Finding, collect};
use crate::gui::widgets::{description, primary_button, section_gap, text_field, working};
use crate::gui::worker::Task;
use crate::messages::{with_extension, write_file};
use crate::smime::{
    Obtained, Report, check_vacant, describe_timestamp, now, obtain_timestamp, trusted,
    without_extension,
};
use anyhow::{Context as _, Result};
use egui::Ui;
use km_platform::fs::Access;
use km_platform::paths::Paths;
use km_x509::timestamp::{Hash, SERVERS, verify};
use km_x509::weak::Weak;
use std::io::Write as _;
use std::path::{Path, PathBuf};

struct Done {
    report: Report,
    saved: Option<PathBuf>,
    /// Why authorities of the system are missing.
    system_problem: Option<String>,
}

#[derive(Default)]
pub struct Timestamps {
    /// Whether to check a timestamp and not to get one.
    checks: bool,
    file: FileField,
    server: String,
    timestamp: FileField,
    more: MoreFiles,
    weak: WeakChoice,
    work: Option<Task<Result<Done>>>,
    done: Finding<Done>,
    /// The fields that the result is about.
    subject: ([String; 3], [String; 2]),
}

fn read(file: &Path) -> Result<Vec<u8>> {
    std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))
}

fn obtain(paths: &Paths, file: &Path, server: &str) -> Result<Done> {
    let data = read(file)?;
    let output = with_extension(file, "tsr");
    check_vacant(&output)?;
    let trusted = trusted(paths, &[], &[])?;
    let Obtained { answer, report, .. } =
        obtain_timestamp(server, &data, Hash::default(), &trusted)?;
    write_file(&output, false, Access::Default, |output| {
        Ok(output.write_all(&answer)?)
    })?;
    activity::record(paths, "Obtained a timestamp", server);
    Ok(Done {
        report,
        saved: Some(output),
        system_problem: trusted.system_problem,
    })
}

fn check(
    paths: &Paths,
    timestamp: &Path,
    file: Option<PathBuf>,
    [authorities, lists]: [Vec<PathBuf>; 2],
    accepted: Weak,
) -> Result<Done> {
    let file = file
        .or_else(|| without_extension(timestamp))
        .context("Choose the file that the timestamp is for.")?;
    let trusted = trusted(paths, &authorities, &lists)?;
    let checked = verify(
        &read(timestamp)?,
        &read(&file)?,
        None,
        &trusted,
        now(),
        accepted,
    )?;
    Ok(Done {
        report: describe_timestamp(&checked),
        saved: None,
        system_problem: trusted.system_problem,
    })
}

impl Timestamps {
    /// Takes a timestamp, or a file that needs one.
    pub fn choose(&mut self, path: &Path) {
        let is_timestamp = FileKind::of_file(path).is_ok_and(|kind| kind == FileKind::Timestamp);
        self.checks = is_timestamp;
        if !is_timestamp {
            self.file.path = path.display().to_string();
            self.timestamp.path.clear();
            return;
        }
        self.timestamp.path = path.display().to_string();
        self.file.path = without_extension(path)
            .map(|file| file.display().to_string())
            .unwrap_or_default();
    }

    /// Whether the fields are still as for the last result.
    fn is_current(&self) -> bool {
        let fields = [&self.file.path, &self.server, &self.timestamp.path];
        fields.into_iter().eq(&self.subject.0) && self.more.are(&self.subject.1)
    }

    pub const fn page_opened(&mut self) {
        self.done.page_opened();
    }

    /// Takes the result of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if let Some(done) = collect(&mut self.work, shared) {
            if let Some(file) = &done.saved {
                let text = format!("Saved the timestamp as {}.", file.display());
                shared.notices.success(text);
            }
            self.done.set(done);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &Shared) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.checks, false, "New timestamp");
            ui.selectable_value(&mut self.checks, true, "Existing timestamp");
        });
        if self.checks {
            self.show_check(ui, shared);
        } else {
            self.show_request(ui, shared);
        }
        if self.work.is_some() {
            working(ui, "Working");
        }
        if !self.is_current() {
            // The result would seem to be about the new choice.
            self.done.clear();
            self.weak = WeakChoice::default();
        }
        if self.done.get().is_some() {
            section_gap(ui);
        }
        if let Some(done) = self.done.show(ui) {
            reports(ui, std::slice::from_ref(&done.report));
            if let Some(problem) = &done.system_problem {
                warning(ui, problem);
            }
            if let Some(file) = &done.saved {
                ui.label(format!(
                    "Saved as {}. Keep it with the file.",
                    file.display()
                ));
            }
        }
    }

    fn show_request(&mut self, ui: &mut Ui, shared: &Shared) {
        let hint = "Type a path, or choose a file";
        self.file.show(ui, "File to prove", hint, shared);
        let hint = "http://timestamp.example.org";
        text_field(ui, "Time server", &mut self.server, hint);
        ui.horizontal_wrapped(|ui| {
            for (name, address) in SERVERS {
                if ui.button(*name).on_hover_text(*address).clicked() {
                    (*address).clone_into(&mut self.server);
                }
            }
        });
        description(
            ui,
            "The server receives only a hash of the file, and signs it with the time.",
        );
        let ready = self.work.is_none() && !self.file.is_empty() && !self.server.trim().is_empty();
        if primary_button(ui, "Get a timestamp", ready) {
            let (paths, file) = (shared.paths.clone(), self.file.path());
            let server = self.server.trim().to_owned();
            self.start(Task::action(ui.ctx(), move || {
                obtain(&paths, &file, &server)
            }));
        }
    }

    fn show_check(&mut self, ui: &mut Ui, shared: &Shared) {
        let hint = "A file that ends in .tsr";
        self.timestamp.show(ui, "Timestamp to check", hint, shared);
        // Without a choice, it is found by its name.
        let usual = without_extension(&self.timestamp.path());
        let usual = usual.map(|path| path.display().to_string());
        let hint = usual.unwrap_or_default();
        self.file.show(ui, "File to prove", &hint, shared);
        self.more.show(ui, "timestamp-files", shared);
        if let Some(done) = self.done.get() {
            self.weak.show(ui, done.report.needs);
        }
        let ready = self.work.is_none() && !self.timestamp.is_empty();
        if primary_button(ui, "Check the timestamp", ready) {
            let (paths, timestamp) = (shared.paths.clone(), self.timestamp.path());
            let file = (!self.file.is_empty()).then(|| self.file.path());
            let (more, accepted) = (self.more.files(), self.weak.take());
            self.start(Task::spawn(ui.ctx(), move || {
                check(&paths, &timestamp, file, more, accepted)
            }));
        }
    }

    fn start(&mut self, task: Task<Result<Done>>) {
        self.done.clear();
        let fields = [&self.file.path, &self.server, &self.timestamp.path];
        self.subject = (fields.map(Clone::clone), self.more.chosen());
        self.work = Some(task);
    }
}
