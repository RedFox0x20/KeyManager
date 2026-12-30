//! Timestamps from a server.

use super::fields::{Sha1Choice, reports, warning};
use crate::activity;
use crate::gui::detect::FileKind;
use crate::gui::pages::Shared;
use crate::gui::pages::parts::{FileField, collect};
use crate::gui::widgets::{primary_button, text_field};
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
use km_x509::sha1::Sha1;
use km_x509::timestamp::{Hash, SERVERS, verify};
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
    file: FileField,
    server: String,
    timestamp: FileField,
    sha1: Sha1Choice,
    work: Option<Task<Result<Done>>>,
    done: Option<Done>,
    /// The fields that the result is about.
    subject: [String; 3],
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

fn check(paths: &Paths, timestamp: &Path, file: Option<PathBuf>, sha1: Sha1) -> Result<Done> {
    let file = file
        .or_else(|| without_extension(timestamp))
        .context("Choose the file that the timestamp is for.")?;
    let trusted = trusted(paths, &[], &[])?;
    let checked = verify(
        &read(timestamp)?,
        &read(&file)?,
        None,
        &trusted,
        now(),
        sha1,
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

    fn subject(&self) -> [String; 3] {
        [
            self.file.path.clone(),
            self.server.clone(),
            self.timestamp.path.clone(),
        ]
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        if let Some(done) = collect(&mut self.work, shared) {
            self.done = Some(done);
        }
        let hint = "Type a path, or choose a file";
        self.file.show(ui, "File to prove", hint, shared);
        let hint = "http://timestamp.example.org";
        text_field(ui, "Time server", &mut self.server, hint);
        ui.horizontal_wrapped(|ui| {
            ui.label("Suggestions:");
            for (name, address) in SERVERS {
                if ui.button(*name).on_hover_text(*address).clicked() {
                    (*address).clone_into(&mut self.server);
                }
            }
        });
        ui.label(
            egui::RichText::new(
                "The server receives only a hash of the file, and signs it with the time.",
            )
            .weak(),
        );
        let idle = self.work.is_none();
        let ready = idle && !self.file.is_empty() && !self.server.trim().is_empty();
        if primary_button(ui, "Get a timestamp", ready) {
            let (paths, file) = (shared.paths.clone(), self.file.path());
            let server = self.server.trim().to_owned();
            self.start(Task::spawn(ui.ctx(), move || {
                obtain(&paths, &file, &server)
            }));
        }
        ui.add_space(8.0);
        let hint = "A file that ends in .tsr";
        self.timestamp.show(ui, "Timestamp to check", hint, shared);
        if self
            .done
            .as_ref()
            .is_some_and(|done| done.report.needs_sha1)
        {
            self.sha1.show(ui);
        }
        let ready = idle && !self.timestamp.is_empty();
        if primary_button(ui, "Check the timestamp", ready) {
            let (paths, timestamp) = (shared.paths.clone(), self.timestamp.path());
            let file = (!self.file.is_empty()).then(|| self.file.path());
            let sha1 = self.sha1.take();
            self.start(Task::spawn(ui.ctx(), move || {
                check(&paths, &timestamp, file, sha1)
            }));
        }
        if !idle {
            ui.spinner();
        }
        if self.subject != self.subject() {
            // The result would seem to be about the new choice.
            self.done = None;
            self.sha1 = Sha1Choice::default();
        }
        if let Some(done) = &self.done {
            ui.add_space(8.0);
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

    fn start(&mut self, task: Task<Result<Done>>) {
        self.done = None;
        self.subject = self.subject();
        self.work = Some(task);
    }
}
