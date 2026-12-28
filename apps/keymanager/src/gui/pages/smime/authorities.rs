//! The authorities that may vouch for signers.

use crate::activity;
use crate::gui::pages::parts::FileField;
use crate::gui::pages::{Shared, finish_work};
use crate::gui::widgets::{buttons, dialog};
use crate::gui::worker::{Task, Work};
use crate::messages::{printable, printable_lines};
use crate::smime::{authorities, read_file, validity};
use anyhow::{Result, bail};
use egui::{RichText, Ui};
use km_platform::paths::Paths;
use km_x509::chain::Certificate;
use std::path::Path;

#[derive(Default)]
pub struct Trusted {
    list: Option<Task<Result<Vec<Certificate>, String>>>,
    file: FileField,
    reading: Option<Task<Result<Certificate>>>,
    /// Waits for the user to confirm it.
    candidate: Option<Certificate>,
    work: Option<Work>,
}

fn read_one(file: &Path) -> Result<Certificate> {
    let mut list = read_file(file)?;
    if list.len() != 1 {
        bail!("The file contains several certificates. Trust them one by one.");
    }
    Ok(list.remove(0))
}

fn change(
    ui: &Ui,
    paths: &Paths,
    work: impl FnOnce(&Paths) -> Result<String> + Send + 'static,
) -> Work {
    let paths = paths.clone();
    Task::spawn(ui.ctx(), move || {
        work(&paths).map_err(|error| format!("{error:#}"))
    })
}

impl Trusted {
    pub fn refresh(&mut self) {
        self.list = None;
    }

    /// Returns whether the list was changed.
    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) -> bool {
        let changed = finish_work(&mut self.work, shared);
        if changed {
            self.refresh();
        }
        let text = "They can vouch for signers and time servers. Your own certificates are \
                    trusted without being listed here.";
        ui.label(RichText::new(text).weak());
        self.show_list(ui, shared);
        self.file.show(
            ui,
            "Certificate file of an authority",
            "Type a path, or choose a file",
            shared,
        );
        let ready = !self.file.is_empty() && self.reading.is_none() && self.work.is_none();
        if ui
            .add_enabled(ready, egui::Button::new("Add authority"))
            .clicked()
        {
            let file = self.file.path();
            self.reading = Some(Task::spawn(ui.ctx(), move || read_one(&file)));
        }
        if let Some(certificate) = crate::gui::pages::parts::collect(&mut self.reading, shared) {
            self.candidate = Some(certificate);
        }
        self.confirm(ui, shared);
        changed
    }

    fn show_list(&mut self, ui: &mut Ui, shared: &Shared) {
        let task = self.list.get_or_insert_with(|| {
            let authorities = authorities(&shared.paths);
            Task::spawn(ui.ctx(), move || {
                authorities.list().map_err(|error| error.to_string())
            })
        });
        task.poll();
        let list = match task {
            Task::Done(Ok(list)) => list,
            Task::Done(Err(error)) => {
                ui.colored_label(ui.visuals().error_fg_color, printable_lines(error));
                return;
            }
            Task::Failed => {
                ui.label("The list could not be read.");
                return;
            }
            Task::Running(_) => {
                ui.spinner();
                return;
            }
        };
        if list.is_empty() {
            ui.label("None yet.");
        }
        for certificate in list {
            let name = printable(&certificate.name);
            ui.horizontal(|ui| {
                ui.label(RichText::new(&name).strong());
                let about = format!("{}, {}", certificate.algorithm, validity(certificate));
                ui.label(RichText::new(about).weak());
                let button = egui::Button::new("Stop trusting");
                if ui.add_enabled(self.work.is_none(), button).clicked() {
                    let fingerprint = certificate.fingerprint();
                    self.work = Some(change(ui, &shared.paths, move |paths| {
                        authorities(paths).remove(&fingerprint)?;
                        activity::record(paths, "Stopped trusting an authority", &name);
                        Ok(format!("{name} is not trusted any more."))
                    }));
                }
            });
            ui.label(RichText::new(certificate.fingerprint()).weak().monospace());
        }
    }

    fn confirm(&mut self, ui: &Ui, shared: &Shared) {
        let Some(certificate) = &self.candidate else {
            return;
        };
        let name = printable(&certificate.name);
        let (dismissed, (cancel, trust)) = dialog(ui.ctx(), "trust-authority", 460.0, |ui| {
            ui.heading("Trust this authority?");
            ui.label(format!(
                "{name} will be able to vouch for any signer. Compare the fingerprint with one \
                 from a source that you trust."
            ));
            ui.add_space(4.0);
            ui.label(format!(
                "{}, {}",
                certificate.algorithm,
                validity(certificate)
            ));
            ui.add(egui::Label::new(RichText::new(certificate.fingerprint()).monospace()).wrap());
            buttons(ui, "Trust", true)
        });
        if trust {
            let certificate = certificate.clone();
            self.work = Some(change(ui, &shared.paths, move |paths| {
                authorities(paths).add(certificate)?;
                activity::record(paths, "Trusted an authority", &name);
                Ok(format!("{name} is trusted now."))
            }));
            self.file.path.clear();
        }
        if trust || cancel || dismissed {
            self.candidate = None;
        }
    }
}
