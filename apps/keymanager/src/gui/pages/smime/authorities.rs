//! The authorities that may vouch for signers.

use crate::gui::pages::parts::FileField;
use crate::gui::pages::{Shared, finish_work};
use crate::gui::widgets::{buttons, dialog};
use crate::gui::worker::{Task, Work};
use crate::messages::{printable, printable_lines};
use crate::smime::{authorities, distrust, read_authority, trust, trust_warning, validity};
use anyhow::Result;
use egui::{RichText, Ui};
use km_platform::paths::Paths;
use km_x509::chain::Certificate;

#[derive(Default)]
pub struct Trusted {
    list: Option<Task<Result<Vec<Certificate>, String>>>,
    file: FileField,
    reading: Option<Task<Result<Certificate>>>,
    question: TrustQuestion,
    work: Option<Work>,
}

/// Asks the user before an authority is trusted.
#[derive(Default)]
pub struct TrustQuestion {
    candidate: Option<Certificate>,
}

impl TrustQuestion {
    pub fn ask(&mut self, certificate: Certificate) {
        self.candidate = Some(certificate);
    }

    /// Shows the question. Returns the work if the user agrees.
    pub fn show(&mut self, ui: &Ui, paths: &Paths) -> Option<Work> {
        let certificate = self.candidate.as_ref()?;
        let (dismissed, (cancel, agreed)) = dialog(ui.ctx(), "trust-authority", 460.0, |ui| {
            ui.heading("Trust this authority?");
            ui.label(trust_warning(certificate));
            ui.add_space(4.0);
            ui.label(format!(
                "{}, {}",
                certificate.algorithm,
                validity(certificate)
            ));
            ui.add(egui::Label::new(RichText::new(certificate.fingerprint()).monospace()).wrap());
            buttons(ui, "Trust", true)
        });
        if !(agreed || cancel || dismissed) {
            return None;
        }
        let certificate = self.candidate.take()?;
        agreed.then(|| {
            change(ui, paths, move |paths| {
                trust(paths, &certificate)?;
                Ok(format!("{} is trusted now.", printable(&certificate.name)))
            })
        })
    }
}

/// Takes the trust in an authority back.
pub fn stop_trusting(ui: &Ui, paths: &Paths, certificate: &Certificate) -> Work {
    let fingerprint = certificate.fingerprint();
    change(ui, paths, move |paths| {
        let name = distrust(paths, &fingerprint)?;
        Ok(format!("{name} is not trusted any more."))
    })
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
        let text = "They can vouch for certificates, signers and time servers. Your own \
                    certificates are trusted without being listed here.";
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
            self.reading = Some(Task::spawn(ui.ctx(), move || read_authority(&file)));
        }
        if let Some(certificate) = crate::gui::pages::parts::collect(&mut self.reading, shared) {
            self.question.ask(certificate);
        }
        if let Some(work) = self.question.show(ui, &shared.paths) {
            self.work = Some(work);
            self.file.path.clear();
        }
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
                    self.work = Some(stop_trusting(ui, &shared.paths, certificate));
                }
            });
            ui.label(RichText::new(certificate.fingerprint()).weak().monospace());
        }
    }
}
