//! Shows what is in a certificate from elsewhere, and whether it is good.

use super::{Places, forms::read_names, load, show_parts, show_report};
use crate::certificates::{certificate_parts, list_parts, request_parts};
use crate::dates;
use crate::gui::pages::smime::{WeakChoice, warning};
use crate::gui::pages::{Shared, parts};
use crate::gui::widgets::{
    columns, description, dialog, field_width, item_title, labelled, primary_button, section_gap,
    strength_badge, text_field,
};
use crate::gui::worker::Task;
use crate::messages::printable;
use crate::smime::certificate_check;
use anyhow::Result;
use egui::{ComboBox, RichText, Ui};
use km_x509::chain::Certificate;
use km_x509::inspect::{self, Item};
use km_x509::issue::Usage;
use km_x509::name::Name;
use km_x509::verify::Report;
use std::path::Path;

/// What was found, and the check if there is a certificate.
struct Findings {
    items: Vec<Item>,
    report: Option<Report>,
    /// Why authorities of the system are missing.
    problem: Option<String>,
}

/// What the findings are about.
struct Question {
    subject: parts::Subject,
    name: String,
    usage: Option<Usage>,
}

#[derive(Default)]
pub struct Examine {
    /// Whether the dialog is there. What was entered stays when it closes.
    pub is_open: bool,
    input: parts::Input,
    name: String,
    usage: Option<Usage>,
    work: Option<Task<Result<Findings>>>,
    asked: Option<Question>,
    findings: Option<Findings>,
    weak: WeakChoice,
}

impl Examine {
    /// Takes a file that was chosen elsewhere.
    pub fn choose(&mut self, path: &Path) {
        self.input.choose(path);
    }

    /// Drops the result, which may depend on what changed.
    pub fn forget(&mut self) {
        self.findings = None;
    }

    fn question(&self) -> Question {
        Question {
            subject: self.input.subject(),
            name: self.name.trim().to_owned(),
            usage: self.usage,
        }
    }

    /// Whether the fields still say what was asked. Copies nothing, as it runs in every
    /// frame.
    fn asks(&self, asked: &Question) -> bool {
        self.input.is_about(&asked.subject)
            && self.name.trim() == asked.name
            && self.usage == asked.usage
    }

    /// The name that the certificate has to be valid for.
    fn wanted(&self) -> Result<Option<Name>, String> {
        let mut names = read_names(&self.name)?;
        if names.len() > 1 {
            return Err("Enter only one name.".to_owned());
        }
        Ok(names.pop())
    }

    /// Shows the dialog if it is open. Returns a root if the user wants to trust
    /// it.
    pub fn show(&mut self, ui: &Ui, shared: &mut Shared, places: &Places) -> Option<Certificate> {
        if !self.is_open {
            return None;
        }
        let width = (ui.ctx().content_rect().width() - 60.0).min(680.0);
        let (dismissed, (is_closed, root)) = dialog(ui.ctx(), "inspect-dialog", width, |ui| {
            self.contents(ui, shared, places)
        });
        self.is_open = !(dismissed || is_closed);
        root
    }

    /// Returns whether to close the dialog, and a root to trust.
    fn contents(
        &mut self,
        ui: &mut Ui,
        shared: &mut Shared,
        places: &Places,
    ) -> (bool, Option<Certificate>) {
        ui.heading("Inspect certificate");
        description(
            ui,
            "Certificates are checked against your own authorities, and those that you or this \
             system trust.",
        );
        self.input.show(ui, "Certificate to inspect", shared);
        columns(ui, 2, 200.0, |ui, index| {
            if index == 0 {
                text_field(ui, "Has to be valid for", &mut self.name, "Any name");
            } else {
                self.show_usage(ui);
            }
        });
        let wanted = self.wanted();
        if let Err(problem) = &wanted {
            description(ui, printable(problem));
        }
        let mut is_closed = false;
        ui.horizontal(|ui| {
            is_closed = ui.button("Close").clicked();
            let ready = !self.input.is_empty() && self.work.is_none() && wanted.is_ok();
            if primary_button(ui, "Inspect", ready) {
                self.start(ui, wanted.ok().flatten(), places);
            }
            if self.work.is_some() {
                ui.spinner();
            }
        });
        if let Some(findings) = parts::collect(&mut self.work, shared) {
            self.findings = Some(findings);
        }
        let mut wanted_root = None;
        // The findings are about the text before, not about a changed one.
        if self.asked.as_ref().is_some_and(|asked| self.asks(asked))
            && let Some(findings) = &self.findings
        {
            section_gap(ui);
            wanted_root = show_findings(ui, findings);
            if let Some(report) = &findings.report {
                self.weak.show(ui, report.needs);
            }
        } else if self.work.is_none() {
            self.weak = WeakChoice::default();
        }
        (is_closed, wanted_root)
    }

    fn show_usage(&mut self, ui: &mut Ui) {
        let label = |usage: Option<Usage>| usage.map_or("Any use", Usage::label);
        labelled(ui, "Has to be good for", |ui| {
            ComboBox::from_id_salt("examine-usage")
                .selected_text(label(self.usage))
                .width(field_width(ui))
                .show_ui(ui, |ui| {
                    for usage in std::iter::once(None).chain(Usage::ALL.map(Some)) {
                        ui.selectable_value(&mut self.usage, usage, label(usage));
                    }
                })
                .response
        });
    }

    fn start(&mut self, ui: &Ui, name: Option<Name>, places: &Places) {
        let (source, usage, places) = (self.input.source(), self.usage, places.clone());
        let accepted = self.weak.take();
        self.findings = None;
        self.asked = Some(self.question());
        self.work = Some(Task::spawn(ui.ctx(), move || {
            let data = load(source)?;
            let items = inspect::inspect(&data)?;
            let has_certificate = items
                .iter()
                .any(|item| matches!(item, Item::Certificate(_)));
            let checked = has_certificate
                .then(|| -> Result<_> {
                    let chain = inspect::read_certificates(&data)?;
                    let (mut check, problem) = certificate_check(&places.paths, chain, &[])?;
                    check.name = name;
                    check.usage = usage;
                    check.accepted = accepted;
                    Ok((check.run()?, problem))
                })
                .transpose()?;
            let (report, problem) = checked.unzip();
            Ok(Findings {
                items,
                report,
                problem: problem.flatten(),
            })
        }));
    }
}

fn show_findings(ui: &mut Ui, findings: &Findings) -> Option<Certificate> {
    if let Some(problem) = &findings.problem {
        warning(ui, problem);
    }
    let report = findings.report.as_ref();
    let wanted_root = report.and_then(|report| show_report(ui, report));
    for (index, item) in findings.items.iter().enumerate() {
        section_gap(ui);
        let (title, key) = match item {
            Item::Certificate(info) => ("Certificate", Some(&info.key)),
            Item::Request(info) => ("Certificate request", Some(&info.key)),
            Item::RevocationList(info) => ("Revocation list", Some(&info.signature)),
            Item::PrivateKey => ("Private key, not shown", None),
        };
        ui.horizontal(|ui| {
            item_title(ui, title);
            if let Some(strength) = key.and_then(|key| key.strength) {
                strength_badge(ui, strength);
            }
        });
        let parts = match item {
            Item::Certificate(info) => certificate_parts(info),
            Item::Request(info) => request_parts(info),
            Item::RevocationList(info) => list_parts(info),
            Item::PrivateKey => continue,
        };
        show_parts(ui, &format!("found-{index}"), &parts);
        if let Item::Certificate(info) = item
            && report.is_none_or(|report| report.outdated.is_empty())
        {
            parts::warnings(ui, &info.outdated);
        }
        if let Item::RevocationList(info) = item {
            show_revoked(ui, info);
        }
    }
    wanted_root
}

fn show_revoked(ui: &mut Ui, info: &inspect::RevocationListInfo) {
    egui::ScrollArea::vertical()
        .id_salt(&info.fingerprint)
        .max_height(200.0)
        .show(ui, |ui| {
            for entry in &info.revoked {
                let day = dates::format(entry.time);
                let text = format!("{}  {day}  {}", entry.serial, entry.reason);
                ui.label(RichText::new(printable(&text)).monospace());
            }
        });
}
