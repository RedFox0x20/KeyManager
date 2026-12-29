//! The certificate and encryption of a server.

use super::parts::{FileField, collect};
use super::{Page, Shared};
use crate::gui::widgets::{card, page_header, primary_button, strength_badge, text_field};
use crate::gui::worker::Task;
use crate::messages::printable;
use crate::smime::{describe_revocation, find, now, revocations, validity};
use anyhow::Result;
use egui::{ComboBox, Grid, RichText, Ui};
use egui_phosphor::regular as icon;
use km_platform::paths::Paths;
use km_x509::chain::Certificate;
use km_x509::tls::{Options, Report, Start, Target, WARN_DAYS, check};
use std::path::PathBuf;

#[derive(Default)]
pub struct Tls {
    server: String,
    start: Start,
    authority: FileField,
    list: FileField,
    work: Option<Task<Result<Report>>>,
    report: Option<Report>,
}

const fn describe(start: Start) -> &'static str {
    match start {
        Start::Direct => "Web server and others: encrypted from the start",
        Start::Smtp => "Server that receives mail: SMTP with STARTTLS",
        Start::Imap => "Server where you read mail: IMAP with STARTTLS",
    }
}

fn look(
    paths: &Paths,
    server: &str,
    start: Start,
    authority: Option<&str>,
    lists: &[PathBuf],
) -> Result<Report> {
    let mut target: Target = server.parse()?;
    target.start = start;
    let mut trusted = revocations(paths, lists)?;
    if let Some(name) = authority {
        trusted.authorities = find(paths, name)?;
    }
    let options = Options {
        trusted: &trusted,
        system: authority.is_none(),
        warn_days: WARN_DAYS,
        now: now(),
    };
    Ok(check(&target, &options)?)
}

fn rows(ui: &mut Ui, id: impl std::hash::Hash + std::fmt::Debug, rows: &[(&str, String)]) {
    // The rest of the width, so that long names wrap instead of growing the
    // page.
    let width = ui.available_width() - 140.0;
    Grid::new(id).num_columns(2).show(ui, |ui| {
        for (name, value) in rows {
            ui.label(RichText::new(*name).weak());
            ui.scope(|ui| {
                ui.set_max_width(width);
                ui.add(egui::Label::new(value.as_str()).wrap());
            });
            ui.end_row();
        }
    });
}

fn show_certificate(ui: &mut Ui, index: usize, certificate: &Certificate) {
    let hosts = if certificate.hosts.is_empty() {
        "None".to_owned()
    } else {
        printable(&certificate.hosts.join(", "))
    };
    let title = if index == 0 {
        "Certificate of the server".to_owned()
    } else {
        format!("Certificate {} of the chain", index + 1)
    };
    card(ui, &title, |ui| {
        let values = [
            ("Owner", printable(&certificate.subject)),
            ("Issued by", printable(&certificate.issuer)),
            ("Server names", hosts),
            ("Validity", validity(certificate)),
            ("Key", certificate.algorithm.clone()),
            ("Fingerprint", certificate.fingerprint()),
        ];
        rows(ui, ("certificate", index), &values);
    });
    ui.add_space(8.0);
}

fn show_report(ui: &mut Ui, report: &Report) {
    card(ui, &format!("Result for {}", report.address), |ui| {
        if report.problems.is_empty() {
            let text = format!("{}  No problems found.", icon::CHECK_CIRCLE);
            ui.label(RichText::new(text).strong());
        }
        for problem in &report.problems {
            let text = format!("{}  {}", icon::X_CIRCLE, printable(problem));
            ui.colored_label(ui.visuals().error_fg_color, text);
        }
        for note in &report.notes {
            ui.label(format!("{}  {note}", icon::INFO));
        }
        ui.add_space(4.0);
        let mut values = vec![
            ("Protocol", report.protocol.clone()),
            ("Cipher", report.cipher.clone()),
            ("Key exchange", report.key_exchange.clone()),
        ];
        let revocation = describe_revocation(&report.revocation);
        values.extend(revocation.map(|text| ("Revocation", text)));
        rows(ui, "connection", &values);
        strength_badge(ui, report.strength);
    });
    ui.add_space(8.0);
    for (index, certificate) in report.chain.iter().enumerate() {
        show_certificate(ui, index, certificate);
    }
}

impl Tls {
    /// Keeps the last result, which does not depend on the stored keys.
    // The window calls this on each page alike. Nothing can be forgotten here,
    // since there is no state to refresh.
    #[expect(clippy::unused_self, reason = "every page has this function")]
    pub const fn refresh(&mut self) {}

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        let is_requested = shared.take_request(Page::Tls).is_some();
        page_header(
            ui,
            "TLS check",
            "Look at the certificate and encryption of a server, also when something is wrong.",
        );
        if let Some(report) = collect(&mut self.work, shared) {
            self.report = Some(report);
        }
        card(ui, "Server", |ui| self.form(ui, shared, is_requested));
        ui.add_space(8.0);
        if let Some(report) = &self.report {
            show_report(ui, report);
        }
    }

    fn form(&mut self, ui: &mut Ui, shared: &Shared, is_requested: bool) {
        let field = text_field(ui, "Host name", &mut self.server, "example.org:443");
        if is_requested {
            field.request_focus();
        }
        let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let caption = ui.label("Kind of server");
        ComboBox::from_id_salt("start")
            .selected_text(describe(self.start))
            .width(420.0)
            .show_ui(ui, |ui| {
                for start in [Start::Direct, Start::Smtp, Start::Imap] {
                    ui.selectable_value(&mut self.start, start, describe(start));
                }
            })
            .response
            .labelled_by(caption.id);
        self.authority.show(
            ui,
            "Trust only this authority",
            "Empty for the authorities of your system",
            shared,
        );
        self.list.show(
            ui,
            "Revocation list",
            "Optional. Your own authorities need none",
            shared,
        );
        ui.add_space(4.0);
        let ready = !self.server.trim().is_empty() && self.work.is_none();
        ui.horizontal(|ui| {
            if primary_button(ui, "Check", ready) || (enter && ready) {
                self.report = None;
                let (paths, server) = (shared.paths.clone(), self.server.clone());
                let start = self.start;
                let authority = (!self.authority.is_empty())
                    .then(|| self.authority.path().display().to_string());
                let lists: Vec<_> = (!self.list.is_empty())
                    .then(|| self.list.path())
                    .into_iter()
                    .collect();
                self.work = Some(Task::spawn(ui.ctx(), move || {
                    look(&paths, &server, start, authority.as_deref(), &lists)
                }));
            }
            if self.work.is_some() {
                ui.spinner();
            }
        });
    }
}
