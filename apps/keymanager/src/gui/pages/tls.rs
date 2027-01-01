//! The certificate and encryption of a server.

use super::parts::{FileField, Finding, collect};
use super::{Page, Shared};
use crate::certificates::check_server;
use crate::gui::facts::facts;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    announced_callout, callout, card, columns, field_width, labelled, page_header, primary_button,
    section_gap, strength_badge, text_field, working,
};
use crate::gui::worker::Task;
use crate::messages::printable;
use crate::smime::{describe_revocation, validity};
use anyhow::Result;
use egui::{ComboBox, Ui};
use km_x509::chain::Certificate;
use km_x509::tls::{Report, Start, Target, WARN_DAYS};

#[derive(Default)]
pub struct Tls {
    server: String,
    start: Start,
    authority: FileField,
    list: FileField,
    work: Option<Task<Result<Report>>>,
    report: Finding<Report>,
}

/// A server can have more than a hundred names. The first ones say enough.
const SOME_NAMES: usize = 8;

const fn describe(start: Start) -> &'static str {
    match start {
        Start::Direct => "Web server and others: encrypted from the start",
        Start::Smtp => "Server that receives mail: SMTP with STARTTLS",
        Start::Imap => "Server where you read mail: IMAP with STARTTLS",
    }
}

fn show_certificate(ui: &mut Ui, index: usize, certificate: &Certificate) {
    let count = certificate.hosts.len();
    let id = egui::Id::unique(("all server names", certificate.fingerprint()));
    let is_long = count > SOME_NAMES;
    let shows_all = ui.data(|data| data.get_temp(id)).unwrap_or(false);
    let shown = if is_long && !shows_all {
        &certificate.hosts[..SOME_NAMES]
    } else {
        &certificate.hosts[..]
    };
    let hosts = match shown.len() {
        0 => "None".to_owned(),
        shown_count if shown_count < count => {
            let more = count - shown_count;
            format!("{} and {more} more", printable(&shown.join(", ")))
        }
        _ => printable(&shown.join(", ")),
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
        facts(ui, values);
        if is_long {
            let text = if shows_all {
                "Show fewer names".to_owned()
            } else {
                format!("Show all {count} names")
            };
            if ui.button(text).clicked() {
                ui.data_mut(|data| data.insert_temp(id, !shows_all));
            }
        }
    });
}

fn show_report(ui: &mut Ui, report: &Report) {
    card(ui, &format!("Result for {}", report.address), |ui| {
        if report.problems.is_empty() {
            announced_callout(ui, Tone::Good, "No problems found.");
        }
        for problem in &report.problems {
            announced_callout(ui, Tone::Error, &printable(problem));
        }
        for note in &report.notes {
            callout(ui, Tone::Info, note);
        }
    });
    section_gap(ui);
    columns(ui, report.chain.len() + 1, 380.0, |ui, index| {
        match index
            .checked_sub(1)
            .and_then(|i| report.chain.get(i).map(|c| (i, c)))
        {
            Some((index, certificate)) => show_certificate(ui, index, certificate),
            None => show_connection(ui, report),
        }
    });
}

fn show_connection(ui: &mut Ui, report: &Report) {
    card(ui, "Connection", |ui| {
        strength_badge(ui, report.strength);
        let mut values = vec![
            ("Protocol", report.protocol.clone()),
            ("Cipher", report.cipher.clone()),
            ("Key exchange", report.key_exchange.clone()),
        ];
        let revocation = describe_revocation(&report.revocation);
        values.extend(revocation.map(|text| ("Revocation", text)));
        facts(ui, values);
    });
}

impl Tls {
    /// Called when the page opens. The last result stays, with a note.
    pub const fn refresh(&mut self) {
        self.report.page_opened();
    }

    /// Takes the result of a check that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if let Some(report) = collect(&mut self.work, shared) {
            self.report.set(report);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        let is_requested = shared.take_request(Page::Tls).is_some();
        page_header(
            ui,
            "TLS check",
            "Shows the certificate and encryption of a server.",
        );
        card(ui, "Server", |ui| self.form(ui, shared, is_requested));
        if self.report.get().is_some() {
            section_gap(ui);
        }
        if let Some(report) = self.report.show(ui) {
            show_report(ui, report);
        }
    }

    fn form(&mut self, ui: &mut Ui, shared: &Shared, is_requested: bool) {
        let mut enter = false;
        columns(ui, 2, 300.0, |ui, index| {
            if index == 0 {
                let field = text_field(ui, "Host name", &mut self.server, "example.org:443");
                if is_requested {
                    field.request_focus();
                }
                enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            } else {
                self.kind(ui);
            }
        });
        columns(ui, 2, 300.0, |ui, index| {
            if index == 0 {
                let hint = "Those that you or this system trust";
                self.authority
                    .show(ui, "Trust only this authority", hint, shared);
            } else {
                let hint = "Optional";
                self.list.show(ui, "Revocation list", hint, shared);
            }
        });
        let ready = !self.server.trim().is_empty() && self.work.is_none();
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, "Check", ready) || (enter && ready) {
                self.report.clear();
                let (paths, server) = (shared.paths.clone(), self.server.clone());
                let start = self.start;
                let authority = (!self.authority.is_empty())
                    .then(|| self.authority.path().display().to_string());
                let lists: Vec<_> = (!self.list.is_empty())
                    .then(|| self.list.path())
                    .into_iter()
                    .collect();
                self.work = Some(Task::spawn(ui.ctx(), move || {
                    let mut target: Target = server.parse()?;
                    target.start = start;
                    check_server(&paths, &target, authority.as_deref(), &lists, WARN_DAYS)
                }));
            }
            if self.work.is_some() {
                working(ui, "Checking the server");
            }
        });
    }

    fn kind(&mut self, ui: &mut Ui) {
        labelled(ui, "Kind of server", |ui| {
            ComboBox::from_id_salt("start")
                .selected_text(describe(self.start))
                .width(field_width(ui))
                .truncate()
                .show_ui(ui, |ui| {
                    for start in [Start::Direct, Start::Smtp, Start::Imap] {
                        ui.selectable_value(&mut self.start, start, describe(start));
                    }
                })
                .response
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::theme::{install_fonts, tone_colors};
    use crate::gui::widgets::{card_problems, drawn_cards};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use km_core::algorithm::Strength;
    use km_x509::trust::Revocation;

    /// What the check found, without contacting anyone.
    fn report(problems: &[&str]) -> Report {
        Report {
            address: "example.org:443".to_owned(),
            protocol: "TLS 1.3".to_owned(),
            cipher: "AES".to_owned(),
            key_exchange: "X25519".to_owned(),
            strength: Strength::Classical,
            chain: Vec::new(),
            is_trusted: problems.is_empty(),
            revocation: Revocation::Unknown,
            days_left: 90,
            problems: problems.iter().map(|&text| text.to_owned()).collect(),
            notes: vec!["The server does not offer TLS 1.3.".to_owned()],
        }
    }

    /// Draws a report. Returns the page, and how many messages are good and bad.
    fn draw(report: Report) -> (Harness<'static>, usize, usize) {
        let mut harness = Harness::builder()
            .with_size([900.0, 700.0])
            .with_context_setup(install_fonts)
            .build_ui(move |ui| show_report(ui, &report));
        harness.run_steps(3);
        let visuals = harness.ctx.global_style().visuals.clone();
        let count = |tone| {
            let (_, fill) = tone_colors(tone, &visuals);
            let shapes = &harness.output().shapes;
            let is_message = |shape: &&egui::epaint::ClippedShape| {
                matches!(&shape.shape, egui::Shape::Rect(rect) if rect.fill == fill
                    && rect.rect.width() > 400.0)
            };
            shapes.iter().filter(is_message).count()
        };
        let (good, bad) = (count(Tone::Good), count(Tone::Error));
        (harness, good, bad)
    }

    /// A server with a chain of three, and 130 names.
    fn large_report() -> Report {
        let dir = tempfile::tempdir().unwrap();
        let paths = km_platform::paths::Paths::below(dir.path());
        let words = ["cert", "authority", "generate", "root", "--no-passphrase"];
        crate::cli::run_for_test(&paths, &words).unwrap();
        let store = km_x509::store::Store::new(paths.certificates());
        let chain = store.get("root").unwrap().chain;
        let other = Certificate::read_all(chain.as_bytes()).unwrap().remove(0);
        let mut first = other.clone();
        first.hosts = (0..130)
            .map(|number| format!("*.service-{number}.example.org"))
            .collect();
        Report {
            chain: vec![first, other.clone(), other],
            ..report(&[])
        }
    }

    #[test]
    fn cards_of_a_large_report_do_not_cover_each_other() {
        let report = large_report();
        for (width, text) in [
            (300.0, 14.0),
            (900.0, 14.0),
            (1300.0, 14.0),
            (1300.0, 20.0),
            (1700.0, 14.0),
        ] {
            let report = report.clone();
            let mut harness = Harness::builder()
                .with_size([width, 1500.0])
                .with_context_setup(move |ctx: &egui::Context| {
                    install_fonts(ctx);
                    let appearance = km_core::settings::Appearance {
                        font_size: text,
                        ..Default::default()
                    };
                    crate::gui::theme::apply(ctx, &appearance);
                })
                .build_ui(move |ui| show_report(ui, &report));
            harness.run_steps(3);
            let problems = card_problems(&harness.ctx, width);
            assert!(problems.is_empty(), "{width}, {text}: {problems:?}");
            assert!(drawn_cards(&harness.ctx).len() > 4);
        }
    }

    #[test]
    fn all_names_of_a_server_are_shown_on_request() {
        let report = large_report();
        let mut harness = Harness::builder()
            .with_context_setup(install_fonts)
            .build_ui(move |ui| show_report(ui, &report));
        let last = "service-129.";
        assert!(harness.query_by_label_contains(last).is_none());
        harness.get_by_label("Show all 130 names").click();
        harness.run_steps(3);
        assert!(harness.query_by_label_contains(last).is_some());
    }

    #[test]
    fn only_a_server_without_problems_is_green() {
        let (harness, good, bad) = draw(report(&[]));
        assert!(harness.query_by_label("No problems found.").is_some());
        assert_eq!((good, bad), (1, 0));
    }

    #[test]
    fn every_problem_of_a_server_is_told() {
        let problems = [
            "The certificate expired 3 days ago.",
            "The certificate is not for example.org. It is for other.org.",
            "The key of the server is too short (1024 bits).",
        ];
        let (harness, good, bad) = draw(report(&problems));
        for problem in problems {
            assert!(harness.query_by_label(problem).is_some(), "{problem}");
        }
        assert!(harness.query_by_label("No problems found.").is_none());
        assert_eq!((good, bad), (0, 3));
    }
}
