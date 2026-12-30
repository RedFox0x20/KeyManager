//! Signing, encrypting and timestamps with certificates.

mod authorities;
mod create;
mod exchange;
mod fields;
mod open;
mod timestamps;

use super::{Page, Shared};
use crate::gui::commands::{Intent, Request};
use crate::gui::widgets::{card, page_header, scroll_to_card};
pub use authorities::{TrustQuestion, stop_trusting};
use egui::Ui;
pub use fields::{CertificateField, CertificateList, WeakChoice, warning};

const OPEN: &str = "Open or check";
const TIMESTAMPS: &str = "Prove when a file existed";
const EXCHANGE: &str = "Move a certificate between programs";

#[derive(Default)]
pub struct Smime {
    certificates: CertificateList,
    create: create::Create,
    open: open::Open,
    timestamps: timestamps::Timestamps,
    authorities: authorities::Trusted,
    exchange: exchange::Exchange,
}

impl Smime {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.certificates.refresh();
        self.create.refresh();
        self.authorities.refresh();
        self.open.refresh();
    }

    /// Shows the part for what was started elsewhere, or by dropping a file.
    fn start(&mut self, ui: &Ui, request: &Request) {
        let path = request.file.as_deref();
        match request.intent {
            Intent::SmimeOpen => {
                path.inspect(|path| self.open.choose(path));
                scroll_to_card(ui, OPEN);
            }
            Intent::Timestamp => {
                path.inspect(|path| self.timestamps.choose(path));
                scroll_to_card(ui, TIMESTAMPS);
            }
            Intent::OpenPkcs12 => {
                self.exchange.import_from(path);
                scroll_to_card(ui, EXCHANGE);
            }
            _ => {
                path.inspect(|path| self.create.choose(path));
            }
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "S/MIME",
            "Sign and encrypt with certificates, as many companies and mail programs do.",
        );
        if let Some(request) = shared.take_request(Page::Smime) {
            self.start(ui, &request);
        }
        let certificates = self.certificates.show(ui, &shared.paths);
        if let Some(certificates) = &certificates {
            card(ui, "Sign or encrypt", |ui| {
                self.create.show(ui, certificates, shared);
            });
            ui.add_space(8.0);
        }
        card(ui, OPEN, |ui| self.open.show(ui, shared));
        ui.add_space(8.0);
        card(ui, TIMESTAMPS, |ui| {
            self.timestamps.show(ui, shared);
        });
        ui.add_space(8.0);
        card(ui, "Authorities that you trust", |ui| {
            if self.authorities.show(ui, shared) {
                self.create.refresh();
                self.open.refresh();
            }
        });
        ui.add_space(8.0);
        card(ui, EXCHANGE, |ui| {
            let certificates = certificates.as_deref().unwrap_or_default();
            if self.exchange.show(ui, certificates, shared) {
                self.certificates.refresh();
                self.open.refresh();
            }
        });
    }
}

#[cfg(test)]
mod tests;
