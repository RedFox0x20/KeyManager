//! Signing, encrypting and timestamps with certificates.

mod authorities;
mod create;
mod exchange;
mod fields;
mod open;
mod timestamps;

use super::{Page, Shared};
use crate::gui::commands::{Intent, Request};
use crate::gui::widgets::{card, columns, page_header, scroll_to_card};
pub use authorities::{TrustQuestion, stop_trusting};
use egui::Ui;
pub use fields::{CertificateField, CertificateList, MoreFiles, WeakChoice, warning};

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
        self.open.page_opened();
        self.timestamps.page_opened();
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        self.create.collect(shared);
        self.open.collect(shared);
        self.timestamps.collect(shared);
        if self.exchange.collect(shared) {
            self.certificates.refresh();
            self.open.refresh();
        }
        if self.authorities.collect(shared) {
            self.create.refresh();
            self.open.refresh();
        }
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
            "Signs and encrypts with certificates, for mail and companies.",
        );
        if let Some(request) = shared.take_request(Page::Smime) {
            self.start(ui, &request);
        }
        let mut certificates = None;
        columns(ui, 5, 380.0, |ui, index| match index {
            0 => card(ui, "Sign or encrypt", |ui| {
                certificates = self.certificates.show(ui, &shared.paths);
                // Without them, everything that was chosen would be dropped.
                if let Some(certificates) = &certificates {
                    self.create.show(ui, certificates, shared);
                }
            }),
            1 => card(ui, OPEN, |ui| self.open.show(ui, shared)),
            2 => card(ui, TIMESTAMPS, |ui| self.timestamps.show(ui, shared)),
            3 => card(ui, EXCHANGE, |ui| {
                let known = certificates.as_ref().map_or(&[][..], |known| &known[..]);
                self.exchange.show(ui, known, shared);
            }),
            _ => card(ui, "Authorities that you trust", |ui| {
                self.authorities.show(ui, shared);
            }),
        });
    }
}

#[cfg(test)]
mod tests;
