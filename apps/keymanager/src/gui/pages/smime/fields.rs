//! Choice of a stored certificate, and results of checking.

use crate::gui::pages::Shared;
use crate::gui::pages::parts::{FileField, Reading, warnings};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    SecretInput, announced_callout, callout, description, field_width, labelled,
};
use crate::messages::{printable, printable_lines};
use crate::smime::{Outcome, Report, SHA1_ADVICE, SHORT_RSA_ADVICE, Stored, stored, validity};
use egui::{ComboBox, Ui};
use km_platform::paths::Paths;
use km_x509::store::PrivatePart;
use km_x509::weak::Weak;
use secrecy::SecretString;
use std::path::PathBuf;
use std::sync::Arc;

/// The stored certificates, read in the background.
#[derive(Default)]
pub struct CertificateList(Reading<Vec<Stored>>);

impl CertificateList {
    /// Reads them again when they are needed next.
    pub fn refresh(&mut self) {
        self.0.refresh();
    }

    /// Returns the certificates once they are there, and shows progress or
    /// errors.
    pub fn show(&mut self, ui: &mut Ui, paths: &Paths) -> Option<Arc<Vec<Stored>>> {
        self.0.show(ui, paths, |paths| {
            stored(paths).map_err(|error| printable_lines(&format!("{error:#}")))
        })
    }
}

/// Files that a check uses in addition to what is stored.
#[derive(Default)]
pub struct MoreFiles {
    authority: FileField,
    list: FileField,
}

impl MoreFiles {
    pub fn show(&mut self, ui: &mut Ui, id: &str, shared: &Shared) {
        egui::CollapsingHeader::new("More to check with")
            .id_salt(id)
            .show(ui, |ui| {
                let hint = "Optional, only for this check";
                self.authority
                    .show(ui, "Certificate of an authority to trust", hint, shared);
                self.list.show(ui, "Revocation list", "Optional", shared);
            });
    }

    #[cfg(test)]
    pub fn set_list(&mut self, path: &str) {
        path.clone_into(&mut self.list.path);
    }

    /// The paths of the authority and the revocation list.
    pub fn chosen(&self) -> [String; 2] {
        [self.authority.path.clone(), self.list.path.clone()]
    }

    /// Whether these are still the ones that are chosen.
    pub fn are(&self, chosen: &[String; 2]) -> bool {
        self.authority.path == chosen[0] && self.list.path == chosen[1]
    }

    /// The files with authorities, and those with revocation lists.
    pub fn files(&self) -> [Vec<PathBuf>; 2] {
        [&self.authority, &self.list].map(|field| {
            let file = (!field.is_empty()).then(|| field.path());
            file.into_iter().collect()
        })
    }
}

/// Describes a certificate in a list.
pub fn label(stored: &Stored) -> String {
    let name = printable(&stored.certificate.name);
    let who = if name == stored.name {
        name
    } else {
        format!("{} ({name})", stored.name)
    };
    let certificate = &stored.certificate;
    format!(
        "{who}, {}, {}",
        certificate.algorithm,
        validity(certificate)
    )
}

/// Choice of one's own certificate, and the passphrase of its key.
#[derive(Default)]
pub struct CertificateField {
    /// Name of the chosen one.
    pub chosen: Option<String>,
    locked: bool,
    passphrase: SecretInput,
}

impl CertificateField {
    /// Shows the choice. `none` is the label for choosing nothing, if that is
    /// possible. Returns whether there is anything to choose.
    pub fn show_choice(
        &mut self,
        ui: &mut Ui,
        title: &str,
        choices: &[&Stored],
        none: Option<&str>,
    ) -> bool {
        let before = self.chosen.clone();
        let find = |name: &Option<String>| choices.iter().find(|c| Some(&c.name) == name.as_ref());
        if find(&self.chosen).is_none() {
            let first = choices.first().filter(|_| none.is_none());
            self.chosen = first.map(|choice| choice.name.clone());
        }
        if choices.is_empty() && none.is_none() {
            let text = "You have no suitable certificate yet. Create one on the page \
                        Certificates, or import one.";
            callout(ui, Tone::Info, text);
            return false;
        }
        let text = find(&self.chosen).map_or_else(
            || none.unwrap_or_default().to_owned(),
            |choice| label(choice),
        );
        labelled(ui, title, |ui| {
            ComboBox::from_id_salt(title)
                .selected_text(text)
                .width(field_width(ui))
                .truncate()
                .show_ui(ui, |ui| {
                    if let Some(none) = none {
                        ui.selectable_value(&mut self.chosen, None, none);
                    }
                    for choice in choices {
                        let name = Some(choice.name.clone());
                        ui.selectable_value(&mut self.chosen, name, label(choice));
                    }
                })
                .response
        });
        if self.chosen != before {
            // It was meant for the other key.
            self.passphrase = SecretInput::default();
        }
        self.locked =
            find(&self.chosen).is_some_and(|choice| choice.private == PrivatePart::Encrypted);
        true
    }

    /// Shows the field for the passphrase if the key has one. Returns whether
    /// nothing is missing.
    pub fn show_passphrase(&mut self, ui: &mut Ui, title: &str) -> bool {
        if self.locked {
            self.passphrase.show(ui, title);
        }
        !self.locked || !self.passphrase.is_empty()
    }

    /// Hands over the passphrase and clears the field.
    pub fn take_passphrase(&mut self) -> Option<SecretString> {
        self.locked.then(|| self.passphrase.take())
    }
}

/// Lets the user accept weak signatures for the next check, after one was
/// refused.
#[derive(Default)]
pub struct WeakChoice(Weak);

impl WeakChoice {
    /// Explains why a check was refused, and shows the choices that it needs.
    pub fn show(&mut self, ui: &mut Ui, needs: Weak) {
        if needs.sha1 {
            warning(ui, SHA1_ADVICE);
            let text = "Accept SHA-1 in the next check, because I know that this is genuine";
            ui.checkbox(&mut self.0.sha1, text);
        }
        if needs.short_rsa {
            warning(ui, SHORT_RSA_ADVICE);
            let text = "Accept short RSA keys in the next check, because I know that this is \
                        genuine";
            ui.checkbox(&mut self.0.short_rsa, text);
        }
    }

    /// Returns the choice, which counts only once.
    pub const fn take(&mut self) -> Weak {
        std::mem::replace(&mut self.0, Weak::NONE)
    }
}

/// Shows the results of checking signatures or timestamps.
pub fn reports(ui: &mut Ui, reports: &[Report]) {
    if reports.is_empty() {
        let text = "There is no signature, so anyone could have written this.";
        warning(ui, text);
    }
    for report in reports {
        let tone = match report.outcome {
            Outcome::Trusted => Tone::Good,
            Outcome::UnknownSigner | Outcome::Expired => Tone::Warning,
            Outcome::Invalid => Tone::Error,
        };
        announced_callout(ui, tone, &report.summary);
        if let Some(warning) = &report.warning {
            self::warning(ui, &format!("Warning: {warning}"));
        }
        warnings(ui, &report.outdated);
        for line in report.facts().lines() {
            description(ui, line);
        }
    }
}

/// Shows a warning that needs attention but stops nothing.
pub fn warning(ui: &mut Ui, text: &str) {
    callout(ui, Tone::Warning, text);
}
