//! Choice of a stored certificate, and results of checking.

use crate::gui::theme;
use crate::gui::widgets::SecretInput;
use crate::gui::worker::Task;
use crate::messages::{printable, printable_lines};
use crate::smime::{Outcome, Report, SHA1_ADVICE, SHORT_RSA_ADVICE, Stored, stored, validity};
use egui::{ComboBox, RichText, Ui};
use egui_phosphor::regular as icon;
use km_platform::paths::Paths;
use km_x509::store::PrivatePart;
use km_x509::weak::Weak;
use secrecy::SecretString;

/// The stored certificates, read in the background.
#[derive(Default)]
pub struct CertificateList(Option<Task<Result<Vec<Stored>, String>>>);

impl CertificateList {
    /// Reads them again when they are needed next.
    pub fn refresh(&mut self) {
        self.0 = None;
    }

    /// Returns the certificates once they are there, and shows progress or
    /// errors.
    pub fn show(&mut self, ui: &mut Ui, paths: &Paths) -> Option<Vec<Stored>> {
        let task = self.0.get_or_insert_with(|| {
            let paths = paths.clone();
            Task::spawn(ui.ctx(), move || {
                stored(&paths).map_err(|error| format!("{error:#}"))
            })
        });
        task.poll();
        match task {
            Task::Running(_) => {
                ui.spinner();
                None
            }
            Task::Failed => {
                ui.label("The certificates could not be read.");
                None
            }
            Task::Done(Err(error)) => {
                ui.label(printable_lines(error));
                None
            }
            Task::Done(Ok(certificates)) => Some(certificates.clone()),
        }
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
        let find = |name: &Option<String>| choices.iter().find(|c| Some(&c.name) == name.as_ref());
        if find(&self.chosen).is_none() {
            let first = choices.first().filter(|_| none.is_none());
            self.chosen = first.map(|choice| choice.name.clone());
        }
        if choices.is_empty() && none.is_none() {
            ui.label("You have no suitable certificate yet. Create one on the page Certificates, or import one.");
            return false;
        }
        let caption = ui.label(title);
        let text = find(&self.chosen).map_or_else(
            || none.unwrap_or_default().to_owned(),
            |choice| label(choice),
        );
        ComboBox::from_id_salt(title)
            .selected_text(text)
            .width(420.0)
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
            .labelled_by(caption.id);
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
        ui.colored_label(ui.visuals().warn_fg_color, text);
    }
    for report in reports {
        let visuals = ui.visuals();
        let (symbol, color) = match report.outcome {
            Outcome::Trusted => (icon::SEAL_CHECK, visuals.strong_text_color()),
            Outcome::UnknownSigner => (icon::QUESTION, visuals.warn_fg_color),
            Outcome::Expired => (icon::CLOCK_COUNTDOWN, visuals.warn_fg_color),
            Outcome::Invalid => (icon::X_CIRCLE, visuals.error_fg_color),
        };
        let text = format!("{symbol}  {}", report.summary);
        ui.label(
            RichText::new(text)
                .color(color)
                .text_style(theme::item_style()),
        );
        if let Some(warning) = &report.warning {
            self::warning(ui, &format!("Warning: {warning}"));
        }
        for outdated in &report.outdated {
            self::warning(ui, &printable(&outdated.to_string()));
        }
        for line in report.facts().lines() {
            ui.label(RichText::new(line).weak());
        }
    }
}

/// Shows a warning that needs attention but stops nothing.
pub fn warning(ui: &mut Ui, text: &str) {
    let text = format!("{}  {text}", icon::WARNING);
    ui.colored_label(ui.visuals().warn_fg_color, text);
}
