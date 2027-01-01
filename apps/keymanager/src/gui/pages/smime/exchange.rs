//! Import and export of a certificate with its private key.

use super::fields::CertificateField;
use crate::activity;
use crate::gui::pages::parts::{Browse, FileField};
use crate::gui::pages::{Shared, finish_work};
use crate::gui::widgets::{
    NewPassphrase, SecretInput, description, item_title, primary_button, text_field, working,
};
use crate::gui::worker::{Task, Work};
use crate::messages::{printable, write_file};
use crate::smime::{Stored, store};
use anyhow::{Context as _, Result};
use egui::Ui;
use km_platform::fs::Access;
use km_platform::paths::Paths;
use km_x509::inspect;
use km_x509::pkcs12;
use km_x509::store::PrivatePart;
use secrecy::SecretString;
use std::io::Write as _;
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Default)]
pub struct Exchange {
    exports: bool,
    source: FileField,
    password: SecretInput,
    name: String,
    passphrase: NewPassphrase,
    own: CertificateField,
    target: FileField,
    new_password: SecretInput,
    repeat: SecretInput,
    work: Option<Work>,
}

fn import(
    paths: &Paths,
    file: &Path,
    password: &SecretString,
    name: &str,
    passphrase: Option<&SecretString>,
) -> Result<String> {
    let data = std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
    let contents = pkcs12::read(&Zeroizing::new(data), password)?;
    contents.store(&store(paths), name, passphrase)?;
    activity::record(paths, "Imported a certificate and its key", name);
    let mut text = format!("Stored the certificate as {name}.");
    if let Some(own) = contents.chain.first() {
        for outdated in &inspect::certificate(own.der())?.outdated {
            text.push(' ');
            text.push_str(&printable(&outdated.to_string()));
        }
    }
    Ok(text)
}

fn export(
    paths: &Paths,
    name: &str,
    passphrase: Option<&SecretString>,
    password: &SecretString,
    file: &Path,
) -> Result<String> {
    let data = pkcs12::export(&store(paths), name, passphrase, password)?;
    write_file(file, false, Access::Private, |output| {
        Ok(output.write_all(&data)?)
    })?;
    activity::record(paths, "Exported a certificate and its key", name);
    Ok(format!("Saved as {}.", file.display()))
}

impl Exchange {
    /// Shows the import, with a file if one was chosen already.
    pub fn import_from(&mut self, path: Option<&Path>) {
        self.exports = false;
        if let Some(path) = path {
            self.source.path = path.display().to_string();
        }
    }

    /// Takes the result of work that has ended. Returns whether the stored
    /// certificates may have changed.
    pub fn collect(&mut self, shared: &mut Shared) -> bool {
        finish_work(&mut self.work, shared)
    }

    pub fn show(&mut self, ui: &mut Ui, certificates: &[Stored], shared: &Shared) {
        description(
            ui,
            "PKCS#12 files (.p12, .pfx) hold a certificate and its private key.",
        );
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.exports, false, "Import");
            ui.selectable_value(&mut self.exports, true, "Export");
        });
        let work = if self.exports {
            self.show_export(ui, certificates, shared)
        } else {
            self.show_import(ui, shared)
        };
        if let Some(work) = work {
            let work = move || work().map_err(|error| format!("{error:#}"));
            self.work = Some(Task::action(ui.ctx(), work));
        }
        if self.work.is_some() {
            working(ui, "Working");
        }
    }

    fn show_import(
        &mut self,
        ui: &mut Ui,
        shared: &Shared,
    ) -> Option<Box<dyn FnOnce() -> Result<String> + Send>> {
        let hint = crate::gui::file_hint();
        self.source.show(ui, "PKCS#12 file", hint, shared);
        self.password.show(ui, "Password of the file");
        text_field(ui, "Name for the certificate", &mut self.name, "work");
        item_title(ui, "Password for the key here");
        ui.push_id("import", |ui| self.passphrase.show(ui));
        let problem = self.passphrase.problem();
        let is_filled = !self.source.is_empty() && !self.name.trim().is_empty();
        if let (true, Some(problem)) = (is_filled, problem) {
            description(ui, problem);
        }
        let ready = is_filled && problem.is_none() && self.work.is_none();
        if !primary_button(ui, "Import certificate", ready) {
            return None;
        }
        let (paths, file) = (shared.paths.clone(), self.source.path());
        let (password, passphrase) = (self.password.take(), self.passphrase.take());
        let name = self.name.trim().to_owned();
        Some(Box::new(move || {
            import(&paths, &file, &password, &name, passphrase.as_ref())
        }))
    }

    fn show_export(
        &mut self,
        ui: &mut Ui,
        certificates: &[Stored],
        shared: &Shared,
    ) -> Option<Box<dyn FnOnce() -> Result<String> + Send>> {
        let own: Vec<_> = certificates
            .iter()
            .filter(|c| c.private != PrivatePart::Missing)
            .collect();
        if !self
            .own
            .show_choice(ui, "Certificate to export", &own, None)
        {
            return None;
        }
        let unlocked = self.own.show_passphrase(ui, "Password of its key");
        self.new_password.show(ui, "New password for the file");
        self.repeat.show(ui, "Repeat the password");
        let hint = "/home/me/work.p12";
        self.target
            .show_for(ui, "Save as", hint, Browse::NewFile, shared);
        let is_equal = self.new_password.matches(&self.repeat);
        if !is_equal {
            description(ui, "The passwords do not match.");
        }
        let ready = unlocked
            && is_equal
            && !self.new_password.is_empty()
            && !self.target.is_empty()
            && self.work.is_none();
        if !primary_button(ui, "Export certificate", ready) {
            return None;
        }
        let name = self.own.chosen.clone()?;
        let paths = shared.paths.clone();
        let (passphrase, password) = (self.own.take_passphrase(), self.new_password.take());
        self.repeat = SecretInput::default();
        let file = self.target.path();
        Some(Box::new(move || {
            export(&paths, &name, passphrase.as_ref(), &password, &file)
        }))
    }
}
