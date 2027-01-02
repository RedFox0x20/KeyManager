//! The dialogs that create, sign, store, export, revoke and delete.

use super::{Places, load, scrolling, show_parts};
use crate::certificates::{
    BELOW_ROOT_LIFETIME, LIFETIME, ROOT_LIFETIME, deletion, last_second, outdated_key_file,
    request_parts,
};
use crate::dates;
use crate::gui::dialogs::Action;
use crate::gui::pages::{Shared, parts};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    NewPassphrase, SecretInput, algorithm_badges, buttons, callout, columns, delete_buttons,
    description, field_width, item_title, labelled, section_gap, text_field, working,
};
use crate::gui::worker::Task;
use crate::messages::{printable, write_file};
use crate::smime::is_untrusted_import;
use anyhow::{Context as _, Result, bail};
use egui::{ComboBox, Ui};
use km_core::algorithm::CertAlgorithm;
use km_platform::fs::Access;
use km_x509::inspect::{self, RequestInfo};
use km_x509::issue::{self, Issued, Subject, Template, Usage};
use km_x509::kem;
use km_x509::manage::{self, Kind, NewKey, Stored};
use km_x509::name::Name;
use km_x509::revocation::{self, DEFAULT_LIST_DAYS, MAX_LIST_DAYS, Reason};
use km_x509::store::{KEY, PrivatePart, Store, StoreError, check_name};
use secrecy::SecretString;
use std::io::Write as _;
use std::path::Path;
use zeroize::Zeroizing;

/// What a form creates.
pub enum Purpose {
    Authority,
    Certificate,
    Request,
    /// A certificate for the request of someone else.
    Sign(Vec<u8>, Box<RequestInfo>),
}

/// The passphrase of an authority, if it has one.
pub struct Unlock {
    needed: bool,
    passphrase: SecretInput,
}

impl Unlock {
    fn new(authority: &Stored) -> Self {
        Self {
            needed: authority.entry.private == PrivatePart::Encrypted,
            passphrase: SecretInput::default(),
        }
    }

    fn show(&mut self, ui: &mut Ui) {
        if self.needed {
            self.passphrase.show(ui, "Password of the authority");
        }
    }

    fn problem(&self) -> Option<String> {
        let missing = self.needed && self.passphrase.is_empty();
        missing.then(|| "Enter the password of the authority.".to_owned())
    }

    fn take(&mut self) -> Option<SecretString> {
        self.needed.then(|| self.passphrase.take())
    }
}

pub struct Form {
    purpose: Purpose,
    name: String,
    names: String,
    usages: Vec<Usage>,
    issuer: Option<String>,
    unlock: SecretInput,
    /// How many levels of authorities may follow. `None` is no limit.
    levels: Option<u8>,
    expires: String,
    algorithm: CertAlgorithm,
    passphrase: NewPassphrase,
    main_name: String,
    organization: String,
    country: String,
    list_address: String,
}

pub struct ImportForm {
    name: String,
    /// Whether this answers a request that is stored here.
    answers: bool,
    certificate: parts::Input,
    key: parts::FileField,
    old_passphrase: SecretInput,
    new_passphrase: NewPassphrase,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Content {
    Chain,
    Single,
    Binary,
    Request,
    List,
    Key,
}

impl Content {
    const fn label(self) -> &'static str {
        match self {
            Self::Chain => "Certificate with its issuers",
            Self::Single => "Only the certificate",
            Self::Binary => "Only the certificate, in binary form",
            Self::Request => "Request, to send to an authority",
            Self::List => "Latest revocation list",
            Self::Key => "Private key",
        }
    }

    fn choices(stored: &Stored) -> Vec<Self> {
        let mut choices = match stored.kind {
            Kind::Request => vec![Self::Request],
            _ => vec![Self::Chain, Self::Single, Self::Binary],
        };
        if stored.can_issue() {
            choices.push(Self::List);
        }
        if stored.entry.private != PrivatePart::Missing {
            choices.push(Self::Key);
        }
        choices
    }

    fn read(self, store: &Store, name: &str) -> Result<Zeroizing<Vec<u8>>> {
        let first = || -> Result<Vec<u8>> {
            let chain = store.get(name)?.chain;
            Ok(inspect::read_certificates(chain.as_bytes())?.swap_remove(0))
        };
        Ok(Zeroizing::new(match self {
            Self::Chain => store.get(name)?.chain.into_bytes(),
            Self::Single => issue::certificate_pem(&first()?).into_bytes(),
            Self::Binary => first()?,
            Self::Request => manage::request_of(store, name)?
                .context("the request is missing")?
                .into_bytes(),
            Self::List => revocation::latest(store, name)?
                .context("this authority has no revocation list yet")?
                .into_bytes(),
            Self::Key => store
                .read(name, KEY)?
                .ok_or_else(|| StoreError::NoPrivateKey(name.to_owned()))?
                .into_bytes(),
        }))
    }
}

/// A certificate that one of the user's authorities issued.
#[derive(Clone)]
pub struct OwnIssue {
    /// What to call it.
    pub name: String,
    /// The certificate as text.
    pub chain: String,
    /// The name of the authority.
    pub authority: String,
}

/// Renews a certificate with the authority that issued it.
pub struct RenewForm {
    name: String,
    authority: String,
    /// What the old one says. The expiry is not set yet.
    template: Template,
    expires: String,
    algorithm: CertAlgorithm,
    passphrase: NewPassphrase,
    unlock: Unlock,
}

/// The request that was read, and what it says.
type ReadRequest = Task<Result<(Vec<u8>, Box<RequestInfo>), String>>;

pub enum Dialog {
    Create(Box<Form>),
    /// Asks for the request of someone else, before the form is shown.
    ReadRequest {
        issuer: String,
        input: parts::Input,
        work: Option<ReadRequest>,
    },
    Import(Box<ImportForm>),
    Renew(Box<RenewForm>),
    Passphrase {
        name: String,
        change: parts::PassphraseChange,
    },
    Revoke {
        name: String,
        chain: String,
        authority: String,
        reason: Reason,
        days: String,
        unlock: Unlock,
    },
    RevocationList {
        authority: String,
        days: String,
        unlock: Unlock,
    },
    Export {
        name: String,
        choices: Vec<Content>,
        content: Content,
        encrypted: bool,
        path: parts::FileField,
    },
    Delete {
        name: String,
        kind: Kind,
        has_key: bool,
        typed: String,
    },
}

impl Dialog {
    pub fn create(purpose: Purpose, algorithm: CertAlgorithm, all: &[Stored]) -> Self {
        // A certificate from an authority is better than one nobody vouches for,
        // and a root should be used as rarely as possible.
        let is_root = |stored: &&Stored| {
            let info = stored.certificate.as_ref();
            info.is_none_or(|info| info.self_signed)
        };
        let first = all
            .iter()
            .filter(|stored| is_issuer(stored))
            .min_by_key(is_root);
        let issuer = matches!(purpose, Purpose::Certificate)
            .then(|| first.map(|stored| stored.entry.name.clone()))
            .flatten();
        let expires = match purpose {
            Purpose::Authority => ROOT_LIFETIME,
            _ => LIFETIME,
        };
        Self::Create(Box::new(Form {
            purpose,
            name: String::new(),
            names: String::new(),
            usages: vec![Usage::Server],
            issuer,
            unlock: SecretInput::default(),
            levels: None,
            expires: expires.to_owned(),
            algorithm,
            passphrase: NewPassphrase::default(),
            main_name: String::new(),
            organization: String::new(),
            country: String::new(),
            list_address: String::new(),
        }))
    }

    /// Continues with the form once the request was read.
    fn sign(issuer: &str, der: Vec<u8>, info: Box<RequestInfo>, all: &[Stored]) -> Self {
        let names = info.names.join(", ");
        let main_name = info.common_name.clone().unwrap_or_default();
        let asks_for = |usage: &Usage| {
            let label = usage.label();
            info.usages
                .iter()
                .any(|name| name.eq_ignore_ascii_case(label))
        };
        let usages: Vec<_> = Usage::ALL.into_iter().filter(asks_for).collect();
        let purpose = Purpose::Sign(der, info);
        let mut dialog = Self::create(purpose, CertAlgorithm::default(), all);
        if let Self::Create(form) = &mut dialog {
            form.issuer = Some(issuer.to_owned());
            form.names = names;
            form.main_name = main_name;
            if !usages.is_empty() {
                form.usages = usages;
            }
        }
        dialog
    }

    pub fn read_request(issuer: &str) -> Self {
        Self::ReadRequest {
            issuer: issuer.to_owned(),
            input: parts::Input::default(),
            work: None,
        }
    }

    /// Stores a certificate. `answers` names the request that it answers.
    pub fn import(answers: Option<String>, file: Option<&Path>) -> Self {
        let mut certificate = parts::Input::default();
        if let Some(file) = file {
            certificate.choose(file);
        }
        Self::Import(Box::new(ImportForm {
            answers: answers.is_some(),
            name: answers.unwrap_or_default(),
            certificate,
            key: parts::FileField::default(),
            old_passphrase: SecretInput::default(),
            new_passphrase: NewPassphrase::default(),
        }))
    }

    pub fn renew(
        stored: &Stored,
        authority: &Stored,
        template: Template,
        algorithm: CertAlgorithm,
    ) -> Self {
        Self::Renew(Box::new(RenewForm {
            name: stored.entry.name.clone(),
            authority: authority.entry.name.clone(),
            template,
            expires: LIFETIME.to_owned(),
            algorithm,
            passphrase: NewPassphrase::default(),
            unlock: Unlock::new(authority),
        }))
    }

    pub fn change_passphrase(stored: &Stored) -> Self {
        let is_locked = stored.entry.private == PrivatePart::Encrypted;
        Self::Passphrase {
            name: stored.entry.name.clone(),
            change: parts::PassphraseChange::new(is_locked),
        }
    }

    pub fn revoke(certificate: OwnIssue, authority: &Stored) -> Self {
        Self::Revoke {
            name: certificate.name,
            chain: certificate.chain,
            authority: certificate.authority,
            reason: Reason::default(),
            days: DEFAULT_LIST_DAYS.to_string(),
            unlock: Unlock::new(authority),
        }
    }

    pub fn revocation_list(authority: &Stored) -> Self {
        Self::RevocationList {
            authority: authority.entry.name.clone(),
            days: DEFAULT_LIST_DAYS.to_string(),
            unlock: Unlock::new(authority),
        }
    }

    pub fn export(stored: &Stored) -> Self {
        let choices = Content::choices(stored);
        Self::Export {
            name: stored.entry.name.clone(),
            content: choices[0],
            choices,
            encrypted: stored.entry.private == PrivatePart::Encrypted,
            path: parts::FileField::default(),
        }
    }

    pub fn delete(stored: &Stored) -> Self {
        Self::Delete {
            name: stored.entry.name.clone(),
            kind: stored.kind,
            has_key: stored.entry.private != PrivatePart::Missing,
            typed: String::new(),
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        all: &[Stored],
        shared: &mut Shared,
        places: &Places,
    ) -> Action {
        match self {
            Self::Create(form) => form.show(ui, all, places),
            Self::ReadRequest {
                issuer,
                input,
                work,
            } => match read_request(ui, issuer, input, work, shared) {
                Ok((der, info)) => {
                    let next = Self::sign(issuer, der, info, all);
                    *self = next;
                    Action::Next
                }
                Err(action) => action,
            },
            Self::Import(form) => form.show(ui, shared, places),
            Self::Renew(form) => form.show(ui, places),
            Self::Passphrase { name, change } => change_passphrase(ui, name, change, places),
            Self::Revoke {
                name,
                chain,
                authority,
                reason,
                days,
                unlock,
            } => revoke(ui, [name, chain, authority], reason, days, unlock, places),
            Self::RevocationList {
                authority,
                days,
                unlock,
            } => new_list(ui, authority, days, unlock, places),
            Self::Export {
                name,
                choices,
                content,
                encrypted,
                path,
            } => {
                show_export_choice(ui, name, choices, content, *encrypted);
                export(ui, name, *content, path, shared, places)
            }
            Self::Delete {
                name,
                kind,
                has_key,
                typed,
            } => delete(ui, name, *kind, *has_key, typed, places),
        }
    }
}

/// Whether new certificates can come from this entry.
fn is_issuer(stored: &Stored) -> bool {
    stored.can_issue() && stored.revoked.is_none()
}

/// Reads names that are separated by commas or spaces.
pub fn read_names(text: &str) -> Result<Vec<Name>, String> {
    text.split([',', ';', ' ', '\n', '\t'])
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<Name>().map_err(|e| format!("{e}.")))
        .collect()
}

/// A choice of the kind of key, with its strength and a note.
pub fn choose_algorithm(ui: &mut Ui, chosen: &mut CertAlgorithm, choices: &[CertAlgorithm]) {
    labelled(ui, "Algorithm", |ui| {
        ComboBox::from_id_salt("certificate-algorithm")
            .selected_text(chosen.label())
            .width(field_width(ui))
            // Enough for all of them, since hardly anyone would scroll here.
            .height(400.0)
            .show_ui(ui, |ui| {
                for algorithm in choices {
                    ui.selectable_value(chosen, *algorithm, algorithm.label());
                }
            })
            .response
    });
    algorithm_badges(
        ui,
        chosen.strength(),
        chosen.family(),
        chosen.brief(),
        chosen.note(),
    );
}

/// The kinds of keys that are possible. `issued_for` tells what a certificate from an
/// authority is used for.
fn possible_algorithms(issued_for: Option<&[Usage]>) -> Vec<CertAlgorithm> {
    let all = CertAlgorithm::ALL.iter().copied();
    all.filter(|algorithm| kem::check(*algorithm, issued_for).is_ok())
        .collect()
}

/// Tells when the authority ends earlier than the user asked for.
fn lifetime_note(issued: &Issued) -> String {
    if issued.shortened {
        let end = dates::format(issued.not_after);
        format!(" It ends on {end}, because its authority does.")
    } else {
        String::new()
    }
}

fn read_days(text: &str) -> Result<u32, String> {
    let days = text.trim().parse().ok();
    days.filter(|days| (1..=MAX_LIST_DAYS).contains(days))
        .ok_or_else(|| format!("Enter the days until the next list, from 1 to {MAX_LIST_DAYS}."))
}

impl Form {
    const fn heading(&self) -> &'static str {
        match self.purpose {
            Purpose::Authority => "New authority",
            Purpose::Certificate => "New certificate",
            Purpose::Request => "New certificate request",
            Purpose::Sign(..) => "Sign request",
        }
    }

    const fn button(&self) -> &'static str {
        match self.purpose {
            Purpose::Authority => "Create authority",
            Purpose::Certificate => "Create certificate",
            Purpose::Request => "Create request",
            Purpose::Sign(..) => "Sign",
        }
    }

    fn subject(&self) -> Subject {
        let main = self.main_name.trim();
        let main = match self.purpose {
            Purpose::Authority if main.is_empty() => self.name.trim(),
            _ => main,
        };
        Subject {
            common_name: main.to_owned(),
            organization: self.organization.trim().to_owned(),
            country: self.country.trim().to_owned(),
        }
    }

    fn template(&self) -> Result<Template, String> {
        let is_authority = matches!(self.purpose, Purpose::Authority);
        let not_after = match self.purpose {
            Purpose::Request => 0,
            _ => last_second(&self.expires).map_err(|error| format!("Expiry: {error}."))?,
        };
        let address = self.list_address.trim();
        let template = Template {
            subject: self.subject(),
            names: if is_authority {
                Vec::new()
            } else {
                read_names(&self.names)?
            },
            usages: if is_authority {
                Vec::new()
            } else {
                self.usages.clone()
            },
            not_after,
            revocation_list: (!address.is_empty()).then(|| address.to_owned()),
        };
        if !is_authority && template.usages.is_empty() {
            return Err("Choose what the certificate is used for.".to_owned());
        }
        template
            .check()
            .map_err(|e| super::sentence(&format!("{e}.")))?;
        Ok(template)
    }

    fn needs_passphrase(&self, all: &[Stored]) -> bool {
        all.iter().any(|stored| {
            self.issuer.as_ref() == Some(&stored.entry.name)
                && stored.entry.private == PrivatePart::Encrypted
        })
    }

    /// Explains why the form cannot be submitted yet.
    fn problem(&self, all: &[Stored]) -> Option<String> {
        if self.name.trim().is_empty() {
            return Some("Enter a short name for the list here.".to_owned());
        }
        if let Err(error) = check_name(self.name.trim()) {
            return Some(super::sentence(&format!("{error}.")));
        }
        if let Err(problem) = self.template() {
            return Some(problem);
        }
        if self.needs_passphrase(all) && self.unlock.is_empty() {
            return Some("Enter the password of the authority.".to_owned());
        }
        match self.purpose {
            Purpose::Sign(..) => None,
            _ => self.passphrase.problem().map(str::to_owned),
        }
    }

    fn show(&mut self, ui: &mut Ui, all: &[Stored], places: &Places) -> Action {
        ui.heading(self.heading());
        scrolling(ui, |ui| self.show_fields(ui, all));
        let problem = self.problem(all);
        if let Some(problem) = &problem {
            description(ui, printable(problem));
        }
        match buttons(ui, self.button(), problem.is_none()) {
            (true, _) => Action::Close,
            (_, true) => self.submit(ui, all, places),
            _ => Action::None,
        }
    }

    fn show_fields(&mut self, ui: &mut Ui, all: &[Stored]) {
        if let Purpose::Sign(_, info) = &self.purpose {
            ui.label("The request holds this. Only the key is taken over as it is.");
            show_parts(ui, &request_parts(info));
            section_gap(ui);
        }
        let hint = match self.purpose {
            Purpose::Authority => "home-authority",
            _ => "web-server",
        };
        text_field(ui, "Name in this list", &mut self.name, hint);
        match self.purpose {
            Purpose::Authority => {}
            _ => self.show_names(ui),
        }
        let hint = "1y, 90d or a date";
        match self.purpose {
            Purpose::Request => {}
            Purpose::Authority => {
                self.show_issuer(ui, all);
                columns(ui, 2, 200.0, |ui, index| {
                    if index == 0 {
                        text_field(ui, "Expires", &mut self.expires, hint);
                    } else {
                        self.show_levels(ui);
                    }
                });
            }
            _ => columns(ui, 2, 200.0, |ui, index| {
                if index == 0 {
                    self.show_issuer(ui, all);
                } else {
                    text_field(ui, "Expires", &mut self.expires, hint);
                }
            }),
        }
        if !matches!(self.purpose, Purpose::Sign(..)) {
            self.show_algorithm(ui);
            self.passphrase.show(ui);
        }
        self.show_more(ui);
    }

    fn show_algorithm(&mut self, ui: &mut Ui) {
        let is_issued = matches!(self.purpose, Purpose::Certificate) && self.issuer.is_some();
        let issued_for = is_issued.then_some(&self.usages[..]);
        let choices = possible_algorithms(issued_for);
        if !choices.contains(&self.algorithm) {
            // The use or the issuer was changed.
            self.algorithm = CertAlgorithm::default();
        }
        choose_algorithm(ui, &mut self.algorithm, &choices);
    }

    fn show_names(&mut self, ui: &mut Ui) {
        let hint = "www.example.org, 10.0.0.1";
        let changed = text_field(ui, "Valid for", &mut self.names, hint)
            .on_hover_text("Host names, IP addresses or email addresses")
            .changed();
        if let Purpose::Sign(_, info) = &self.purpose {
            // The name in the request belongs to the names in the request.
            if changed && info.common_name.as_deref() == Some(self.main_name.as_str()) {
                self.main_name.clear();
            }
            let hint = "The first of the names above";
            text_field(ui, "Name of the owner", &mut self.main_name, hint);
        }
        item_title(ui, "Used for");
        ui.horizontal_wrapped(|ui| {
            for usage in Usage::ALL {
                let mut chosen = self.usages.contains(&usage);
                if ui.checkbox(&mut chosen, usage.label()).changed() {
                    self.usages.retain(|other| *other != usage);
                    if chosen {
                        self.usages.push(usage);
                    }
                }
            }
        });
    }

    fn show_issuer(&mut self, ui: &mut Ui, all: &[Stored]) {
        let none = match self.purpose {
            Purpose::Authority => Some("Nobody, this is a root"),
            Purpose::Certificate => Some("Itself, so nobody vouches for it"),
            _ => None,
        };
        let before = self.issuer.clone();
        let current = self.issuer.as_deref().or(none).unwrap_or_default();
        let current = current.to_owned();
        labelled(ui, "Signed by", |ui| {
            ComboBox::from_id_salt("certificate-issuer")
                .selected_text(current)
                .width(field_width(ui))
                .show_ui(ui, |ui| {
                    if let Some(none) = none {
                        ui.selectable_value(&mut self.issuer, None, none);
                    }
                    for stored in all.iter().filter(|stored| is_issuer(stored)) {
                        let name = &stored.entry.name;
                        ui.selectable_value(&mut self.issuer, Some(name.clone()), name);
                    }
                })
                .response
        });
        if self.issuer != before {
            self.unlock = SecretInput::default();
            if matches!(self.purpose, Purpose::Authority) {
                self.suggest_limits();
            }
        }
        if self.needs_passphrase(all) {
            self.unlock.show(ui, "Password of the authority");
        }
    }

    /// Fits the suggestions to a root, or to an authority below one.
    fn suggest_limits(&mut self) {
        let (old, new, levels) = if self.issuer.is_some() {
            (ROOT_LIFETIME, BELOW_ROOT_LIFETIME, Some(0))
        } else {
            (BELOW_ROOT_LIFETIME, ROOT_LIFETIME, None)
        };
        if self.expires.trim() == old {
            new.clone_into(&mut self.expires);
        }
        self.levels = levels;
    }

    fn show_levels(&mut self, ui: &mut Ui) {
        let label = |levels| match levels {
            None => "Any number of levels".to_owned(),
            Some(0) => "None, it signs only certificates".to_owned(),
            Some(1) => "One level".to_owned(),
            Some(levels) => format!("Up to {levels} levels"),
        };
        let is_root = self.issuer.is_none();
        labelled(ui, "Authorities below it", |ui| {
            ComboBox::from_id_salt("certificate-levels")
                .selected_text(label(self.levels))
                .width(field_width(ui))
                .show_ui(ui, |ui| {
                    let limits = is_root.then_some(None).into_iter();
                    for levels in limits.chain((0..=3).map(Some)) {
                        ui.selectable_value(&mut self.levels, levels, label(levels));
                    }
                })
                .response
        });
    }

    fn show_more(&mut self, ui: &mut Ui) {
        ui.collapsing("More details", |ui| {
            if !matches!(self.purpose, Purpose::Sign(..)) {
                text_field(ui, "Name of the owner", &mut self.main_name, "Optional");
            }
            columns(ui, 2, 200.0, |ui, index| {
                if index == 0 {
                    text_field(ui, "Organization", &mut self.organization, "Optional");
                } else {
                    text_field(ui, "Country", &mut self.country, "Two letters, optional");
                }
            });
            if self.issuer.is_some() && !matches!(self.purpose, Purpose::Authority) {
                text_field(
                    ui,
                    "Address of the revocation list",
                    &mut self.list_address,
                    "http://pki.example.org/crl.pem",
                );
            }
        });
    }

    fn submit(&mut self, ui: &Ui, all: &[Stored], places: &Places) -> Action {
        let Ok(template) = self.template() else {
            return Action::None;
        };
        let name = self.name.trim().to_owned();
        let subject = name.clone();
        let issuer = self.issuer.clone();
        let unlock = self.needs_passphrase(all).then(|| self.unlock.take());
        let open = move |store: &Store| {
            let issuer = issuer.as_deref();
            issuer
                .map(|issuer| manage::open_authority(store, issuer, unlock.as_ref()))
                .transpose()
        };
        if let Purpose::Sign(der, _) = &self.purpose {
            let der = der.clone();
            return places.run(ui, "Signed a certificate request", subject, move |store| {
                let issuer = open(store)?.context("choose an authority")?;
                let certificate = manage::sign_request(store, &name, &issuer, &template, &der)?;
                Ok(format!(
                    "Signed the request for {}. Export {name} and send it back.{}",
                    printable(&manage::subject_of(&certificate)?),
                    lifetime_note(&certificate)
                ))
            });
        }
        let (algorithm, passphrase) = (self.algorithm, self.passphrase.take());
        let levels = self.levels;
        let action = match self.purpose {
            Purpose::Authority => "Created a certificate authority",
            Purpose::Request => "Created a certificate request",
            _ if self.issuer.is_some() => "Issued a certificate",
            _ => "Created a self-signed certificate",
        };
        let is_authority = matches!(self.purpose, Purpose::Authority);
        let is_request = matches!(self.purpose, Purpose::Request);
        places.run(ui, action, subject, move |store| {
            let key = NewKey {
                name: &name,
                algorithm,
                passphrase: passphrase.as_ref(),
            };
            if is_request {
                manage::create_request(store, &key, &template)?;
                return Ok(format!(
                    "Created the request {name}. Export it, and send it to an authority."
                ));
            }
            let issuer = open(store)?;
            let certificate = if is_authority {
                let end = template.not_after;
                manage::create_authority(
                    store,
                    &key,
                    issuer.as_ref(),
                    &template.subject,
                    end,
                    levels,
                )?
            } else {
                manage::create_certificate(store, &key, issuer.as_ref(), &template)?
            };
            Ok(format!("Created {name}.{}", lifetime_note(&certificate)))
        })
    }
}

/// Asks for a request. Returns it once it was read, and otherwise what to do.
fn read_request(
    ui: &mut Ui,
    issuer: &str,
    input: &mut parts::Input,
    work: &mut Option<ReadRequest>,
    shared: &mut Shared,
) -> Result<(Vec<u8>, Box<RequestInfo>), Action> {
    ui.heading("Sign request");
    ui.label(format!(
        "Someone else created a key and sent a request. {issuer} will sign it."
    ));
    input.show(ui, "Request", shared);
    if let Some(running) = work {
        running.poll();
        match running {
            Task::Running(_) => {
                working(ui, "Reading the file");
            }
            Task::Done(Ok(found)) => {
                return Ok((std::mem::take(&mut found.0), found.1.clone()));
            }
            Task::Done(Err(error)) => {
                callout(ui, Tone::Error, &printable(error));
            }
            Task::Failed => {
                callout(ui, Tone::Error, "The request cannot be read.");
            }
        }
    }
    let ready = !input.is_empty() && !matches!(work, Some(Task::Running(_)));
    match buttons(ui, "Continue", ready) {
        (true, _) => return Err(Action::Close),
        (_, true) => {
            let source = input.source();
            *work = Some(Task::spawn(ui.ctx(), move || {
                let read = || -> Result<_> {
                    let der = inspect::read_request(&load(source)?)?;
                    let info = inspect::request(&der)?;
                    if !info.signature_valid {
                        bail!("the signature of the request is wrong, so nobody may sign it");
                    }
                    Ok((der, Box::new(info)))
                };
                read().map_err(|error| super::sentence(&format!("{error:#}.")))
            }));
        }
        _ => {}
    }
    Err(Action::None)
}

impl ImportForm {
    fn problem(&self) -> Option<String> {
        if let Err(error) = check_name(self.name.trim()) {
            return Some(if self.name.trim().is_empty() {
                "Enter a short name for the list here.".to_owned()
            } else {
                super::sentence(&format!("{error}."))
            });
        }
        if self.certificate.is_empty() {
            return Some("Paste the certificate or choose its file.".to_owned());
        }
        if self.key.is_empty() {
            return None;
        }
        self.new_passphrase.problem().map(str::to_owned)
    }

    fn show(&mut self, ui: &mut Ui, shared: &Shared, places: &Places) -> Action {
        if self.answers {
            ui.heading(format!("Add the certificate for {}", self.name));
            ui.label("It has to be for the key that was created with the request.");
        } else {
            ui.heading("Import certificate");
            text_field(ui, "Name in this list", &mut self.name, "web-server");
        }
        scrolling(ui, |ui| self.show_files(ui, shared));
        let problem = self.problem();
        if let Some(problem) = &problem {
            description(ui, printable(problem));
        }
        match buttons(ui, "Import", problem.is_none()) {
            (true, _) => Action::Close,
            (_, true) => self.submit(ui, places),
            _ => Action::None,
        }
    }

    fn show_files(&mut self, ui: &mut Ui, shared: &Shared) {
        self.certificate.show(ui, "Certificate", shared);
        if !self.answers {
            let hint = "Optional, a file in PEM format";
            self.key.show(ui, "Private key", hint, shared);
            if !self.key.is_empty() {
                self.old_passphrase
                    .show(ui, "Password of the key file, if it has one");
                item_title(ui, "Password for the key here");
                self.new_passphrase.show(ui);
            }
        }
    }

    fn submit(&mut self, ui: &Ui, places: &Places) -> Action {
        let name = self.name.trim().to_owned();
        let source = self.certificate.source();
        let done = format!("Stored {name}.");
        let subject = name.clone();
        if self.answers || self.key.is_empty() {
            let answers = self.answers;
            let paths = places.paths.clone();
            return places.run(ui, "Imported a certificate", subject, move |store| {
                let certificates = inspect::read_certificates(&load(source)?)?;
                if answers {
                    manage::complete_request(store, &name, certificates)?;
                } else {
                    manage::import(store, &name, certificates, None, None)?;
                }
                if is_untrusted_import(&paths, &name)? {
                    return Ok(format!(
                        "{done} It signed itself, so it is not trusted yet. Open it in the list \
                         to trust it."
                    ));
                }
                Ok(done)
            });
        }
        let path = self.key.path();
        let old = (!self.old_passphrase.is_empty()).then(|| self.old_passphrase.take());
        let new = self.new_passphrase.take();
        let action = "Imported a certificate and its key";
        places.run(ui, action, subject, move |store| {
            let certificates = inspect::read_certificates(&load(source)?)?;
            let text = Zeroizing::new(load(parts::Source::File(path.clone()))?);
            let text = std::str::from_utf8(&text).context("the key is not a text file")?;
            let key = manage::read_key(text, old.as_ref())?;
            manage::import(store, &name, certificates, Some(&key), new.as_ref())?;
            Ok(match outdated_key_file(text, &path) {
                Some(outdated) => format!("{done} {outdated}"),
                None => done,
            })
        })
    }
}

impl RenewForm {
    /// Explains why the form cannot be submitted yet.
    fn problem(&self) -> Option<String> {
        let end = last_second(&self.expires).err();
        end.map(|error| format!("Expiry: {error}."))
            .or_else(|| self.unlock.problem())
            .or_else(|| self.passphrase.problem().map(str::to_owned))
    }

    fn show(&mut self, ui: &mut Ui, places: &Places) -> Action {
        ui.heading(format!("Renew {}", self.name));
        scrolling(ui, |ui| {
            let names: Vec<_> = self
                .template
                .names
                .iter()
                .map(ToString::to_string)
                .collect();
            let usages: Vec<_> = self
                .template
                .usages
                .iter()
                .map(|usage| usage.label())
                .collect();
            let parts = [
                ("Valid for", names.join(", ")),
                ("Used for", usages.join(", ")),
                ("Signed by", self.authority.clone()),
            ];
            show_parts(ui, &parts);
            description(ui, "It gets a new key, and replaces the old certificate.");
            text_field(ui, "Expires", &mut self.expires, "1y, 90d or a date");
            let choices = possible_algorithms(Some(&self.template.usages));
            if !choices.contains(&self.algorithm) {
                self.algorithm = CertAlgorithm::default();
            }
            choose_algorithm(ui, &mut self.algorithm, &choices);
            self.passphrase.show(ui);
            self.unlock.show(ui);
        });
        let problem = self.problem();
        if let Some(problem) = &problem
            && ui.is_enabled()
        {
            description(ui, printable(problem));
        }
        match buttons(ui, "Renew", problem.is_none()) {
            (true, _) => Action::Close,
            (_, true) => self.submit(ui, places),
            _ => Action::None,
        }
    }

    fn submit(&mut self, ui: &Ui, places: &Places) -> Action {
        let Ok(end) = last_second(&self.expires) else {
            return Action::None;
        };
        let mut template = self.template.clone();
        template.not_after = end;
        let (name, authority) = (self.name.clone(), self.authority.clone());
        let (algorithm, passphrase) = (self.algorithm, self.passphrase.take());
        let unlock = self.unlock.take();
        let subject = name.clone();
        places.run(ui, "Renewed a certificate", subject, move |store| {
            let issuer = manage::open_authority(store, &authority, unlock.as_ref())?;
            let key = NewKey {
                name: &name,
                algorithm,
                passphrase: passphrase.as_ref(),
            };
            let (signed, kept) = manage::replace_certificate(store, &key, &issuer, &template)?;
            let kept = kept.map(|kept| {
                format!(
                    " The old key is stored as {kept}, because messages that were encrypted for \
                     it need it."
                )
            });
            let (end, kept) = (lifetime_note(&signed), kept.unwrap_or_default());
            Ok(format!("Renewed {name}.{end}{kept}"))
        })
    }
}

fn change_passphrase(
    ui: &mut Ui,
    name: &str,
    change: &mut parts::PassphraseChange,
    places: &Places,
) -> Action {
    match change.show(ui, name) {
        (true, _) => Action::Close,
        (_, true) => {
            let name = name.to_owned();
            let [old, new] = change.take();
            places.run(ui, "Changed a password", name.clone(), move |store| {
                store.change_passphrase(&name, old.as_ref(), new.as_ref())?;
                Ok(parts::passphrase_changed(&name, new.is_some()))
            })
        }
        _ => Action::None,
    }
}

fn days_field(ui: &mut Ui, days: &mut String) {
    let hint = "30";
    text_field(ui, "Days until the next revocation list", days, hint)
        .on_hover_text("Others reject a list that is older");
}

/// `parts` are the name, the certificate and the name of the authority.
fn revoke(
    ui: &mut Ui,
    parts: [&str; 3],
    reason: &mut Reason,
    days: &mut String,
    unlock: &mut Unlock,
    places: &Places,
) -> Action {
    let [name, chain, authority] = parts;
    ui.heading(format!("Revoke {name}?"));
    let text = format!(
        "This cannot be undone. Others notice it when you publish the new revocation list of \
         {authority}."
    );
    callout(ui, Tone::Warning, &text);
    labelled(ui, "Reason", |ui| {
        ComboBox::from_id_salt("certificate-reason")
            .selected_text(super::sentence(reason.label()))
            .width(field_width(ui))
            .show_ui(ui, |ui| {
                for choice in Reason::ALL {
                    ui.selectable_value(reason, choice, super::sentence(choice.label()));
                }
            })
            .response
    });
    days_field(ui, days);
    unlock.show(ui);
    let problem = read_days(days).err().or_else(|| unlock.problem());
    if let Some(problem) = &problem
        && ui.is_enabled()
    {
        description(ui, problem);
    }
    match (
        delete_buttons(ui, "Revoke", problem.is_none()),
        read_days(days),
    ) {
        ((true, _), _) => Action::Close,
        ((_, true), Ok(days)) => {
            let (chain, authority) = (chain.to_owned(), authority.to_owned());
            let (reason, passphrase) = (*reason, unlock.take());
            let done = format!("Revoked {name}. Export the new revocation list of {authority}.");
            places.run(ui, "Revoked a certificate", name.to_owned(), move |store| {
                let der = inspect::read_certificates(chain.as_bytes())?.swap_remove(0);
                let issuer = manage::open_to_revoke(store, &authority, passphrase.as_ref())?;
                manage::revoke(store, &issuer, &der, reason, days)?;
                Ok(done)
            })
        }
        _ => Action::None,
    }
}

fn new_list(
    ui: &mut Ui,
    authority: &str,
    days: &mut String,
    unlock: &mut Unlock,
    places: &Places,
) -> Action {
    ui.heading("New revocation list");
    ui.label(format!(
        "{authority} signs a list of everything it revoked. Publish a new one before the old one \
         is out of date."
    ));
    days_field(ui, days);
    unlock.show(ui);
    let problem = read_days(days).err().or_else(|| unlock.problem());
    if let Some(problem) = &problem
        && ui.is_enabled()
    {
        description(ui, problem);
    }
    match (buttons(ui, "Sign list", problem.is_none()), read_days(days)) {
        ((true, _), _) => Action::Close,
        ((_, true), Ok(days)) => {
            let (name, passphrase) = (authority.to_owned(), unlock.take());
            let done = format!("Signed a new list. Export it from {authority}.");
            let subject = name.clone();
            places.run(ui, "Signed a revocation list", subject, move |store| {
                let issuer = manage::open_to_revoke(store, &name, passphrase.as_ref())?;
                manage::renew_list(store, &issuer, days)?;
                Ok(done)
            })
        }
        _ => Action::None,
    }
}

fn show_export_choice(
    ui: &mut Ui,
    name: &str,
    choices: &[Content],
    content: &mut Content,
    encrypted: bool,
) {
    ui.heading(format!("Export {name}"));
    for choice in choices {
        ui.radio_value(content, *choice, choice.label());
    }
    if *content == Content::Key {
        let warning = if encrypted {
            "Keep this file to yourself. It has the same password as the key here."
        } else {
            "Keep this file to yourself. Anyone who gets it can use the key."
        };
        callout(ui, Tone::Warning, warning);
    }
}

fn export(
    ui: &mut Ui,
    name: &str,
    content: Content,
    path: &mut parts::FileField,
    shared: &mut Shared,
    places: &Places,
) -> Action {
    let is_text = !matches!(content, Content::Key | Content::Binary);
    if is_text && ui.button("Copy").clicked() {
        let text = content.read(&places.store, name);
        match text.map(|text| String::from_utf8_lossy(&text).into_owned()) {
            Ok(text) => {
                ui.ctx().copy_text(text);
                shared.notices.success("Copied.");
            }
            Err(error) => shared.notices.error(format!("{error:#}")),
        }
    }
    let browse = parts::Browse::NewFile;
    path.show_for(ui, "File", "/path/to/file.pem", browse, shared);
    match buttons(ui, "Save", !path.is_empty()) {
        (true, _) => Action::Close,
        (_, true) => {
            let (name, path) = (name.to_owned(), path.path());
            let (action, access) = if content == Content::Key {
                ("Exported a private key", Access::Private)
            } else {
                ("Exported a certificate", Access::Default)
            };
            places.run(ui, action, name.clone(), move |store| {
                let data = content.read(store, &name)?;
                write_file(&path, false, access, |output| Ok(output.write_all(&data)?))?;
                Ok(format!("Saved {}.", path.display()))
            })
        }
        _ => Action::None,
    }
}

fn delete(
    ui: &mut Ui,
    name: &str,
    kind: Kind,
    has_key: bool,
    typed: &mut String,
    places: &Places,
) -> Action {
    ui.heading(format!("Delete {name}?"));
    callout(ui, Tone::Warning, deletion(kind, has_key));
    let confirmed = !has_key || {
        text_field(ui, "Type the name to confirm", typed, "");
        typed.trim() == name
    };
    match delete_buttons(ui, "Delete permanently", confirmed) {
        (true, _) => Action::Close,
        (_, true) => {
            let name = name.to_owned();
            places.run(ui, "Deleted a certificate", name.clone(), move |store| {
                store.delete(&name)?;
                Ok(format!("Deleted {name}."))
            })
        }
        _ => Action::None,
    }
}
