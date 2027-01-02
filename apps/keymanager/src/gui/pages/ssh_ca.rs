//! SSH certificates: authorities, issuing, revoking and inspecting.

use super::parts::{Input, Source, Subject, danger_button, output_box};
use super::{Page, Shared};
use crate::activity::record;
use crate::cli::ssh_ca::{
    Order, describe_damaged, details, end, find_key, look_up, setup_steps, state, usual_id,
    validity, withdraw,
};
use crate::gui::browser::{Badge, Browser, Entry, Group, Place, card_actions, view_switch};
use crate::gui::commands::{Intent, Request as Started};
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::facts::{facts, facts_in_columns};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    NewPassphrase, SecretInput, algorithm_badges, algorithm_label, algorithm_warning, buttons,
    callout, card, columns, delete_buttons, description, field_width, form_dialog, item_title,
    labelled, loaded, page_header, primary_button, search_field, section_gap, strength_badge,
    symbol_button, text_field, working,
};
use crate::gui::worker::Task;
use crate::health::ends_soon;
use crate::messages::printable;
use crate::new_keys::{self, Choice};
use crate::ssh_keys;
use egui::{ComboBox, RichText, ScrollArea, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::SshAlgorithm;
use km_platform::paths::Paths;
use km_ssh::authority::{
    Authorities, Authority, Certificate, EXTENSIONS, HOST_LIFETIME, Issued, IssuedList, Kind,
    Request, USER_LIFETIME, parse_lifetime,
};
use km_ssh::store::{KeyStore, check_name};
use secrecy::SecretString;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// An authority with everything that belongs to it.
struct Loaded {
    authority: Authority,
    /// Or why they cannot be read, which does not affect the other authorities.
    issued: Result<IssuedList, String>,
}

struct State {
    authorities: Vec<Loaded>,
    /// Names of the user's own SSH keys.
    keys: Vec<String>,
}

impl Loaded {
    /// The certificates that can be read.
    fn certificates(&self) -> &[Issued] {
        match &self.issued {
            Ok(issued) => &issued.certificates,
            Err(_) => &[],
        }
    }
}

fn load(paths: &Paths) -> anyhow::Result<State> {
    let store = Authorities::new(paths.ssh_authorities());
    let authorities = store.list()?.into_iter().map(|authority| Loaded {
        issued: store.issued(&authority.name).map_err(|e| e.to_string()),
        authority,
    });
    let keys = KeyStore::new(paths.ssh()).list()?;
    Ok(State {
        authorities: authorities.collect(),
        keys: keys.into_iter().map(|key| key.name).collect(),
    })
}

/// Wish for a certificate, as the user types it.
struct IssueForm {
    authority: Authority,
    kind: Kind,
    /// One of the user's own keys, or none for the text below.
    own_key: Option<String>,
    public_key: String,
    names: String,
    lifetime: String,
    description: String,
    /// One for each of [`EXTENSIONS`].
    extensions: [bool; EXTENSIONS.len()],
    command: String,
    networks: String,
    replace: bool,
    passphrase: SecretInput,
}

/// A certificate that can be issued, except for what must be read from files.
struct Wish {
    own_key: Option<String>,
    /// The key that was pasted, if none of the user's own was chosen.
    public_key: String,
    description: Option<String>,
    request: Request,
    replace: bool,
}

impl Wish {
    /// Returns a message for the user.
    fn issue(
        self,
        paths: &Paths,
        authority: &str,
        passphrase: Option<&SecretString>,
    ) -> anyhow::Result<String> {
        let (public_key, file) = match &self.own_key {
            Some(key) => {
                let (public_key, file) = find_key(paths, Path::new(key))?;
                (public_key, Some(file))
            }
            None => (self.public_key, None),
        };
        let mut order = Order::new(public_key, self.description.as_deref(), self.request)?;
        let message = match file {
            Some(file) => {
                let message = format!("Saved the certificate as {}.", file.display());
                order = order.save_as(file, self.replace, "choose to replace it")?;
                message
            }
            None => "Issued the certificate. Copy it from the list.".to_owned(),
        };
        order.issue(paths, authority, passphrase)?;
        Ok(message)
    }
}

/// Makes a sentence of an error message, which starts with a small letter.
fn sentence(text: &str) -> String {
    let mut letters = text.chars();
    let first = letters.next().map(char::to_uppercase);
    let text: String = first.into_iter().flatten().chain(letters).collect();
    format!("{}.", text.trim_end_matches('.'))
}

/// Splits a list at commas and spaces.
fn words(text: &str) -> Vec<String> {
    text.split([',', ' '])
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

impl IssueForm {
    fn new(authority: Authority, kind: Kind, keys: &[String]) -> Self {
        Self {
            authority,
            kind,
            own_key: keys.first().filter(|_| kind == Kind::User).cloned(),
            public_key: String::new(),
            names: String::new(),
            lifetime: match kind {
                Kind::User => USER_LIFETIME,
                Kind::Host => HOST_LIFETIME,
            }
            .to_owned(),
            description: String::new(),
            extensions: EXTENSIONS.map(|(name, _)| kind == Kind::User && name == "permit-pty"),
            command: String::new(),
            networks: String::new(),
            replace: false,
            passphrase: SecretInput::default(),
        }
    }

    /// The wish, or what is missing.
    fn wish(&self) -> Result<Wish, String> {
        if self.own_key.is_none() && self.public_key.trim().is_empty() {
            return Err("Choose a key, or paste a public key.".to_owned());
        }
        let lifetime = parse_lifetime(&self.lifetime).map_err(|e| e.to_string())?;
        let (valid_after, valid_before) = validity(lifetime);
        let principals = words(&self.names);
        let command = self.command.trim();
        let chosen = EXTENSIONS.iter().zip(self.extensions);
        let description = match self.description.trim() {
            "" => None,
            text => Some(text.to_owned()),
        };
        // The text may be left from before one of the user's own keys was chosen.
        let public_key = match self.own_key {
            Some(_) => "",
            None => &self.public_key,
        };
        let request = Request {
            kind: self.kind,
            // For the check below. One of the user's own keys is read later.
            key_id: description
                .clone()
                .unwrap_or_else(|| usual_id(public_key, &principals)),
            principals,
            valid_after,
            valid_before,
            force_command: (!command.is_empty()).then(|| command.to_owned()),
            source_addresses: words(&self.networks),
            extensions: chosen
                .filter(|(_, chosen)| *chosen)
                .map(|((name, _), _)| (*name).to_owned())
                .collect(),
        };
        request.check().map_err(|e| e.to_string())?;
        let locked = self.authority.key.private.is_encrypted();
        if locked && self.passphrase.is_empty() {
            return Err("Enter the password of the authority.".to_owned());
        }
        Ok(Wish {
            own_key: self.own_key.clone(),
            public_key: public_key.to_owned(),
            description,
            request,
            replace: self.replace,
        })
    }
}

enum Dialog {
    Create {
        name: String,
        algorithm: SshAlgorithm,
        suggested: Choice<SshAlgorithm>,
        passphrase: NewPassphrase,
    },
    Issue(Box<IssueForm>),
    Passphrase {
        authority: Box<Authority>,
        old: SecretInput,
        new: NewPassphrase,
    },
    Revoke {
        authority: String,
        certificate: Box<Certificate>,
        /// Every certificate for the same key, also those that we do not know.
        whole_key: bool,
    },
}

impl Dialog {
    fn create(shared: &Shared) -> Self {
        let suggested = new_keys::ssh_authority(&shared.settings.defaults);
        Self::Create {
            name: String::new(),
            algorithm: suggested.algorithm,
            suggested,
            passphrase: NewPassphrase::default(),
        }
    }
}

/// A certificate with what our records say about it.
struct Inspected {
    certificate: Certificate,
    authority: Option<String>,
    revoked: bool,
}

#[derive(Default)]
pub struct SshCa {
    state: Option<Task<Result<State, String>>>,
    /// The revocation list of each authority whose section was opened. Making
    /// one runs `ssh-keygen`.
    lists: BTreeMap<String, Task<Result<PathBuf, String>>>,
    search: String,
    browser: Browser,
    dialogs: Dialogs<Dialog>,
    /// The hosts to trust, for the lines that users need.
    hosts: String,
    /// Whether the dialog to inspect a certificate is there.
    is_inspecting: bool,
    input: Input,
    inspection: Option<(Subject, Task<Result<Inspected, String>>)>,
    /// Public key to issue a certificate for, once it and the authorities are loaded, or
    /// why it cannot be read. Empty if none was chosen.
    request: Option<Task<Result<String, String>>>,
}

fn read_public_key(file: &Path) -> Result<String, String> {
    std::fs::read_to_string(file)
        .map(|text| text.trim().to_owned())
        .map_err(|error| format!("Cannot read {}: {error}", file.display()))
}

fn inspect(paths: &Paths, source: &Source) -> anyhow::Result<Inspected> {
    let certificate = match source {
        Source::Text(text) => Certificate::parse(text)?,
        Source::File(file) => Certificate::parse(&std::fs::read_to_string(file)?)?,
    };
    let (authority, revoked) = look_up(paths, &certificate)?;
    Ok(Inspected {
        certificate,
        authority,
        revoked,
    })
}

impl SshCa {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.state = None;
        self.lists.clear();
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if self.dialogs.collect(&mut shared.notices) {
            self.refresh();
            // What was inspected may be revoked now.
            self.inspection = None;
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "SSH certificates",
            "Servers trust one authority instead of a list of keys.",
        );
        if let Some(request) = shared.take_request(Page::SshCa) {
            self.start(ui, request, shared);
        }
        self.toolbar(ui, shared);
        self.authorities(ui, shared);
        self.inspect_dialog(ui, shared);
        self.dialog(ui, shared);
    }

    fn toolbar(&mut self, ui: &mut Ui, shared: &mut Shared) {
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, format!("{}  New authority", icon::PLUS), true) {
                self.dialogs.open(Dialog::create(shared));
            }
            let mut button = |symbol, label| ui.button(format!("{symbol}  {label}")).clicked();
            if button(icon::MAGNIFYING_GLASS, "Inspect") {
                self.is_inspecting = true;
                // The file may have changed since then.
                self.inspection = None;
            }
            if button(icon::ARROWS_CLOCKWISE, "Refresh") {
                self.refresh();
            }
            search_field(ui, &mut self.search);
            view_switch(ui, &mut shared.settings.lists.view);
            if self.dialogs.is_working() {
                working(ui, "Working");
            }
        });
    }

    /// Does what was started elsewhere, or by dropping a file on the window.
    fn start(&mut self, ui: &Ui, request: Started, shared: &Shared) {
        match request.intent {
            Intent::NewSshAuthority => self.dialogs.open(Dialog::create(shared)),
            Intent::IssueSshCertificate => {
                self.request = Some(request.file.map_or_else(
                    || Task::Done(Ok(String::new())),
                    |file| Task::spawn(ui.ctx(), move || read_public_key(&file)),
                ));
            }
            _ => {
                if let Some(path) = &request.file {
                    self.input.choose(path);
                }
                // The file may have changed since it was inspected last.
                self.inspection = None;
                self.is_inspecting = true;
            }
        }
    }

    /// Asks for a certificate from the chosen authority, or else the first one.
    fn issue(&mut self, public_key: Result<String, String>, state: &State, shared: &mut Shared) {
        let mut all = state.authorities.iter().map(|loaded| &loaded.authority);
        let chosen = all
            .clone()
            .find(|a| self.browser.selected == Some(authority_id(&a.name)));
        let Some(authority) = chosen.or_else(|| all.next()) else {
            shared.notices.error("Create an authority first.");
            self.dialogs.open(Dialog::create(shared));
            return;
        };
        let mut form = IssueForm::new(authority.clone(), Kind::User, &state.keys);
        match public_key {
            Ok(text) if text.is_empty() => {}
            Ok(text) => {
                form.public_key = text;
                form.own_key = None;
            }
            Err(error) => shared.notices.error(error),
        }
        self.dialogs.open(Dialog::Issue(Box::new(form)));
    }

    fn authorities(&mut self, ui: &mut Ui, shared: &mut Shared) {
        // Taken out, so that the buttons can change the rest.
        let mut task = self.state.take().unwrap_or_else(|| {
            let paths = shared.paths.clone();
            Task::spawn(ui.ctx(), move || {
                load(&paths).map_err(|error| format!("{error:#}"))
            })
        });
        if let Some(state) = loaded(ui, &mut task, "The authorities could not be read.") {
            self.answer_request(state, shared);
            self.list(ui, state, shared);
        }
        self.state = Some(task);
    }

    /// Opens the form for a certificate if somebody asked for it, once the key is read.
    fn answer_request(&mut self, state: &State, shared: &mut Shared) {
        if let Some(request) = &mut self.request {
            request.poll();
        }
        match self
            .request
            .take_if(|request| !matches!(request, Task::Running(_)))
        {
            Some(Task::Done(public_key)) => self.issue(public_key, state, shared),
            Some(_) => {
                let text = "The public key could not be read.".to_owned();
                self.issue(Err(text), state, shared);
            }
            None => {}
        }
    }

    fn list(&mut self, ui: &mut Ui, state: &State, shared: &mut Shared) {
        if state.authorities.is_empty() {
            card(ui, "No authority yet", |ui| {
                ui.label(
                    "Create one, tell your servers to trust it, and issue certificates that are \
                     valid for a day or a week.",
                );
            });
            return;
        }
        let groups = groups(state, &self.search.to_lowercase());
        if groups.iter().all(|group| group.entries.is_empty()) {
            description(ui, "No authority and no certificate matches the search.");
            return;
        }
        let view = shared.settings.lists.view;
        let mut browser = std::mem::take(&mut self.browser);
        browser.show(ui, view, &groups, |ui, id, place| {
            for loaded in &state.authorities {
                let name = &loaded.authority.name;
                if id == authority_id(name) {
                    match place {
                        Place::Card => {
                            if let Some(text) = count(loaded) {
                                description(ui, text);
                            }
                            self.actions(ui, &loaded.authority, &state.keys);
                        }
                        Place::Row => self.row(ui, loaded, &state.keys, shared),
                        Place::Details => self.details(ui, loaded, &state.keys, shared),
                    }
                    return;
                }
                let mut issued = loaded.certificates().iter();
                let prefix = issued_prefix(name);
                let Some(text) = id.strip_prefix(&prefix) else {
                    continue;
                };
                if let Some(issued) = issued.find(|issued| issued.certificate.text == text) {
                    match place {
                        Place::Card => {
                            card_actions(ui, |ui| {
                                copy_button(ui, &issued.certificate, shared);
                                self.revoke_button(ui, name, issued);
                            });
                        }
                        Place::Row => {
                            facts_in_columns(ui, details(&issued.certificate, Some(name)));
                            if let Some(problem) = problem(&issued.certificate, issued.revoked) {
                                callout(ui, problem.tone, &problem.explanation);
                            }
                            card_actions(ui, |ui| {
                                copy_button(ui, &issued.certificate, shared);
                                self.revoke_button(ui, name, issued);
                            });
                        }
                        Place::Details => self.issued(ui, name, issued, shared),
                    }
                    return;
                }
            }
        });
        self.browser = browser;
    }

    /// Everything about an authority that its title and badges do not tell.
    fn row(&mut self, ui: &mut Ui, loaded: &Loaded, keys: &[String], shared: &mut Shared) {
        let key = &loaded.authority.key;
        let certificates = count(loaded).unwrap_or_else(|| "None yet".to_owned());
        let lines = [
            ("Fingerprint", RichText::new(&key.fingerprint).monospace()),
            ("Certificates", RichText::new(certificates)),
        ];
        facts(ui, lines);
        records_problem(ui, loaded);
        self.actions(ui, &loaded.authority, keys);
        self.setup_section(ui, &loaded.authority, shared);
    }

    fn setup_section(&mut self, ui: &mut Ui, authority: &Authority, shared: &mut Shared) {
        egui::CollapsingHeader::new("Set up servers and users")
            .id_salt(("ssh-ca-setup", &authority.name))
            .show(ui, |ui| self.setup(ui, authority, shared));
    }

    fn details(&mut self, ui: &mut Ui, loaded: &Loaded, keys: &[String], shared: &mut Shared) {
        let authority = &loaded.authority;
        ui.horizontal_wrapped(|ui| {
            if let Some(strength) = authority.key.strength {
                strength_badge(ui, strength);
            }
            ui.label(&authority.key.algorithm);
        });
        ui.add(egui::Label::new(RichText::new(&authority.key.fingerprint).monospace()).wrap());
        if !authority.key.private.is_encrypted() {
            let text = "The key has no password. Anyone who copies the file can issue \
                        certificates.";
            callout(ui, Tone::Warning, text);
        }
        self.actions(ui, authority, keys);
        section_gap(ui);
        item_title(ui, "Issued certificates");
        records_problem(ui, loaded);
        if let Some(text) = count(loaded) {
            ui.label(text);
        } else if matches!(&loaded.issued, Ok(issued) if issued.damaged.is_empty()) {
            ui.label("None yet.");
        }
        section_gap(ui);
        self.setup_section(ui, authority, shared);
    }

    fn actions(&mut self, ui: &mut Ui, authority: &Authority, keys: &[String]) {
        card_actions(ui, |ui| {
            let kinds = [
                (Kind::User, icon::USER, "Certificate for a person"),
                (Kind::Host, icon::DESKTOP_TOWER, "Certificate for a server"),
            ];
            for (kind, symbol, text) in kinds {
                if ui.button(format!("{symbol}  {text}")).clicked() {
                    let form = IssueForm::new(authority.clone(), kind, keys);
                    self.dialogs.open(Dialog::Issue(Box::new(form)));
                }
            }
            let button = symbol_button(ui, true, icon::PASSWORD, "Change password");
            if button.clicked() {
                self.dialogs.open(Dialog::Passphrase {
                    authority: Box::new(authority.clone()),
                    old: SecretInput::default(),
                    new: NewPassphrase::default(),
                });
            }
        });
    }

    fn revoke_button(&mut self, ui: &mut Ui, authority: &str, issued: &Issued) {
        if is_useful(&issued.certificate, issued.revoked)
            && danger_button(ui, format!("{}  Revoke", icon::PROHIBIT)).clicked()
        {
            self.dialogs
                .open(revocation(authority, &issued.certificate));
        }
    }

    /// The details of a certificate that one of the authorities issued.
    fn issued(&mut self, ui: &mut Ui, authority: &str, issued: &Issued, shared: &mut Shared) {
        let certificate = &issued.certificate;
        ui.horizontal_wrapped(|ui| {
            if let Some(strength) = certificate.strength {
                strength_badge(ui, strength);
            }
            ui.label(&certificate.algorithm);
        });
        if let Some(problem) = problem(certificate, issued.revoked) {
            callout(ui, problem.tone, &problem.explanation);
        }
        copy_button(ui, certificate, shared);
        section_gap(ui);
        show_details(ui, certificate, Some(authority));
        if is_useful(certificate, issued.revoked) {
            section_gap(ui);
            ui.separator();
            self.revoke_button(ui, authority, issued);
        }
    }

    /// Where the revocation list is, which is made the first time this is shown.
    fn revocation_list(&mut self, ui: &mut Ui, authority: &str, shared: &Shared) {
        let task = self.lists.entry(authority.to_owned()).or_insert_with(|| {
            let (paths, name) = (shared.paths.clone(), authority.to_owned());
            // It may write the file.
            Task::action(ui.ctx(), move || {
                Authorities::new(paths.ssh_authorities())
                    .revocation_list(&name)
                    .map_err(|error| error.to_string())
            })
        });
        task.poll();
        match task {
            Task::Running(_) => {
                working(ui, "Making the list");
            }
            Task::Failed => {
                callout(ui, Tone::Error, "The revocation list could not be made.");
            }
            Task::Done(Err(error)) => {
                callout(ui, Tone::Error, &printable(error));
            }
            Task::Done(Ok(path)) => path_label(ui, path),
        }
    }

    fn setup(&mut self, ui: &mut Ui, authority: &Authority, shared: &mut Shared) {
        item_title(ui, "Public key");
        path_label(ui, &authority.key.path.with_extension("pub"));
        item_title(ui, "Revocation list");
        self.revocation_list(ui, &authority.name, shared);
        description(
            ui,
            "Copy the revocation list again whenever you revoke a certificate.",
        );
        section_gap(ui);
        text_field(
            ui,
            "Hosts to trust with this authority",
            &mut self.hosts,
            "*.example.org",
        );
        let hosts = match self.hosts.trim() {
            "" => "*.example.org",
            hosts => hosts,
        };
        for (title, lines) in setup_steps(authority, hosts) {
            output_box(ui, &title, &lines, shared);
        }
    }

    fn inspect_dialog(&mut self, ui: &Ui, shared: &Shared) {
        if !self.is_inspecting {
            return;
        }
        let width = (ui.ctx().content_rect().width() - 60.0).min(620.0);
        let (dismissed, is_closed) = form_dialog(ui.ctx(), "inspect-ssh-dialog", width, |ui| {
            ui.heading("Inspect certificate");
            self.inspect(ui, shared);
            ui.add_space(8.0);
            ui.button("Close").clicked()
        });
        self.is_inspecting = !(dismissed || is_closed);
    }

    fn inspect(&mut self, ui: &mut Ui, shared: &Shared) {
        self.input.show(ui, "Certificate", shared);
        if self.input.is_empty() {
            self.inspection = None;
            return;
        }
        let subject = self.input.subject();
        if self
            .inspection
            .as_ref()
            .is_none_or(|(old, _)| *old != subject)
        {
            let (paths, source) = (shared.paths.clone(), self.input.source());
            let task = Task::spawn(ui.ctx(), move || {
                inspect(&paths, &source).map_err(|error| format!("{error:#}"))
            });
            self.inspection = Some((subject, task));
        }
        let Some((_, task)) = &mut self.inspection else {
            return;
        };
        task.poll();
        match task {
            Task::Running(_) => {
                working(ui, "Reading the certificate");
            }
            Task::Failed => {
                callout(ui, Tone::Error, "The certificate could not be read.");
            }
            Task::Done(Err(error)) => {
                callout(ui, Tone::Warning, &printable(error));
            }
            Task::Done(Ok(found)) => {
                show_certificate(ui, found);
                if let Some(authority) = &found.authority
                    && is_useful(&found.certificate, found.revoked)
                    && ui.button(format!("{}  Revoke", icon::PROHIBIT)).clicked()
                {
                    self.dialogs.open(revocation(authority, &found.certificate));
                }
            }
        }
    }

    fn dialog(&mut self, ui: &Ui, shared: &Shared) {
        let paths = &shared.paths;
        let keys = match &self.state {
            Some(Task::Done(Ok(state))) => &state.keys[..],
            _ => &[],
        };
        self.dialogs.show(
            ui.ctx(),
            "ssh-ca-dialog",
            460.0,
            |ui, dialog| match dialog {
                Dialog::Create {
                    name,
                    algorithm,
                    suggested,
                    passphrase,
                } => create(ui, name, (algorithm, suggested), passphrase, paths),
                Dialog::Issue(form) => issue(ui, form, keys, paths),
                Dialog::Passphrase {
                    authority,
                    old,
                    new,
                } => change_passphrase(ui, authority, old, new, paths),
                Dialog::Revoke {
                    authority,
                    certificate,
                    whole_key,
                } => revoke(ui, authority, certificate, whole_key, paths),
            },
        );
    }
}

fn path_label(ui: &mut Ui, path: &Path) {
    let text = RichText::new(path.display().to_string()).monospace();
    ui.add(egui::Label::new(text).wrap());
}

fn show_certificate(ui: &mut Ui, found: &Inspected) {
    let state = state(&found.certificate, found.revoked);
    let (tone, text) = match (state, &found.authority) {
        ("valid", Some(_)) => (
            Tone::Good,
            "Valid, and issued by one of your authorities.".to_owned(),
        ),
        ("valid", None) => (
            Tone::Warning,
            "In order, but none of your authorities issued it.".to_owned(),
        ),
        ("forged", _) => (Tone::Error, WRONG_SIGNATURE.to_owned()),
        (state, _) => (Tone::Error, format!("This certificate is {state}.")),
    };
    callout(ui, tone, &text);
    show_details(ui, &found.certificate, found.authority.as_deref());
}

const WRONG_SIGNATURE: &str = "WRONG signature. The certificate was changed.";

fn show_details(ui: &mut Ui, certificate: &Certificate, authority: Option<&str>) {
    facts(ui, details(certificate, authority));
}

fn copy_button(ui: &mut Ui, certificate: &Certificate, shared: &mut Shared) {
    if ui.button(format!("{}  Copy", icon::COPY)).clicked() {
        ui.ctx().copy_text(certificate.text.clone());
        shared.notices.success("Certificate copied.");
    }
}

/// Says if the records of what an authority issued cannot be read.
fn records_problem(ui: &mut Ui, loaded: &Loaded) {
    match &loaded.issued {
        Ok(issued) => {
            if let Some(problem) = describe_damaged(&issued.damaged) {
                callout(ui, Tone::Warning, &printable(&sentence(&problem)));
            }
        }
        Err(error) => callout(ui, Tone::Error, &printable(error)),
    }
}

/// How many certificates an authority issued, if there are any.
fn count(loaded: &Loaded) -> Option<String> {
    let all = loaded.certificates();
    let is_valid = |issued: &&Issued| state(&issued.certificate, issued.revoked) == "valid";
    let valid = all.iter().filter(is_valid).count();
    (!all.is_empty()).then(|| format!("{} issued, {valid} valid", all.len()))
}

fn revocation(authority: &str, certificate: &Certificate) -> Dialog {
    Dialog::Revoke {
        authority: authority.to_owned(),
        certificate: Box::new(certificate.clone()),
        whole_key: false,
    }
}

/// Whether anyone accepts the certificate, now or later.
fn is_useful(certificate: &Certificate, revoked: bool) -> bool {
    matches!(state(certificate, revoked), "valid" | "not valid yet")
}

fn authority_id(name: &str) -> String {
    format!("authority {name}")
}

/// Numbers can repeat, so the certificate itself tells it apart.
fn issued_id(authority: &str, issued: &Issued) -> String {
    format!("{}{}", issued_prefix(authority), issued.certificate.text)
}

fn issued_prefix(authority: &str) -> String {
    format!("issued by {authority}: ")
}

/// The authorities that match a search, and what each one issued.
fn groups(state: &State, search: &str) -> Vec<Group> {
    let matches = |text: &str| text.to_lowercase().contains(search);
    let authorities = state.authorities.iter().filter(|loaded| {
        let key = &loaded.authority.key;
        matches(&format!("{} {}", loaded.authority.name, key.fingerprint))
    });
    let mut groups = vec![Group {
        title: "Authorities".to_owned(),
        entries: authorities.map(authority_entry).collect(),
    }];
    groups.extend(state.authorities.iter().map(|loaded| {
        let name = &loaded.authority.name;
        let issued = loaded.certificates().iter().filter(|issued| {
            let certificate = &issued.certificate;
            matches(&format!(
                "{} {} {} {}",
                certificate.principals.join(" "),
                certificate.key_id,
                certificate.serial,
                certificate.fingerprint
            ))
        });
        Group {
            title: format!("Issued by {name}"),
            entries: issued.map(|issued| issued_entry(name, issued)).collect(),
        }
    }));
    groups
}

fn authority_entry(loaded: &Loaded) -> Entry {
    let authority = &loaded.authority;
    let mut badges: Vec<_> = authority
        .key
        .strength
        .map(Badge::from)
        .into_iter()
        .collect();
    if !authority.key.private.is_encrypted() {
        let why = "Anyone who copies the file can issue certificates";
        badges.push(Badge::new(Tone::Warning, "No password", why));
    }
    let damaged = match &loaded.issued {
        Ok(issued) => describe_damaged(&issued.damaged),
        Err(error) => Some(error.clone()),
    };
    badges.extend(damaged.map(|why| {
        let why = printable(&sentence(&why));
        Badge::new(Tone::Error, "Damaged records", why)
    }));
    Entry {
        id: authority_id(&authority.name),
        title: authority.name.clone(),
        subtitle: authority.key.algorithm.clone(),
        badges,
    }
}

fn issued_entry(authority: &str, issued: &Issued) -> Entry {
    let certificate = &issued.certificate;
    let kind = match certificate.kind {
        Kind::User => "Person",
        Kind::Host => "Server",
    };
    let end = match certificate.valid_before {
        u64::MAX => "never ends".to_owned(),
        _ => format!("until {}", end(certificate)),
    };
    let mut badges: Vec<_> = problem(certificate, issued.revoked).into_iter().collect();
    badges.extend(certificate.strength.map(Badge::from));
    let title = if certificate.principals.is_empty() {
        "ALL names".to_owned()
    } else {
        printable(&certificate.principals.join(", "))
    };
    Entry {
        id: issued_id(authority, issued),
        title,
        subtitle: format!("{kind} · {end}"),
        badges,
    }
}

/// Why nobody accepts a certificate, or that this will be so soon.
fn problem(certificate: &Certificate, revoked: bool) -> Option<Badge> {
    let (tone, text) = match state(certificate, revoked) {
        "valid" => {
            let now = km_pgp::info::now();
            let is_ending = ends_soon(certificate.valid_after, certificate.valid_before, now);
            return is_ending.then(|| {
                let why = format!("Expires soon, at {}.", end(certificate));
                Badge::new(Tone::Warning, "Expires soon", why)
            });
        }
        "forged" => return Some(Badge::new(Tone::Error, "Forged", WRONG_SIGNATURE)),
        // Most of them are made for a short time, so this is how they should end.
        text @ "expired" => (Tone::Neutral, text),
        text @ "not valid yet" => (Tone::Warning, text),
        text => (Tone::Error, text),
    };
    let short = sentence(text).trim_end_matches('.').to_owned();
    Some(Badge::new(
        tone,
        short,
        format!("This certificate is {text}."),
    ))
}

fn create(
    ui: &mut Ui,
    name: &mut String,
    (algorithm, suggested): (&mut SshAlgorithm, &Choice<SshAlgorithm>),
    passphrase: &mut NewPassphrase,
    paths: &Paths,
) -> Action {
    ui.heading("New authority");
    let text = "Whoever has its key can log in to every server that trusts it. Protect it well.";
    callout(ui, Tone::Warning, text);
    text_field(ui, "Name", name, "work");
    labelled(ui, "Algorithm", |ui| {
        ComboBox::from_id_salt("ssh-ca-algorithm")
            .selected_text(algorithm.label())
            .width(field_width(ui))
            .show_ui(ui, |ui| {
                for choice in SshAlgorithm::ALL {
                    let warning = new_keys::ssh_authority_warning(*choice);
                    let label = algorithm_label(choice.label(), warning);
                    ui.selectable_value(algorithm, *choice, label);
                }
            })
            .response
    });
    algorithm_badges(
        ui,
        algorithm.strength(),
        algorithm.family(),
        algorithm.brief(),
        algorithm.note(),
    );
    if algorithm.strength().is_quantum_safe() {
        description(ui, new_keys::POST_QUANTUM_AUTHORITY);
    } else if let Some(why) = suggested.why(algorithm) {
        description(ui, why);
    }
    algorithm_warning(ui, new_keys::ssh_authority_warning(*algorithm));
    passphrase.show(ui);
    let problem = if name.is_empty() {
        Some("Enter a name.".to_owned())
    } else {
        let wrong = check_name(name).err().map(|e| e.to_string());
        wrong.or_else(|| passphrase.problem().map(str::to_owned))
    };
    if let Some(problem) = &problem
        && ui.is_enabled()
    {
        description(ui, problem);
    }
    match buttons(ui, "Create authority", problem.is_none()) {
        (true, _) => Action::Close,
        (_, true) => {
            let (paths, name, algorithm) = (paths.clone(), name.clone(), *algorithm);
            let passphrase = passphrase.take();
            Action::Run(Task::action(ui.ctx(), move || {
                Authorities::new(paths.ssh_authorities())
                    .create(&name, algorithm, passphrase.as_ref())
                    .map_err(|e| e.to_string())?;
                record(&paths, "Created an SSH authority", &name);
                Ok(format!("Created the authority {name}."))
            }))
        }
        _ => Action::None,
    }
}

fn issue(ui: &mut Ui, form: &mut IssueForm, keys: &[String], paths: &Paths) -> Action {
    ui.heading(match form.kind {
        Kind::User => "Certificate for a person",
        Kind::Host => "Certificate for a server",
    });
    // Longer than a small window.
    let height = (ui.ctx().content_rect().height() - 220.0).max(200.0);
    ScrollArea::vertical()
        .auto_shrink([false, true])
        .max_height(height)
        .show(ui, |ui| issue_fields(ui, form, keys));
    let wish = form.wish();
    if let Err(problem) = &wish {
        description(ui, sentence(problem));
    }
    match (buttons(ui, "Issue certificate", wish.is_ok()), wish) {
        ((true, _), _) => Action::Close,
        ((_, true), Ok(wish)) => {
            let paths = paths.clone();
            let name = form.authority.name.clone();
            let locked = form.authority.key.private.is_encrypted();
            let passphrase = locked.then(|| form.passphrase.take());
            Action::Run(Task::action(ui.ctx(), move || {
                wish.issue(&paths, &name, passphrase.as_ref())
                    .map_err(|error| format!("{error:#}"))
            }))
        }
        _ => Action::None,
    }
}

fn issue_fields(ui: &mut Ui, form: &mut IssueForm, keys: &[String]) {
    let other = "Another public key";
    labelled(ui, "Key to certify", |ui| {
        ComboBox::from_id_salt("ssh-ca-key")
            .selected_text(form.own_key.as_deref().unwrap_or(other))
            .width(field_width(ui))
            .show_ui(ui, |ui| {
                for key in keys {
                    ui.selectable_value(&mut form.own_key, Some(key.clone()), key);
                }
                ui.selectable_value(&mut form.own_key, None, other);
            })
            .response
    });
    if form.own_key.is_some() {
        let text = "Replace the certificate that this key has already";
        ui.checkbox(&mut form.replace, text);
    } else {
        let label = match form.kind {
            Kind::User => "Public key",
            Kind::Host => "Public key, from /etc/ssh/ssh_host_…_key.pub on the server",
        };
        text_field(ui, label, &mut form.public_key, "ssh-… AAAA…");
    }
    let (label, hint) = match form.kind {
        Kind::User => ("Accounts on the servers", "alice, deploy"),
        Kind::Host => ("Names of the server", "web.example.org"),
    };
    text_field(ui, label, &mut form.names, hint);
    let hint = match form.kind {
        Kind::User => "Appears in the log of the server",
        Kind::Host => "Optional",
    };
    columns(ui, 2, 160.0, |ui, index| {
        if index == 0 {
            text_field(ui, "Valid for", &mut form.lifetime, "12h, 7d or 4w");
        } else {
            text_field(ui, "Description", &mut form.description, hint);
        }
    });
    if form.kind == Kind::User {
        section_gap(ui);
        item_title(ui, "Allow");
        for ((_, text), chosen) in EXTENSIONS.iter().zip(&mut form.extensions) {
            ui.checkbox(chosen, *text);
        }
        section_gap(ui);
        item_title(ui, "Limits");
        let hint = "Leave empty to allow any";
        text_field(ui, "Only this command", &mut form.command, hint);
        let hint = "192.0.2.0/24, 2001:db8::/32";
        text_field(ui, "Only from these networks", &mut form.networks, hint);
    }
    if form.authority.key.private.is_encrypted() {
        let label = format!("Password of the authority {}", form.authority.name);
        form.passphrase.show(ui, &label);
    }
}

fn change_passphrase(
    ui: &mut Ui,
    authority: &Authority,
    old: &mut SecretInput,
    new: &mut NewPassphrase,
    paths: &Paths,
) -> Action {
    ui.heading(format!("Change the password of {}", authority.name));
    let locked = authority.key.private.is_encrypted();
    if locked {
        old.show(ui, "Current password");
    }
    new.show(ui);
    let problem = if locked && old.is_empty() {
        Some("Enter the current password.")
    } else {
        new.problem()
    };
    if let Some(problem) = problem
        && ui.is_enabled()
    {
        description(ui, problem);
    }
    match buttons(ui, "Change password", problem.is_none()) {
        (true, _) => Action::Close,
        (_, true) => {
            let (paths, name) = (paths.clone(), authority.name.clone());
            let (old, new) = (locked.then(|| old.take()), new.take());
            Action::Run(Task::action(ui.ctx(), move || {
                let original = Authorities::new(paths.ssh_authorities())
                    .change_passphrase(&name, old.as_ref(), new.as_ref())
                    .map_err(|e| e.to_string())?;
                record(&paths, "Changed a password", &name);
                Ok(ssh_keys::changed_passphrase(&name, original.as_deref()))
            }))
        }
        _ => Action::None,
    }
}

fn revoke(
    ui: &mut Ui,
    authority: &str,
    certificate: &Certificate,
    whole_key: &mut bool,
    paths: &Paths,
) -> Action {
    ui.heading("Revoke this certificate?");
    let serial = certificate.serial;
    description(ui, format!("Number {serial} of {authority}"));
    let name = printable(&certificate.principals.join(", "));
    let who = match certificate.kind {
        Kind::User => "Servers refuse",
        Kind::Host => "People refuse",
    };
    let text = format!(
        "This cannot be undone. {who} the certificate for {name} once they have the new \
         revocation list."
    );
    callout(ui, Tone::Warning, &text);
    let text = "Also revoke all others for the same key, now and in future";
    ui.checkbox(whole_key, text);
    match delete_buttons(ui, "Revoke permanently", true) {
        (true, _) => Action::Close,
        (_, true) => {
            let (paths, authority) = (paths.clone(), authority.to_owned());
            let (certificate, whole_key) = (certificate.clone(), *whole_key);
            Action::Run(Task::action(ui.ctx(), move || {
                let what = if whole_key {
                    format!("all for the key of certificate {serial}")
                } else {
                    format!("certificate {serial}")
                };
                let list = withdraw(&paths, &authority, &what, |store| {
                    if whole_key {
                        store.revoke_key(&authority, &certificate.public_key)
                    } else {
                        store.revoke_certificate(&authority, &certificate.text)
                    }
                });
                let list = list.map_err(|error| sentence(&error.to_string()))?;
                Ok(format!(
                    "Revoked. Now copy {} to those who check the certificate.",
                    list.display()
                ))
            }))
        }
        _ => Action::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::testing::{open, wait};
    use egui::Role;
    use egui_kittest::kittest::{NodeT, Queryable};
    use km_core::settings::ListView;
    use std::collections::BTreeSet;

    fn world() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let authorities = Authorities::new(paths.ssh_authorities());
        for name in ["home", "work"] {
            authorities
                .create(name, SshAlgorithm::Ed25519, None)
                .unwrap();
        }
        (dir, paths)
    }

    #[test]
    fn certificate_for_an_own_key_names_that_key() {
        let (_dir, paths) = world();
        KeyStore::new(paths.ssh())
            .generate("id", SshAlgorithm::Ed25519, "alice@laptop", None)
            .unwrap();
        let store = Authorities::new(paths.ssh_authorities());
        let authority = store.get("work").unwrap();
        let mut form = IssueForm::new(authority, Kind::User, &["id".to_owned()]);
        form.names = "deploy".to_owned();
        // Pasted before the own key was chosen.
        form.public_key = "ssh-ed25519 AAAA somebody@else".to_owned();
        form.wish().unwrap().issue(&paths, "work", None).unwrap();
        let ids = || -> BTreeSet<String> {
            let issued = store.issued("work").unwrap().certificates.into_iter();
            issued.map(|issued| issued.certificate.key_id).collect()
        };
        assert_eq!(ids(), ["alice@laptop".to_owned()].into());

        // The certificate that is there is replaced only on demand.
        form.description = "for the build".to_owned();
        assert!(form.wish().unwrap().issue(&paths, "work", None).is_err());
        assert_eq!(ids().len(), 1);
        form.replace = true;
        form.wish().unwrap().issue(&paths, "work", None).unwrap();
        assert!(ids().contains("for the build"));
    }

    /// The certificate for these accounts, valid from and until these times.
    fn certify(paths: &Paths, account: &str, after: u64, before: u64) {
        let request = Request {
            kind: Kind::User,
            key_id: String::new(),
            principals: vec![account.to_owned()],
            valid_after: after,
            valid_before: before,
            force_command: None,
            source_addresses: Vec::new(),
            extensions: Vec::new(),
        };
        let (public_key, _) = find_key(paths, Path::new("id")).unwrap();
        let order = Order::new(public_key, None, request).unwrap();
        order.issue(paths, "work", None).unwrap();
    }

    #[test]
    fn certificates_are_listed_with_their_state_and_details() {
        let (_dir, paths) = world();
        KeyStore::new(paths.ssh())
            .generate("id", SshAlgorithm::Ed25519, "", None)
            .unwrap();
        let now = km_pgp::info::now();
        certify(&paths, "alice", now - 60, now + 86_400);
        certify(&paths, "bob", now - 7200, now - 3600);
        let mut harness = open(Page::SshCa, paths);
        wait(&mut harness, |h| {
            h.query_by_role_and_label(Role::Button, "alice").is_some()
        });
        for view in [ListView::List, ListView::Grid] {
            harness.state_mut().shared.settings.lists.view = view;
            harness.run_steps(3);
            let about = |name: &str| {
                let entry = harness.get_by_role_and_label(Role::Button, name);
                entry.accesskit_node().description().unwrap()
            };
            assert!(about("bob").contains("Expired"), "{}", about("bob"));
            assert!(!about("alice").contains("Expire"), "{}", about("alice"));
            assert!(about("work").contains("No password"));
        }
        let revoke = "  Revoke";
        harness.get_by_role_and_label(Role::Button, "bob").click();
        harness.run_steps(3);
        assert!(
            harness
                .query_by_label("This certificate is expired.")
                .is_some()
        );
        assert!(harness.query_by_label("Serial number").is_some());
        // Only on the card of the other one, which is still valid.
        let count = |h: &egui_kittest::Harness<'_, crate::gui::pages::Pages>| {
            h.query_all_by_label_contains(revoke).count()
        };
        assert_eq!(count(&harness), 1);
        harness.get_by_label("Close details").click();
        harness.run_steps(3);
        harness.get_by_role_and_label(Role::Button, "alice").click();
        harness.run_steps(3);
        assert_eq!(count(&harness), 2);
    }

    #[test]
    fn inspected_certificate_can_be_revoked() {
        if !km_testkit::have_tools(&["ssh-keygen"]) {
            return;
        }
        let (_dir, paths) = world();
        KeyStore::new(paths.ssh())
            .generate("id", SshAlgorithm::Ed25519, "", None)
            .unwrap();
        let now = km_pgp::info::now();
        certify(&paths, "alice", now - 60, now + 86_400);
        let store = Authorities::new(paths.ssh_authorities());
        let issued = move || store.issued("work").unwrap().certificates.remove(0);
        let file = paths.ssh().join("copy-cert.pub");
        std::fs::write(&file, issued().certificate.text).unwrap();
        let mut harness = open(Page::SshCa, paths);
        let shared = &mut harness.state_mut().shared;
        shared.start(Intent::InspectSshCertificate, Some(file));
        let shows = |h: &egui_kittest::Harness<'_, crate::gui::pages::Pages>, text: &str| {
            h.query_all_by_label_contains(text).next().is_some()
        };
        wait(&mut harness, |h| {
            shows(h, "Valid, and issued by one of your authorities.")
        });
        let buttons = harness.get_all_by_label_contains("  Revoke");
        buttons.last().unwrap().click();
        harness.run_steps(3);
        assert!(shows(&harness, "Revoke this certificate?"));
        harness.get_by_label("Revoke permanently").click();
        // It is checked again and not shown as valid any more.
        wait(&mut harness, |h| shows(h, "This certificate is revoked."));
        assert!(issued().revoked);
    }

    #[test]
    fn form_says_what_is_missing_for_a_new_passphrase() {
        let (_dir, paths) = world();
        let mut harness = open(Page::SshCa, paths);
        wait(&mut harness, |h| {
            h.query_all_by_label_contains("Change password")
                .next()
                .is_some()
        });
        let buttons = harness.get_all_by_label_contains("Change password");
        buttons.last().unwrap().click();
        harness.run_steps(3);
        let missing = "Enter a password, or choose to store the key without one.";
        assert!(harness.query_by_label(missing).is_some());
    }

    #[test]
    fn damaged_authority_does_not_hide_the_others() {
        let (_dir, paths) = world();
        let record = paths.ssh_authorities().join("home/revoked/key-1.pub");
        std::fs::create_dir_all(record.parent().unwrap()).unwrap();
        std::fs::write(&record, "damaged").unwrap();
        let state = load(&paths).unwrap();
        let works: Vec<_> = state
            .authorities
            .iter()
            .map(|loaded| (&*loaded.authority.name, loaded.issued.is_ok()))
            .collect();
        assert_eq!(works, [("home", false), ("work", true)]);
    }
}
