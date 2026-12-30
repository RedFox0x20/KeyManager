//! SSH certificates: authorities, issuing, revoking and inspecting.

use super::parts::{Input, Source, Subject, output_box};
use super::{Page, Shared, finish_work};
use crate::activity::record;
use crate::cli::ssh_ca::{
    Order, describe_damaged, details, end, find_key, look_up, setup_steps, state, usual_id,
    validity, withdraw,
};
use crate::gui::commands::{Intent, Request as Started};
use crate::gui::theme;
use crate::gui::widgets::{
    Action, NewPassphrase, SecretInput, buttons, card, dialog as dialog_window, item_title,
    page_header, primary_button, scroll_to_card, strength_badge, text_field,
};
use crate::gui::worker::{Task, Work};
use crate::messages::printable;
use crate::new_keys;
use crate::ssh_keys;
use egui::{ComboBox, Grid, RichText, ScrollArea, Ui};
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
#[derive(Clone)]
struct Loaded {
    authority: Authority,
    /// Or why they cannot be read, which does not affect the other authorities.
    issued: Result<IssuedList, String>,
}

#[derive(Clone)]
struct State {
    authorities: Vec<Loaded>,
    /// Names of the user's own SSH keys.
    keys: Vec<String>,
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
            return Err("Enter the passphrase of the authority.".to_owned());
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
        Self::Create {
            name: String::new(),
            algorithm: new_keys::ssh(&shared.settings.defaults).algorithm,
            passphrase: NewPassphrase::default(),
        }
    }
}

const INSPECT: &str = "Inspect a certificate";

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
    selected: Option<String>,
    dialog: Option<Dialog>,
    work: Option<Work>,
    /// The hosts to trust, for the lines that users need.
    hosts: String,
    input: Input,
    inspection: Option<(Subject, Task<Result<Inspected, String>>)>,
    /// Public key to issue a certificate for, once the authorities are loaded.
    /// Empty if none was chosen.
    request: Option<PathBuf>,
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

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "SSH certificates",
            "Let servers trust one authority instead of a list of keys. Access ends by itself \
             when a certificate expires.",
        );
        if finish_work(&mut self.work, shared) {
            self.refresh();
            // What was inspected may be revoked now.
            self.inspection = None;
        }
        if let Some(request) = shared.take_request(Page::SshCa) {
            self.start(ui, request, shared);
        }
        ui.horizontal(|ui| {
            if primary_button(ui, format!("{}  New authority", icon::PLUS), true) {
                self.dialog = Some(Dialog::create(shared));
            }
            let button = format!("{}  Refresh", icon::ARROWS_CLOCKWISE);
            if ui.button(button).clicked() {
                self.refresh();
            }
            if self.work.is_some() {
                ui.spinner();
            }
        });
        ui.add_space(4.0);
        self.authorities(ui, shared);
        ui.add_space(4.0);
        card(ui, INSPECT, |ui| self.inspect(ui, shared));
        self.dialog(ui, shared);
    }

    /// Does what was started elsewhere, or by dropping a file on the window.
    fn start(&mut self, ui: &Ui, request: Started, shared: &Shared) {
        match request.intent {
            Intent::NewSshAuthority => self.dialog = Some(Dialog::create(shared)),
            Intent::IssueSshCertificate => {
                self.request = Some(request.file.unwrap_or_default());
            }
            _ => {
                if let Some(path) = &request.file {
                    self.input.choose(path);
                }
                scroll_to_card(ui, INSPECT);
            }
        }
    }

    /// Asks for a certificate from the chosen authority, or else the first one.
    fn issue(&mut self, public_key: &Path, state: &State, shared: &mut Shared) {
        let mut all = state.authorities.iter().map(|loaded| &loaded.authority);
        let chosen = all
            .clone()
            .find(|a| self.selected.as_ref() == Some(&a.name));
        let Some(authority) = chosen.or_else(|| all.next()) else {
            shared.notices.error("Create an authority first.");
            self.dialog = Some(Dialog::create(shared));
            return;
        };
        let mut form = IssueForm::new(authority.clone(), Kind::User, &state.keys);
        if !public_key.as_os_str().is_empty() {
            match std::fs::read_to_string(public_key) {
                Ok(text) => {
                    text.trim().clone_into(&mut form.public_key);
                    form.own_key = None;
                }
                Err(error) => {
                    let text = format!("Cannot read {}: {error}", public_key.display());
                    shared.notices.error(text);
                }
            }
        }
        self.dialog = Some(Dialog::Issue(Box::new(form)));
    }

    fn authorities(&mut self, ui: &mut Ui, shared: &mut Shared) {
        let task = self.state.get_or_insert_with(|| {
            let paths = shared.paths.clone();
            Task::spawn(ui.ctx(), move || {
                load(&paths).map_err(|error| format!("{error:#}"))
            })
        });
        task.poll();
        let state = match task {
            Task::Running(_) => {
                ui.spinner();
                return;
            }
            Task::Failed => {
                ui.label("The authorities could not be read.");
                return;
            }
            Task::Done(Err(error)) => {
                ui.colored_label(ui.visuals().error_fg_color, error.as_str());
                return;
            }
            Task::Done(Ok(state)) => state.clone(),
        };
        if let Some(public_key) = self.request.take() {
            self.issue(&public_key, &state, shared);
        }
        if state.authorities.is_empty() {
            card(ui, "No authority yet", |ui| {
                ui.label(
                    "Create one, tell your servers to trust it, and issue certificates that are \
                     valid for a day or a week.",
                );
            });
        }
        for loaded in &state.authorities {
            let authority = &loaded.authority;
            let open = self.selected.as_ref() == Some(&authority.name);
            ui.horizontal_wrapped(|ui| {
                let arrow = if open {
                    icon::CARET_DOWN
                } else {
                    icon::CARET_RIGHT
                };
                let label = format!("{arrow}  {}", authority.name);
                if ui.selectable_label(open, label).clicked() {
                    self.selected = (!open).then(|| authority.name.clone());
                }
                if let Some(strength) = authority.key.strength {
                    strength_badge(ui, strength);
                }
                ui.label(&authority.key.algorithm);
                if authority.key.private.is_encrypted() {
                    ui.label(icon::LOCK_KEY)
                        .on_hover_text("Protected by a passphrase");
                } else {
                    let text = format!("{}  No passphrase", icon::LOCK_KEY_OPEN);
                    ui.colored_label(ui.visuals().warn_fg_color, text);
                }
            });
            if open {
                card(ui, &authority.name, |ui| {
                    self.details(ui, loaded, &state.keys, shared);
                });
            }
        }
    }

    fn details(&mut self, ui: &mut Ui, loaded: &Loaded, keys: &[String], shared: &mut Shared) {
        let authority = &loaded.authority;
        ui.add(egui::Label::new(RichText::new(&authority.key.fingerprint).monospace()).wrap());
        ui.horizontal_wrapped(|ui| {
            let kinds = [
                (Kind::User, icon::USER, "Certificate for a person"),
                (Kind::Host, icon::DESKTOP_TOWER, "Certificate for a server"),
            ];
            for (kind, symbol, text) in kinds {
                if ui.button(format!("{symbol}  {text}")).clicked() {
                    let form = IssueForm::new(authority.clone(), kind, keys);
                    self.dialog = Some(Dialog::Issue(Box::new(form)));
                }
            }
            let button = format!("{}  Change passphrase", icon::PASSWORD);
            if ui.button(button).clicked() {
                self.dialog = Some(Dialog::Passphrase {
                    authority: Box::new(authority.clone()),
                    old: SecretInput::default(),
                    new: NewPassphrase::default(),
                });
            }
        });
        ui.add_space(4.0);
        item_title(ui, "Issued certificates");
        match &loaded.issued {
            Ok(issued) => {
                if let Some(problem) = describe_damaged(&issued.damaged) {
                    let text = printable(&sentence(&problem));
                    ui.colored_label(ui.visuals().warn_fg_color, text);
                } else if issued.certificates.is_empty() {
                    ui.label("None yet.");
                }
                if !issued.certificates.is_empty() {
                    self.issued(ui, &authority.name, &issued.certificates, shared);
                }
            }
            Err(error) => {
                ui.colored_label(ui.visuals().error_fg_color, printable(error));
            }
        }
        ui.add_space(4.0);
        egui::CollapsingHeader::new("Set up servers and users")
            .id_salt(("ssh-ca-setup", &authority.name))
            .show(ui, |ui| self.setup(ui, authority, shared));
    }

    fn issued(&mut self, ui: &mut Ui, name: &str, list: &[Issued], shared: &mut Shared) {
        ScrollArea::vertical()
            .id_salt(("issued", name))
            .max_height(260.0)
            .show(ui, |ui| {
                Grid::new(("issued-grid", name))
                    .num_columns(5)
                    .spacing([16.0, 6.0])
                    .show(ui, |ui| {
                        for title in ["No.", "For", "State", "Ends", ""] {
                            ui.label(RichText::new(title).weak());
                        }
                        ui.end_row();
                        for issued in list {
                            self.issued_row(ui, name, issued, shared);
                            ui.end_row();
                        }
                    });
            });
    }

    fn issued_row(&mut self, ui: &mut Ui, authority: &str, issued: &Issued, shared: &mut Shared) {
        let certificate = &issued.certificate;
        ui.label(certificate.serial.to_string());
        let symbol = match certificate.kind {
            Kind::User => icon::USER,
            Kind::Host => icon::DESKTOP_TOWER,
        };
        let names = printable(&certificate.principals.join(", "));
        ui.label(format!("{symbol}  {names}"))
            .on_hover_text(printable(&certificate.key_id));
        let state = state(certificate, issued.revoked);
        let color = match state {
            "valid" => ui.visuals().text_color(),
            "revoked" | "forged" => ui.visuals().error_fg_color,
            _ => ui.visuals().weak_text_color(),
        };
        ui.colored_label(color, state);
        ui.label(end(certificate));
        ui.horizontal(|ui| {
            if ui.button(format!("{}  Copy", icon::COPY)).clicked() {
                ui.ctx().copy_text(certificate.text.clone());
                shared.notices.success("Certificate copied.");
            }
            let useful = matches!(state, "valid" | "not valid yet");
            let button = egui::Button::new(format!("{}  Revoke", icon::PROHIBIT));
            if ui.add_enabled(useful, button).clicked() {
                self.dialog = Some(Dialog::Revoke {
                    authority: authority.to_owned(),
                    certificate: Box::new(certificate.clone()),
                    whole_key: false,
                });
            }
        });
    }

    /// Where the revocation list is, which is made the first time this is shown.
    fn revocation_list(&mut self, ui: &mut Ui, authority: &str, shared: &Shared) {
        let task = self.lists.entry(authority.to_owned()).or_insert_with(|| {
            let (paths, name) = (shared.paths.clone(), authority.to_owned());
            Task::spawn(ui.ctx(), move || {
                Authorities::new(paths.ssh_authorities())
                    .revocation_list(&name)
                    .map_err(|error| error.to_string())
            })
        });
        task.poll();
        match task {
            Task::Running(_) => {
                ui.spinner();
            }
            Task::Failed => {
                ui.label("The revocation list could not be made.");
            }
            Task::Done(Err(error)) => {
                ui.colored_label(ui.visuals().error_fg_color, printable(error));
            }
            Task::Done(Ok(path)) => path_label(ui, path),
        }
    }

    fn setup(&mut self, ui: &mut Ui, authority: &Authority, shared: &mut Shared) {
        ui.label(RichText::new("Public key").weak());
        path_label(ui, &authority.key.path.with_extension("pub"));
        ui.label(RichText::new("Revocation list").weak());
        self.revocation_list(ui, &authority.name, shared);
        ui.label("Copy the revocation list again whenever you revoke a certificate.");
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
                ui.spinner();
            }
            Task::Failed => {
                ui.label("The certificate could not be read.");
            }
            Task::Done(Err(error)) => {
                ui.colored_label(ui.visuals().warn_fg_color, error.as_str());
            }
            Task::Done(Ok(found)) => {
                show_certificate(ui, found);
                let state = state(&found.certificate, found.revoked);
                if let Some(authority) = &found.authority
                    && matches!(state, "valid" | "not valid yet")
                    && ui.button(format!("{}  Revoke", icon::PROHIBIT)).clicked()
                {
                    self.dialog = Some(Dialog::Revoke {
                        authority: authority.clone(),
                        certificate: Box::new(found.certificate.clone()),
                        whole_key: false,
                    });
                }
            }
        }
    }

    fn dialog(&mut self, ui: &Ui, shared: &Shared) {
        let Some(dialog) = &mut self.dialog else {
            return;
        };
        let paths = &shared.paths;
        let keys = match &self.state {
            Some(Task::Done(Ok(state))) => &state.keys[..],
            _ => &[],
        };
        let (dismissed, action) =
            dialog_window(ui.ctx(), "ssh-ca-dialog", 460.0, |ui| match dialog {
                Dialog::Create {
                    name,
                    algorithm,
                    passphrase,
                } => create(ui, name, algorithm, passphrase, paths),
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
            });
        match action {
            Action::Run(work) => {
                self.work = Some(work);
                self.dialog = None;
            }
            Action::Close => self.dialog = None,
            Action::None if dismissed => self.dialog = None,
            Action::None => {}
        }
    }
}

fn path_label(ui: &mut Ui, path: &Path) {
    let text = RichText::new(path.display().to_string()).monospace();
    ui.add(egui::Label::new(text).wrap());
}

fn show_certificate(ui: &mut Ui, found: &Inspected) {
    let state = state(&found.certificate, found.revoked);
    let visuals = ui.visuals();
    let (symbol, color, text) = match (state, &found.authority) {
        ("valid", Some(_)) => (
            icon::SEAL_CHECK,
            visuals.strong_text_color(),
            "Valid, and issued by one of your authorities.".to_owned(),
        ),
        ("valid", None) => (
            icon::QUESTION,
            visuals.warn_fg_color,
            "In order, but none of your authorities issued it.".to_owned(),
        ),
        ("forged", _) => (
            icon::X_CIRCLE,
            visuals.error_fg_color,
            "WRONG signature. The certificate was changed.".to_owned(),
        ),
        (state, _) => (
            icon::X_CIRCLE,
            visuals.error_fg_color,
            format!("This certificate is {state}."),
        ),
    };
    ui.add_space(4.0);
    ui.label(
        RichText::new(format!("{symbol}  {text}"))
            .color(color)
            .text_style(theme::item_style()),
    );
    Grid::new("ssh-certificate").num_columns(2).show(ui, |ui| {
        for (name, value) in details(&found.certificate, found.authority.as_deref()) {
            ui.label(RichText::new(name).weak());
            ui.add(egui::Label::new(value).wrap());
            ui.end_row();
        }
    });
}

fn create(
    ui: &mut Ui,
    name: &mut String,
    algorithm: &mut SshAlgorithm,
    passphrase: &mut NewPassphrase,
    paths: &Paths,
) -> Action {
    ui.heading("New authority");
    ui.label("Whoever has its key can log in to every server that trusts it. Protect it well.");
    text_field(ui, "Name", name, "work");
    let caption = ui.label("Algorithm");
    ui.horizontal(|ui| {
        ComboBox::from_id_salt("ssh-ca-algorithm")
            .selected_text(algorithm.label())
            .width(220.0)
            .show_ui(ui, |ui| {
                for choice in SshAlgorithm::ALL {
                    ui.selectable_value(algorithm, *choice, choice.label());
                }
            })
            .response
            .labelled_by(caption.id);
        strength_badge(ui, algorithm.strength());
    });
    ui.label(RichText::new(algorithm.note()).weak());
    passphrase.show(ui);
    let problem = if name.is_empty() {
        Some("Enter a name.".to_owned())
    } else {
        let wrong = check_name(name).err().map(|e| e.to_string());
        wrong.or_else(|| passphrase.problem().map(str::to_owned))
    };
    if let Some(problem) = &problem {
        ui.label(RichText::new(problem).weak());
    }
    match buttons(ui, "Create authority", problem.is_none()) {
        (true, _) => Action::Close,
        (_, true) => {
            let (paths, name, algorithm) = (paths.clone(), name.clone(), *algorithm);
            let passphrase = passphrase.take();
            Action::Run(Task::spawn(ui.ctx(), move || {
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
        ui.label(RichText::new(sentence(problem)).weak());
    }
    match (buttons(ui, "Issue certificate", wish.is_ok()), wish) {
        ((true, _), _) => Action::Close,
        ((_, true), Ok(wish)) => {
            let paths = paths.clone();
            let name = form.authority.name.clone();
            let locked = form.authority.key.private.is_encrypted();
            let passphrase = locked.then(|| form.passphrase.take());
            Action::Run(Task::spawn(ui.ctx(), move || {
                wish.issue(&paths, &name, passphrase.as_ref())
                    .map_err(|error| format!("{error:#}"))
            }))
        }
        _ => Action::None,
    }
}

fn issue_fields(ui: &mut Ui, form: &mut IssueForm, keys: &[String]) {
    let caption = ui.label("Key to certify");
    let other = "Another public key";
    ComboBox::from_id_salt("ssh-ca-key")
        .selected_text(form.own_key.as_deref().unwrap_or(other))
        .width(300.0)
        .show_ui(ui, |ui| {
            for key in keys {
                ui.selectable_value(&mut form.own_key, Some(key.clone()), key);
            }
            ui.selectable_value(&mut form.own_key, None, other);
        })
        .response
        .labelled_by(caption.id);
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
    text_field(ui, "Valid for", &mut form.lifetime, "12h, 7d or 4w");
    let hint = match form.kind {
        Kind::User => "Appears in the log of the server",
        Kind::Host => "Optional",
    };
    text_field(ui, "Description", &mut form.description, hint);
    if form.kind == Kind::User {
        ui.add_space(4.0);
        ui.label("Allow");
        for ((_, text), chosen) in EXTENSIONS.iter().zip(&mut form.extensions) {
            ui.checkbox(chosen, *text);
        }
        let hint = "Leave empty to allow any";
        text_field(ui, "Only this command", &mut form.command, hint);
        let hint = "192.0.2.0/24, 2001:db8::/32";
        text_field(ui, "Only from these networks", &mut form.networks, hint);
    }
    if form.authority.key.private.is_encrypted() {
        let label = format!("Passphrase of the authority {}", form.authority.name);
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
    ui.heading(format!("Change the passphrase of {}", authority.name));
    let locked = authority.key.private.is_encrypted();
    if locked {
        old.show(ui, "Current passphrase");
    }
    new.show(ui);
    let ready = new.problem().is_none() && !(locked && old.is_empty());
    match buttons(ui, "Change passphrase", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let (paths, name) = (paths.clone(), authority.name.clone());
            let (old, new) = (locked.then(|| old.take()), new.take());
            Action::Run(Task::spawn(ui.ctx(), move || {
                let original = Authorities::new(paths.ssh_authorities())
                    .change_passphrase(&name, old.as_ref(), new.as_ref())
                    .map_err(|e| e.to_string())?;
                record(&paths, "Changed a passphrase", &name);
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
    ui.label(RichText::new(format!("Number {serial} of {authority}")).weak());
    let name = printable(&certificate.principals.join(", "));
    let who = match certificate.kind {
        Kind::User => "Servers refuse",
        Kind::Host => "People refuse",
    };
    ui.label(format!(
        "This cannot be undone. {who} the certificate for {name} once they have the new \
         revocation list."
    ));
    let text = "Also revoke all others for the same key, now and in future";
    ui.checkbox(whole_key, text);
    match buttons(ui, "Revoke permanently", true) {
        (true, _) => Action::Close,
        (_, true) => {
            let (paths, authority) = (paths.clone(), authority.to_owned());
            let (certificate, whole_key) = (certificate.clone(), *whole_key);
            Action::Run(Task::spawn(ui.ctx(), move || {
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
