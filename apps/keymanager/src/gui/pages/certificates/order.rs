//! Orders and renews certificates of public authorities, step by step.

use super::Places;
use super::forms::{choose_algorithm, read_names};
use crate::activity;
use crate::certificates::client;
use crate::gui::pages::{
    Shared,
    parts::{Browse, FileField},
};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    NewPassphrase, SecretInput, announced_callout, card, columns, description, field_width,
    item_title, labelled, primary_button, section_gap, text_field, working,
};
use crate::gui::worker::Task;
use crate::messages::printable;
use anyhow::{Context as _, Result};
use egui::{ComboBox, RichText, TextEdit, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::CertAlgorithm;
use km_x509::acme::{self, DnsRecord, Method, Observer, Server, Settings, Stop};
use km_x509::manage::Stored;
use km_x509::store::{PrivatePart, check_name};
use secrecy::SecretString;
use std::sync::mpsc::{Receiver, Sender, channel};

/// What became of an order after a frame.
pub enum Progress {
    Open,
    Closed,
    /// It ended without success. The user can try again.
    Failed,
    /// The certificate with this name is stored.
    Finished(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ServerChoice {
    Staging,
    Production,
    Custom,
}

impl ServerChoice {
    const fn label(self) -> &'static str {
        match self {
            Self::Staging => "Let's Encrypt staging, for tests",
            Self::Production => "Let's Encrypt, trusted by browsers",
            Self::Custom => "Another server",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MethodChoice {
    Listen,
    Webroot,
    DnsManual,
    DnsHook,
}

impl MethodChoice {
    const fn label(self) -> &'static str {
        match self {
            Self::Listen => "This program answers over HTTP",
            Self::Webroot => "A web server on this computer answers",
            Self::DnsManual => "I add DNS records",
            Self::DnsHook => "A program adds DNS records",
        }
    }
}

struct Form {
    name: String,
    names: String,
    server: ServerChoice,
    address: String,
    root: FileField,
    method: MethodChoice,
    port: String,
    listen_at: String,
    directory: FileField,
    program: FileField,
    arguments: String,
    wait: String,
    contact: String,
    algorithm: CertAlgorithm,
    passphrase: NewPassphrase,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            name: String::new(),
            names: String::new(),
            server: ServerChoice::Staging,
            address: String::new(),
            root: FileField::default(),
            method: MethodChoice::Listen,
            port: "80".to_owned(),
            listen_at: String::new(),
            directory: FileField::default(),
            program: FileField::default(),
            arguments: String::new(),
            wait: "30".to_owned(),
            contact: String::new(),
            algorithm: CertAlgorithm::EcdsaP256,
            passphrase: NewPassphrase::default(),
        }
    }
}

/// An order that can start.
#[derive(Clone)]
struct Prepared {
    name: String,
    settings: Settings,
}

/// What the server said before anything is ordered.
struct Answer {
    prepared: Prepared,
    /// Whether the terms were accepted before.
    has_account: bool,
    terms: Option<String>,
}

enum Event {
    Note(String),
    Records(Vec<DnsRecord>),
}

/// An order that runs in the background.
struct Running {
    name: String,
    host: String,
    notes: Vec<String>,
    /// Records that the user has to add now.
    records: Vec<DnsRecord>,
    events: Receiver<Event>,
    /// Tells whether the records are in place. Dropping it ends the wait.
    answers: Sender<bool>,
    stop: Stop,
    is_cancelled: bool,
    work: Option<Task<Result<()>>>,
}

/// Tells the window what happens in the background.
struct Reporter {
    ctx: egui::Context,
    events: Sender<Event>,
    answers: Receiver<bool>,
}

impl Reporter {
    fn send(&self, event: Event) {
        // Nobody listens any more after the order was closed.
        let _ = self.events.send(event);
        self.ctx.request_repaint();
    }
}

impl Observer for Reporter {
    fn note(&mut self, text: &str) {
        self.send(Event::Note(text.to_owned()));
    }

    fn add_records(&mut self, records: &[DnsRecord]) -> bool {
        self.send(Event::Records(records.to_vec()));
        self.answers.recv().unwrap_or(false)
    }
}

enum Step {
    /// The user fills in what is needed.
    Start,
    /// The server is asked for its terms.
    Asking(Option<Task<Result<Answer>>>),
    Terms {
        prepared: Prepared,
        terms: Option<String>,
        accepted: bool,
    },
    Running(Running),
}

enum Purpose {
    New(Box<Form>),
    Renew(Box<Stored>, SecretInput),
}

pub struct Order {
    purpose: Purpose,
    step: Step,
    /// Why the last attempt failed.
    failure: Option<String>,
    /// What was said during the last attempt. It can tell what stayed behind.
    notes: Vec<String>,
}

impl Form {
    fn server(&self) -> Result<Server, String> {
        match self.server {
            ServerChoice::Staging => Ok(Server::staging()),
            ServerChoice::Production => Ok(Server::production()),
            ServerChoice::Custom if self.address.trim().is_empty() => {
                Err("Enter the address of the server.".to_owned())
            }
            ServerChoice::Custom => Server::custom(&self.address, None).map_err(message),
        }
    }

    fn method(&self) -> Result<Method, String> {
        Ok(match self.method {
            MethodChoice::Listen => Method::Listen {
                port: self
                    .port
                    .trim()
                    .parse()
                    .ok()
                    .filter(|port| *port > 0)
                    .ok_or("Enter a port between 1 and 65535.")?,
                address: match self.listen_at.trim() {
                    "" => None,
                    address => Some(
                        address
                            .parse()
                            .map_err(|_| "Enter the IP address to listen at, or nothing.")?,
                    ),
                },
            },
            MethodChoice::Webroot => {
                let directory = self.directory.path();
                if !directory.is_absolute() {
                    return Err("Enter the full path of the directory.".to_owned());
                }
                Method::Webroot { directory }
            }
            MethodChoice::DnsManual => Method::DnsManual,
            MethodChoice::DnsHook => {
                let arguments = self.arguments.lines().filter(|line| !line.is_empty());
                let program = std::iter::once(self.program.path.trim());
                Method::DnsHook {
                    command: program.chain(arguments).map(str::to_owned).collect(),
                    wait: self
                        .wait
                        .trim()
                        .parse()
                        .map_err(|_| "Enter the seconds to wait.")?,
                }
            }
        })
    }

    /// The order, still without the root certificate of a private server.
    fn prepared(&self) -> Result<Prepared, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("Enter a short name for the list here.".to_owned());
        }
        check_name(name).map_err(message)?;
        let settings = Settings {
            server: self.server()?,
            names: read_names(&self.names)?,
            algorithm: self.algorithm,
            method: self.method()?,
        };
        settings.check().map_err(message)?;
        Ok(Prepared {
            name: name.to_owned(),
            settings,
        })
    }

    fn show(&mut self, ui: &mut Ui, shared: &Shared) {
        columns(ui, 2, 340.0, |ui, index| {
            if index == 0 {
                self.show_certificate(ui);
            } else {
                self.show_server(ui, shared);
                section_gap(ui);
                self.show_method(ui, shared);
            }
        });
    }

    fn show_certificate(&mut self, ui: &mut Ui) {
        item_title(ui, "Certificate");
        text_field(ui, "Name in this list", &mut self.name, "web-server");
        text_field(ui, "Valid for", &mut self.names, "www.example.org");
        let label = "Email address for the account";
        text_field(ui, label, &mut self.contact, "Optional");
        section_gap(ui);
        item_title(ui, "Key");
        let choices = [CertAlgorithm::EcdsaP256, CertAlgorithm::EcdsaP384];
        choose_algorithm(ui, &mut self.algorithm, &choices);
        description(ui, acme::NOT_POST_QUANTUM);
        self.passphrase.show(ui);
        description(
            ui,
            "A timer can renew the certificate only if the key has no password.",
        );
    }

    fn show_server(&mut self, ui: &mut Ui, shared: &Shared) {
        item_title(ui, "Server");
        for choice in [
            ServerChoice::Staging,
            ServerChoice::Production,
            ServerChoice::Custom,
        ] {
            ui.radio_value(&mut self.server, choice, choice.label());
        }
        if self.server == ServerChoice::Custom {
            let hint = "https://ca.example.org/acme/directory";
            text_field(ui, "Address of its directory", &mut self.address, hint);
            let hint = "Only for private servers";
            self.root.show(ui, "Root certificate", hint, shared);
        }
    }

    fn show_method(&mut self, ui: &mut Ui, shared: &Shared) {
        item_title(ui, "Proof");
        labelled(ui, "How to prove that the names are yours", |ui| {
            ComboBox::from_id_salt("order-method")
                .selected_text(self.method.label())
                .width(field_width(ui))
                .show_ui(ui, |ui| {
                    for choice in [
                        MethodChoice::Listen,
                        MethodChoice::Webroot,
                        MethodChoice::DnsManual,
                        MethodChoice::DnsHook,
                    ] {
                        ui.selectable_value(&mut self.method, choice, choice.label());
                    }
                })
                .response
        });
        match self.method {
            MethodChoice::Listen => {
                description(
                    ui,
                    "The server connects to port 80 of the name. If you choose another port, \
                     forward port 80 to it.",
                );
                columns(ui, 2, 160.0, |ui, index| {
                    if index == 0 {
                        text_field(ui, "Port", &mut self.port, "80");
                    } else {
                        let hint = "All addresses";
                        text_field(ui, "Listen only at", &mut self.listen_at, hint);
                    }
                });
            }
            MethodChoice::Webroot => {
                let label = "Directory that the web server publishes";
                self.directory
                    .show_for(ui, label, "/var/www/html", Browse::Folder, shared);
            }
            MethodChoice::DnsManual => {
                description(ui, "You will see the records in a later step.");
            }
            MethodChoice::DnsHook => {
                let label = "Program";
                self.program
                    .show(ui, label, "/usr/local/bin/dns-hook", shared);
                labelled(ui, "Arguments, one per line", |ui| {
                    let width = field_width(ui);
                    let field = TextEdit::multiline(&mut self.arguments);
                    ui.add(field.desired_rows(2).desired_width(width))
                });
                description(ui, "`add` or `remove`, the name and the value follow.");
                let label = "Seconds until all name servers know the records";
                text_field(ui, label, &mut self.wait, "30");
            }
        }
    }

    /// Reads the root certificate and asks for the terms, if that is needed.
    fn ask(&self, ui: &Ui, prepared: Prepared, places: &Places) -> Step {
        let root = (self.server == ServerChoice::Custom && !self.root.is_empty())
            .then(|| self.root.path());
        let places = places.clone();
        Step::Asking(Some(Task::spawn(ui.ctx(), move || {
            let mut prepared = prepared;
            if let Some(path) = root {
                let text = std::fs::read_to_string(&path)
                    .with_context(|| format!("cannot read {}", path.display()))?;
                prepared.settings.server =
                    Server::custom(&prepared.settings.server.url, Some(text))?;
            }
            places.store.check_free(&prepared.name)?;
            let client = client(&places.paths);
            let has_account = client.has_account(&prepared.settings.server);
            let terms = if has_account {
                None
            } else {
                client.terms(&prepared.settings.server)?
            };
            Ok(Answer {
                prepared,
                has_account,
                terms,
            })
        })))
    }
}

fn message(error: impl std::fmt::Display) -> String {
    super::sentence(&format!("{error}."))
}

impl Running {
    /// Starts the work, which gets something to report to.
    fn start(
        ui: &Ui,
        name: String,
        host: String,
        work: impl FnOnce(Stop, &mut Reporter) -> Result<()> + Send + 'static,
    ) -> Step {
        let stop = Stop::default();
        let stopped = stop.clone();
        let (event_sender, events) = channel();
        let (answers, answer_receiver) = channel();
        let mut reporter = Reporter {
            ctx: ui.ctx().clone(),
            events: event_sender,
            answers: answer_receiver,
        };
        Step::Running(Self {
            name,
            host,
            notes: Vec::new(),
            records: Vec::new(),
            events,
            answers,
            stop,
            is_cancelled: false,
            work: Some(Task::action(ui.ctx(), move || work(stopped, &mut reporter))),
        })
    }

    /// Returns the result once there is one.
    fn collect(&mut self) -> Option<Result<(), String>> {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Note(text) => self.notes.push(text),
                Event::Records(records) => self.records = records,
            }
        }
        let work = self.work.as_mut()?;
        work.poll();
        if matches!(work, Task::Running(_)) {
            return None;
        }
        Some(match self.work.take()? {
            Task::Done(result) => result.map_err(|error| format!("{error:#}")),
            _ => Err("The operation failed unexpectedly.".to_owned()),
        })
    }

    fn cancel(&mut self) {
        self.is_cancelled = true;
        self.stop.stop();
        // The work has ended if nobody waits for this.
        let _ = self.answers.send(false);
        self.records.clear();
    }

    fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        for note in &self.notes {
            ui.label(printable(note));
        }
        if self.records.is_empty() {
            if self.is_cancelled {
                working(ui, "Cancelling, and cleaning up");
            } else {
                working(ui, &format!("Working with {}", printable(&self.host)));
            }
            section_gap(ui);
            let button = egui::Button::new("Cancel");
            if ui.add_enabled(!self.is_cancelled, button).clicked() {
                self.cancel();
            }
        } else {
            self.show_records(ui, shared);
        }
    }

    fn show_records(&mut self, ui: &mut Ui, shared: &mut Shared) {
        section_gap(ui);
        item_title(ui, "Add these TXT records to your DNS zone");
        for record in &self.records {
            for (label, value) in [("Name", &record.name), ("Value", &record.value)] {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(label).weak());
                    ui.label(RichText::new(printable(value)).monospace());
                    let button =
                        ui.button(format!("{}  Copy {}", icon::COPY, label.to_lowercase()));
                    if button.clicked() {
                        ui.ctx().copy_text(value.clone());
                        shared.notices.success("Copied.");
                    }
                });
            }
            ui.add_space(4.0);
        }
        description(
            ui,
            "It can take some minutes until all name servers know them.",
        );
        ui.horizontal_wrapped(|ui| {
            if ui.button("Cancel").clicked() {
                self.cancel();
            }
            if primary_button(ui, "The records are in place", true) {
                let _ = self.answers.send(true);
                self.records.clear();
            }
        });
    }
}

impl Order {
    pub fn new() -> Self {
        Self::with(Purpose::New(Box::default()))
    }

    pub fn renew(stored: Stored) -> Self {
        Self::with(Purpose::Renew(Box::new(stored), SecretInput::default()))
    }

    const fn with(purpose: Purpose) -> Self {
        Self {
            purpose,
            step: Step::Start,
            failure: None,
            notes: Vec::new(),
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared, places: &Places) -> Progress {
        let title = match (&self.purpose, &self.step) {
            (Purpose::Renew(stored, _), _) => format!("Renew {}", stored.entry.name),
            (_, Step::Start | Step::Asking(_)) => "Order, step 1 of 3: what you need".to_owned(),
            (_, Step::Terms { .. }) => "Order, step 2 of 3: terms of service".to_owned(),
            (_, Step::Running(_)) => "Order, step 3 of 3: proof".to_owned(),
        };
        card(ui, &title, |ui| {
            if let Some(failure) = &self.failure {
                announced_callout(ui, Tone::Error, &printable(failure));
                for note in &self.notes {
                    description(ui, printable(note));
                }
            }
            match &self.step {
                Step::Start | Step::Asking(_) => self.show_start(ui, shared, places),
                Step::Terms { .. } => self.show_terms(ui, places),
                Step::Running(_) => self.show_running(ui, shared),
            }
        })
    }

    /// Takes the result of work that has ended, also while another page is open.
    pub fn collect(&mut self, shared: &mut Shared) -> Progress {
        let Step::Running(running) = &mut self.step else {
            return Progress::Open;
        };
        match running.collect() {
            None => Progress::Open,
            Some(Ok(())) => Progress::Finished(running.name.clone()),
            Some(Err(error)) => {
                let is_cancelled = running.is_cancelled;
                let title = format!("{} was not ordered.", running.name);
                self.notes = std::mem::take(&mut running.notes);
                self.fail(&error);
                if !is_cancelled {
                    shared.notices.error(title);
                }
                Progress::Failed
            }
        }
    }

    fn fail(&mut self, error: &str) {
        self.failure = Some(super::sentence(error));
        self.step = Step::Start;
    }

    fn show_start(&mut self, ui: &mut Ui, shared: &Shared, places: &Places) -> Progress {
        self.collect_answer(ui, places);
        let asking = matches!(self.step, Step::Asking(_));
        // Changes during the question would not be part of the order.
        let (host, problem) = ui
            .add_enabled_ui(!asking, |ui| match &mut self.purpose {
                Purpose::New(form) => {
                    form.show(ui, shared);
                    let problem = form
                        .prepared()
                        .err()
                        .or_else(|| form.passphrase.problem().map(str::to_owned));
                    (form.server().ok(), problem)
                }
                Purpose::Renew(stored, passphrase) => show_renewal(ui, stored, passphrase),
            })
            .inner;
        section_gap(ui);
        if let Some(server) = &host {
            ui.label(format!(
                "The next step contacts {}.",
                printable(&server.description())
            ));
        }
        if let Some(problem) = &problem {
            description(ui, printable(problem));
        }
        let mut progress = Progress::Open;
        ui.horizontal_wrapped(|ui| {
            if ui.button("Cancel").clicked() {
                progress = Progress::Closed;
            }
            let host = host.as_ref().map_or_default(Server::host);
            let label = match &self.purpose {
                Purpose::New(_) if host.is_empty() => "Contact the server".to_owned(),
                Purpose::New(_) => format!("Contact {}", printable(host)),
                Purpose::Renew(..) => "Renew now".to_owned(),
            };
            if primary_button(ui, label, problem.is_none() && !asking) {
                self.failure = None;
                self.notes.clear();
                self.begin(ui, places);
            }
            if asking {
                working(ui, "Asking the server");
            }
        });
        progress
    }

    /// The user agreed that the server is contacted.
    fn begin(&mut self, ui: &Ui, places: &Places) {
        match &mut self.purpose {
            Purpose::New(form) => {
                if let Ok(prepared) = form.prepared() {
                    self.step = form.ask(ui, prepared, places);
                }
            }
            Purpose::Renew(stored, passphrase) => {
                let name = stored.entry.name.clone();
                let host = stored.order.as_ref().map(|order| order.server.host());
                let host = host.unwrap_or_default().to_owned();
                let passphrase = (!passphrase.is_empty()).then(|| passphrase.take());
                let places = places.clone();
                self.step = Running::start(ui, name.clone(), host, move |stop, reporter| {
                    client(&places.paths).stopped_by(stop).renew(
                        &name,
                        passphrase.as_ref(),
                        reporter,
                    )?;
                    activity::record(&places.paths, "Renewed a certificate", &name);
                    Ok(())
                });
            }
        }
    }

    /// Goes on once the server has answered.
    fn collect_answer(&mut self, ui: &Ui, places: &Places) {
        let Step::Asking(work) = &mut self.step else {
            return;
        };
        if let Some(work) = work {
            work.poll();
            if matches!(work, Task::Running(_)) {
                return;
            }
        }
        match work.take() {
            Some(Task::Done(Ok(answer))) if answer.has_account => {
                self.order(ui, answer.prepared, false, places);
            }
            Some(Task::Done(Ok(answer))) => {
                self.step = Step::Terms {
                    prepared: answer.prepared,
                    terms: answer.terms,
                    accepted: false,
                };
            }
            Some(Task::Done(Err(error))) => self.fail(&format!("{error:#}")),
            _ => self.fail("The operation failed unexpectedly."),
        }
    }

    fn show_terms(&mut self, ui: &mut Ui, places: &Places) -> Progress {
        let Step::Terms {
            prepared,
            terms,
            accepted,
        } = &mut self.step
        else {
            return Progress::Open;
        };
        let server = printable(prepared.settings.server.host());
        if let Some(terms) = terms {
            ui.label(format!("Read the terms of service of {server}:"));
            // Shown in full, since the server chose the address.
            ui.add(egui::Label::new(RichText::new(printable(terms)).monospace()).selectable(true));
            if ui.button(format!("{}  Copy address", icon::COPY)).clicked() {
                ui.ctx().copy_text(terms.clone());
            }
        } else {
            ui.label(format!("{server} names no terms of service."));
        }
        ui.checkbox(accepted, "I accept the terms of service");
        ui.label(format!(
            "The next step creates an account at {server} and orders the certificate."
        ));
        let (back, go) = ui
            .horizontal(|ui| {
                let back = ui.button("Back").clicked();
                (back, primary_button(ui, "Order certificate", *accepted))
            })
            .inner;
        if back {
            self.step = Step::Start;
        } else if go {
            let prepared = prepared.clone();
            self.order(ui, prepared, true, places);
        }
        Progress::Open
    }

    /// Places the order. `accept` creates an account first.
    fn order(&mut self, ui: &Ui, prepared: Prepared, accept: bool, places: &Places) {
        let Purpose::New(form) = &mut self.purpose else {
            return;
        };
        let passphrase: Option<SecretString> = form.passphrase.take();
        let contact = form.contact.trim().to_owned();
        let places = places.clone();
        let host = prepared.settings.server.host().to_owned();
        let name = prepared.name.clone();
        self.step = Running::start(ui, name, host, move |stop, reporter| {
            let Prepared { name, settings } = prepared;
            let client = client(&places.paths).stopped_by(stop);
            if accept {
                client.accept_terms(&settings.server, &contact)?;
            }
            client.obtain(&name, &settings, passphrase.as_ref(), reporter)?;
            activity::record(&places.paths, "Ordered a certificate", &name);
            Ok(())
        });
    }

    fn show_running(&mut self, ui: &mut Ui, shared: &mut Shared) -> Progress {
        let Step::Running(running) = &mut self.step else {
            return Progress::Open;
        };
        running.show(ui, shared);
        Progress::Open
    }
}

/// Shows what a renewal does. Returns the server, and what is missing.
fn show_renewal(
    ui: &mut Ui,
    stored: &Stored,
    passphrase: &mut SecretInput,
) -> (Option<Server>, Option<String>) {
    let Some(order) = &stored.order else {
        return (None, Some("This certificate was not ordered.".to_owned()));
    };
    let names: Vec<_> = order.names.iter().map(ToString::to_string).collect();
    ui.label(format!("Valid for {}", names.join(", ")));
    ui.label(match &order.method {
        Method::Listen { port, .. } => format!("This program answers over HTTP at port {port}."),
        Method::Webroot { directory } => {
            format!("The answer goes into {}.", directory.display())
        }
        Method::DnsManual => "You will have to add new DNS records.".to_owned(),
        Method::DnsHook { command, .. } => format!(
            "This program changes the DNS records: {}",
            printable(&command.join(" "))
        ),
    });
    ui.label("The certificate gets a new key. The old one stays until the new one is there.");
    let mut problem = None;
    if stored.entry.private == PrivatePart::Encrypted {
        passphrase.show(ui, "Password of the key");
        if passphrase.is_empty() {
            problem = Some("The new key gets the same password, so enter it.".to_owned());
        }
    }
    (Some(order.server.clone()), problem)
}
