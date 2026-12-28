//! Orders and renews certificates of public authorities, step by step.

use super::Places;
use super::forms::{choose_algorithm, read_names};
use crate::activity;
use crate::certificates::client;
use crate::gui::pages::{Shared, parts::FileField};
use crate::gui::widgets::{NewPassphrase, SecretInput, card, primary_button, text_field};
use crate::gui::worker::Task;
use crate::messages::printable;
use anyhow::{Context as _, Result};
use egui::{ComboBox, RichText, TextEdit, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::CertAlgorithm;
use km_x509::acme::{self, DnsRecord, Method, Observer, Server, Settings};
use km_x509::manage::Stored;
use km_x509::store::{PrivatePart, check_name};
use secrecy::SecretString;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};

/// What became of an order after a frame.
pub enum Progress {
    Open,
    Closed,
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
    directory: String,
    program: String,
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
            directory: String::new(),
            program: String::new(),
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
                let directory = PathBuf::from(self.directory.trim());
                if !directory.is_absolute() {
                    return Err("Enter the full path of the directory.".to_owned());
                }
                Method::Webroot { directory }
            }
            MethodChoice::DnsManual => Method::DnsManual,
            MethodChoice::DnsHook => {
                let arguments = self.arguments.lines().filter(|line| !line.is_empty());
                let program = std::iter::once(self.program.trim());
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
        text_field(ui, "Name in this list", &mut self.name, "web-server");
        text_field(ui, "Valid for", &mut self.names, "www.example.org");
        ui.add_space(8.0);
        self.show_server(ui, shared);
        ui.add_space(8.0);
        self.show_method(ui);
        ui.add_space(8.0);
        text_field(
            ui,
            "Email address for the account",
            &mut self.contact,
            "Optional",
        );
        let choices = [CertAlgorithm::EcdsaP256, CertAlgorithm::EcdsaP384];
        choose_algorithm(ui, &mut self.algorithm, &choices);
        ui.label(RichText::new(acme::NOT_POST_QUANTUM).weak());
        ui.add_space(8.0);
        self.passphrase.show(ui);
        ui.label(
            RichText::new("A timer can renew the certificate only if the key has no passphrase.")
                .weak(),
        );
    }

    fn show_server(&mut self, ui: &mut Ui, shared: &Shared) {
        ui.label("Server");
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

    fn show_method(&mut self, ui: &mut Ui) {
        let caption = ui.label("How to prove that the names are yours");
        ComboBox::from_id_salt("order-method")
            .selected_text(self.method.label())
            .width(320.0)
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
            .labelled_by(caption.id);
        match self.method {
            MethodChoice::Listen => {
                ui.label(
                    RichText::new(
                        "The server connects to port 80 of the name. If you choose another port, \
                         forward port 80 to it.",
                    )
                    .weak(),
                );
                text_field(ui, "Port", &mut self.port, "80");
                let hint = "All addresses";
                text_field(ui, "Listen only at", &mut self.listen_at, hint);
            }
            MethodChoice::Webroot => {
                let label = "Directory that the web server publishes";
                text_field(ui, label, &mut self.directory, "/var/www/html");
            }
            MethodChoice::DnsManual => {
                ui.label(RichText::new("You will see the records in a later step.").weak());
            }
            MethodChoice::DnsHook => {
                let label = "Program";
                text_field(ui, label, &mut self.program, "/usr/local/bin/dns-hook");
                let caption = ui.label("Arguments, one per line");
                ui.add(
                    TextEdit::multiline(&mut self.arguments)
                        .desired_rows(2)
                        .desired_width(320.0),
                )
                .labelled_by(caption.id);
                ui.label(RichText::new("`add` or `remove`, the name and the value follow.").weak());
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
        work: impl FnOnce(&mut Reporter) -> Result<()> + Send + 'static,
    ) -> Step {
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
            work: Some(Task::spawn(ui.ctx(), move || work(&mut reporter))),
        })
    }

    /// Returns the result once there is one.
    fn show(&mut self, ui: &mut Ui, shared: &mut Shared) -> Option<Result<(), String>> {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Note(text) => self.notes.push(text),
                Event::Records(records) => self.records = records,
            }
        }
        for note in &self.notes {
            ui.label(printable(note));
        }
        if self.records.is_empty() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("Working with {}", printable(&self.host)));
            });
        } else {
            self.show_records(ui, shared);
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

    fn show_records(&mut self, ui: &mut Ui, shared: &mut Shared) {
        ui.add_space(4.0);
        ui.label(RichText::new("Add these TXT records to your DNS zone").strong());
        for record in &self.records {
            for (label, value) in [("Name", &record.name), ("Value", &record.value)] {
                ui.horizontal(|ui| {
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
        ui.label("It can take some minutes until all name servers know them.");
        ui.horizontal(|ui| {
            let give_up = ui.button("Give up").clicked();
            let ready = primary_button(ui, "The records are in place", true);
            if give_up || ready {
                // The work has ended if nobody waits for this.
                let _ = self.answers.send(ready);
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
                ui.colored_label(ui.visuals().error_fg_color, printable(failure));
                ui.add_space(4.0);
            }
            match &self.step {
                Step::Start | Step::Asking(_) => self.show_start(ui, shared, places),
                Step::Terms { .. } => self.show_terms(ui, places),
                Step::Running(_) => self.show_running(ui, shared),
            }
        })
    }

    fn fail(&mut self, error: String) {
        self.failure = Some(super::sentence(&error));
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
        if let Some(server) = &host {
            ui.add_space(4.0);
            ui.label(format!(
                "The next step contacts {}.",
                printable(&server.description())
            ));
        }
        if let Some(problem) = &problem {
            ui.label(RichText::new(printable(problem)).weak());
        }
        ui.add_space(8.0);
        let mut progress = Progress::Open;
        ui.horizontal(|ui| {
            if ui.button("Cancel").clicked() {
                progress = Progress::Closed;
            }
            let host = host.as_ref().map(Server::host).unwrap_or_default();
            let label = match &self.purpose {
                Purpose::New(_) if host.is_empty() => "Contact the server".to_owned(),
                Purpose::New(_) => format!("Contact {}", printable(host)),
                Purpose::Renew(..) => "Renew now".to_owned(),
            };
            if primary_button(ui, label, problem.is_none() && !asking) {
                self.failure = None;
                self.begin(ui, places);
            }
            if asking {
                ui.spinner();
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
                self.step = Running::start(ui, name.clone(), host, move |reporter| {
                    client(&places.paths).renew(&name, passphrase.as_ref(), reporter)?;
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
            Some(Task::Done(Err(error))) => self.fail(format!("{error:#}")),
            _ => self.fail("The operation failed unexpectedly.".to_owned()),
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
        ui.add_space(4.0);
        ui.checkbox(accepted, "I accept the terms of service");
        ui.label(format!(
            "The next step creates an account at {server} and orders the certificate."
        ));
        ui.add_space(8.0);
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
        self.step = Running::start(ui, name, host, move |reporter| {
            let Prepared { name, settings } = prepared;
            let client = client(&places.paths);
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
        match running.show(ui, shared) {
            None => Progress::Open,
            Some(Ok(())) => Progress::Finished(running.name.clone()),
            Some(Err(error)) => {
                self.fail(error);
                Progress::Open
            }
        }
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
        passphrase.show(ui, "Passphrase of the key");
        if passphrase.is_empty() {
            problem = Some("The new key gets the same passphrase, so enter it.".to_owned());
        }
    }
    (Some(order.server.clone()), problem)
}
