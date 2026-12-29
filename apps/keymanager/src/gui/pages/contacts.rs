//! Other people, their keys, and whom to trust.

use super::parts::FileField;
use super::{Page, Shared, finish_work};
use crate::contacts::{
    Candidate, Notice, Search, add, allow_signing, compare, export, grouped, is_allowed_signer,
    open_book, publish, read_candidates, remove, set_trust, warnings,
};
use crate::dates;
use crate::gui::commands::Intent;
use crate::gui::widgets::{
    buttons, card, dialog as dialog_window, page_header, primary_button, search_field,
    strength_badge, text_field,
};
use crate::gui::worker::{Task, Work};
use crate::messages::printable;
use anyhow::{Context as _, Result, bail};
use egui::{ComboBox, RichText, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::Strength;
use km_discovery::contacts::{Contact, ContactKey, Kind, Trust};
use km_discovery::forge::{GITHUB, GITLAB};
use km_discovery::keyserver;
use km_pgp::store::{KeyEntry, KeyStore};
use km_platform::paths::Paths;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

/// A key with what other parts of the application know about it.
#[derive(Clone)]
struct KeyRow {
    key: ContactKey,
    strength: Option<Strength>,
    /// Whether git and `ssh-keygen` accept signatures by it.
    allowed: bool,
    /// Whether an OpenPGP key was deleted on its own page.
    deleted: bool,
}

struct Person {
    contact: Contact,
    keys: Vec<KeyRow>,
}

struct Listing {
    people: Vec<Person>,
    /// OpenPGP keys of the user.
    own: Vec<KeyEntry>,
}

fn load(paths: &Paths) -> Result<Listing> {
    let book = open_book(paths)?;
    let all = KeyStore::new(paths.openpgp()).list()?.keys;
    let strengths: BTreeMap<_, _> = all
        .iter()
        .map(|key| (&key.info.fingerprint, key.info.strength))
        .collect();
    let row = |key: &ContactKey| {
        let line = key.public_key.as_deref().unwrap_or_default();
        KeyRow {
            strength: match key.kind {
                Kind::OpenPgp => strengths.get(&key.id).copied().flatten(),
                Kind::Ssh => km_ssh::key::describe_public(line)
                    .ok()
                    .and_then(|info| info.strength),
                Kind::Age => Candidate::age(&key.id, "").ok().and_then(|c| c.strength),
            },
            allowed: is_allowed_signer(paths, key),
            deleted: key.kind == Kind::OpenPgp && !strengths.contains_key(&key.id),
            key: key.clone(),
        }
    };
    let people = book.contacts().iter().map(|contact| Person {
        keys: contact.keys.iter().map(row).collect(),
        contact: contact.clone(),
    });
    let people = people.collect();
    let own = all.into_iter().filter(|key| key.own);
    Ok(Listing {
        people,
        own: own.collect(),
    })
}

/// Where to look for keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Place {
    #[default]
    Directory,
    Keyserver,
    GitHub,
    GitLab,
    Forge,
}

impl Place {
    const ALL: [Self; 5] = [
        Self::Directory,
        Self::Keyserver,
        Self::GitHub,
        Self::GitLab,
        Self::Forge,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Directory => "OpenPGP key from the mail provider",
            Self::Keyserver => "OpenPGP key from a keyserver",
            Self::GitHub => "SSH keys from GitHub",
            Self::GitLab => "SSH keys from GitLab",
            Self::Forge => "SSH keys from another Git service",
        }
    }

    const fn query(self) -> (&'static str, &'static str) {
        match self {
            Self::Directory => ("Mail address", "anna@example.org"),
            Self::Keyserver => ("Mail address or complete fingerprint", "anna@example.org"),
            Self::GitHub | Self::GitLab | Self::Forge => ("User name", "anna"),
        }
    }
}

struct FindForm {
    place: Place,
    query: String,
    server: String,
    running: Option<Task<Result<Vec<Candidate>, String>>>,
    problem: Option<String>,
}

impl FindForm {
    fn new() -> Self {
        Self {
            place: Place::default(),
            query: String::new(),
            server: keyserver::DEFAULT.to_owned(),
            running: None,
            problem: None,
        }
    }

    fn search(&self) -> Result<Search> {
        let query = self.query.trim();
        let account = |host: &str| -> Result<Search> {
            Ok(Search::Account(host.trim().parse()?, query.to_owned()))
        };
        match self.place {
            Place::Directory if !query.contains('@') => bail!("Enter a mail address."),
            Place::Directory => Search::new(query, None),
            Place::Keyserver => Search::new(query, Some(self.server.parse()?)),
            Place::GitHub => account(GITHUB),
            Place::GitLab => account(GITLAB),
            Place::Forge => account(&self.server),
        }
    }
}

/// Keys that were found, before anything is stored.
struct Preview {
    name: String,
    /// Addresses that the user typed.
    addresses: Vec<String>,
    keys: Vec<(Candidate, bool)>,
    /// The name for which the notices were made, and the notices.
    notices: Option<(String, Vec<Option<Notice>>)>,
    confirmed: bool,
}

impl Preview {
    fn new(candidates: Vec<Candidate>, paths: &Paths, name: Option<String>) -> Self {
        // Different OpenPGP keys for one address: the user has to choose.
        let several = candidates
            .iter()
            .filter(|c| c.key.kind == Kind::OpenPgp)
            .count()
            > 1;
        let known = || {
            let book = open_book(paths).ok()?;
            let owner = book.with_address(candidates.first()?.address.as_deref()?)?;
            Some(owner.name.clone())
        };
        let suggested = || candidates.first().map(Candidate::suggested_name);
        Self {
            name: name.or_else(known).or_else(suggested).unwrap_or_default(),
            addresses: Vec::new(),
            keys: candidates
                .into_iter()
                .map(|candidate| (candidate, !several))
                .collect(),
            notices: None,
            confirmed: false,
        }
    }
}

enum Dialog {
    Add {
        name: String,
        address: String,
        recipient: String,
        problem: Option<String>,
    },
    Import {
        name: Option<String>,
        file: FileField,
        text: String,
        problem: Option<String>,
    },
    Find(FindForm),
    Preview(Preview),
    Trust {
        name: String,
        has_address: bool,
        key: ContactKey,
        confirmed: bool,
        sign: bool,
    },
    Remove {
        name: String,
        key: Option<ContactKey>,
    },
    Publish {
        chosen: usize,
        server: String,
        confirmed: bool,
    },
}

impl Dialog {
    const fn add() -> Self {
        Self::Add {
            name: String::new(),
            address: String::new(),
            recipient: String::new(),
            problem: None,
        }
    }

    /// Asks for keys, of the person with this name if there is one.
    fn import(name: Option<String>, path: Option<&Path>) -> Self {
        let mut file = FileField::default();
        file.path = path
            .map(|path| path.display().to_string())
            .unwrap_or_default();
        Self::Import {
            name,
            file,
            text: String::new(),
            problem: None,
        }
    }
}

/// What happens after a frame of a dialog.
enum Step {
    Stay,
    Close,
    Run(Work),
    Next(Box<Dialog>),
}

#[derive(Default)]
pub struct Contacts {
    listing: Option<Task<Result<Listing, String>>>,
    search: String,
    selected: Option<String>,
    dialog: Option<Dialog>,
    work: Option<Work>,
}

/// Starts work that ends with a message.
fn run(ui: &Ui, work: impl FnOnce() -> Result<String> + Send + 'static) -> Step {
    Step::Run(Task::spawn(ui.ctx(), move || {
        work().map_err(|error| format!("{error:#}"))
    }))
}

fn trust_label(ui: &mut Ui, trust: Trust) {
    let visuals = ui.visuals();
    let (symbol, color) = match trust {
        Trust::Unknown => (icon::QUESTION, visuals.warn_fg_color),
        Trust::Verified => (icon::SEAL_CHECK, visuals.strong_text_color()),
        Trust::Rejected => (icon::PROHIBIT, visuals.error_fg_color),
    };
    ui.label(RichText::new(format!("{symbol}  {}", trust.label())).color(color));
}

fn matches_search(person: &Person, search: &str) -> bool {
    let contact = &person.contact;
    let ids = contact.keys.iter().map(|key| &key.id);
    let mut texts = contact.addresses.iter().chain(ids).chain([&contact.name]);
    texts.any(|text| text.to_lowercase().contains(search))
}

impl Contacts {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.listing = None;
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Contacts",
            "Keys of other people. Trust a key only after you compared its fingerprint with the \
             owner.",
        );
        if finish_work(&mut self.work, shared) {
            self.listing = None;
        }
        self.take_request(shared);
        self.toolbar(ui);
        ui.add_space(8.0);
        let paths = shared.paths.clone();
        let task = self.listing.get_or_insert_with(|| {
            Task::spawn(ui.ctx(), move || {
                load(&paths).map_err(|error| format!("{error:#}"))
            })
        });
        task.poll();
        // Taken out, so that the rows can change the page.
        let task = self.listing.take();
        match &task {
            None | Some(Task::Running(_)) => {
                ui.spinner();
            }
            Some(Task::Failed) => {
                ui.label("The contacts could not be read.");
            }
            Some(Task::Done(Err(error))) => {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
            Some(Task::Done(Ok(listing))) => {
                self.people(ui, listing, shared);
                self.dialog(ui, listing, shared);
            }
        }
        if self.listing.is_none() {
            self.listing = task;
        }
    }

    /// Opens the dialog for what was started elsewhere, or by dropping a file.
    fn take_request(&mut self, shared: &mut Shared) {
        let Some(request) = shared.take_request(Page::Contacts) else {
            return;
        };
        self.dialog = Some(match request.intent {
            Intent::AddContact => Dialog::add(),
            Intent::ImportContactKey => Dialog::import(None, request.file.as_deref()),
            _ => Dialog::Find(FindForm::new()),
        });
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, format!("{}  Find keys", icon::MAGNIFYING_GLASS), true) {
                self.dialog = Some(Dialog::Find(FindForm::new()));
            }
            if ui
                .button(format!("{}  Import keys", icon::DOWNLOAD_SIMPLE))
                .clicked()
            {
                self.dialog = Some(Dialog::import(None, None));
            }
            if ui
                .button(format!("{}  Add person", icon::USER_PLUS))
                .clicked()
            {
                self.dialog = Some(Dialog::add());
            }
            if ui
                .button(format!("{}  Publish my key", icon::UPLOAD_SIMPLE))
                .clicked()
            {
                self.dialog = Some(Dialog::Publish {
                    chosen: 0,
                    server: String::new(),
                    confirmed: false,
                });
            }
            search_field(ui, &mut self.search);
            if self.work.is_some() {
                ui.spinner();
            }
        });
    }

    fn people(&mut self, ui: &mut Ui, listing: &Listing, shared: &mut Shared) {
        if listing.people.is_empty() {
            card(ui, "No contacts yet", |ui| {
                ui.label("Find the keys of a person, or import a key file.");
            });
            return;
        }
        let search = self.search.to_lowercase();
        let mut found = false;
        for person in &listing.people {
            if matches_search(person, &search) {
                found = true;
                self.row(ui, person, shared);
            }
        }
        if !found {
            ui.label("Nobody matches the search.");
        }
    }

    fn row(&mut self, ui: &mut Ui, person: &Person, shared: &mut Shared) {
        let contact = &person.contact;
        let open = self.selected.as_ref() == Some(&contact.name);
        let name = printable(&contact.name);
        ui.horizontal_wrapped(|ui| {
            let arrow = if open {
                icon::CARET_DOWN
            } else {
                icon::CARET_RIGHT
            };
            let label = RichText::new(format!("{arrow}  {name}")).strong();
            if ui.selectable_label(open, label).clicked() {
                self.selected = (!open).then(|| contact.name.clone());
            }
            ui.label(RichText::new(printable(&contact.addresses.join(", "))).weak());
            let count = |trust| contact.keys.iter().filter(|k| k.trust == trust).count();
            let summary = match (count(Trust::Verified), contact.keys.len()) {
                (_, 0) => "No keys".to_owned(),
                (0, 1) => "1 key, not verified".to_owned(),
                (1, 1) => "1 key, verified".to_owned(),
                (verified, all) => format!("{verified} of {all} keys verified"),
            };
            ui.label(summary);
            if count(Trust::Rejected) > 0 {
                trust_label(ui, Trust::Rejected);
            }
        });
        if open {
            card(ui, &name, |ui| self.details(ui, person, shared));
        }
    }

    fn details(&mut self, ui: &mut Ui, person: &Person, shared: &mut Shared) {
        let contact = &person.contact;
        for row in &person.keys {
            self.key(ui, contact, row, shared);
            ui.separator();
        }
        if person.keys.is_empty() {
            ui.label("There are no keys of this person yet.");
        }
        ui.horizontal_wrapped(|ui| {
            if ui.button(format!("{}  Add key", icon::PLUS)).clicked() {
                self.dialog = Some(Dialog::import(Some(contact.name.clone()), None));
            }
            if ui
                .button(format!("{}  Copy public keys", icon::COPY))
                .clicked()
            {
                match export(&shared.paths, contact) {
                    Ok(text) => {
                        ui.ctx().copy_text(text);
                        shared.notices.success("Public keys copied.");
                    }
                    Err(error) => shared.notices.error(format!("{error:#}")),
                }
            }
            if ui
                .button(format!("{}  Remove person", icon::TRASH))
                .clicked()
            {
                self.dialog = Some(Dialog::Remove {
                    name: contact.name.clone(),
                    key: None,
                });
            }
        });
    }

    fn key(&mut self, ui: &mut Ui, contact: &Contact, row: &KeyRow, shared: &Shared) {
        let key = &row.key;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(key.kind.label()).strong());
            if let Some(strength) = row.strength {
                strength_badge(ui, strength);
            }
            trust_label(ui, key.trust);
        });
        let id = RichText::new(grouped(key)).monospace();
        ui.add(egui::Label::new(id).wrap());
        let mut note = format!("Added on {}", dates::format(key.added));
        if !key.source.is_empty() {
            // Writing to a string cannot fail.
            let _ = write!(note, " from {}", printable(&key.source));
        }
        if row.allowed {
            note += ". In the list of allowed signers";
        }
        ui.label(RichText::new(note + ".").weak());
        if row.deleted {
            let text = "The key itself was deleted from the OpenPGP keys. Import it again to use \
                        it.";
            ui.colored_label(ui.visuals().warn_fg_color, text);
        }
        if row.allowed && key.trust == Trust::Rejected {
            let file = crate::messages::allowed_signers_file(&shared.paths);
            let text = format!(
                "Git still accepts this key. Remove its line from {}.",
                file.display()
            );
            ui.colored_label(ui.visuals().error_fg_color, text);
        }
        ui.horizontal_wrapped(|ui| {
            let idle = self.work.is_none();
            let can_allow = key.kind == Kind::Ssh && !row.allowed;
            if key.trust != Trust::Verified || can_allow {
                let label = if key.trust == Trust::Verified {
                    format!("{}  Allow for git", icon::GIT_COMMIT)
                } else {
                    format!("{}  Verify", icon::SEAL_CHECK)
                };
                if ui.add_enabled(idle, egui::Button::new(label)).clicked() {
                    self.dialog = Some(Dialog::Trust {
                        name: contact.name.clone(),
                        has_address: !contact.addresses.is_empty(),
                        key: key.clone(),
                        confirmed: key.trust == Trust::Verified,
                        sign: key.trust == Trust::Verified,
                    });
                }
            }
            let (label, trust) = match key.trust {
                Trust::Unknown => (format!("{}  Reject", icon::PROHIBIT), Trust::Rejected),
                Trust::Verified | Trust::Rejected => (
                    format!("{}  Take decision back", icon::ARROW_COUNTER_CLOCKWISE),
                    Trust::Unknown,
                ),
            };
            if ui.add_enabled(idle, egui::Button::new(label)).clicked() {
                let paths = shared.paths.clone();
                let (name, id) = (contact.name.clone(), key.id.clone());
                if let Step::Run(work) = run(ui, move || {
                    set_trust(&paths, &name, &id, trust)?;
                    Ok(match trust {
                        Trust::Rejected => "Key rejected. Its signatures now show a warning.",
                        _ => "The key counts as not verified again.",
                    }
                    .to_owned())
                }) {
                    self.work = Some(work);
                }
            }
            if ui.button(format!("{}  Remove key", icon::TRASH)).clicked() {
                self.dialog = Some(Dialog::Remove {
                    name: contact.name.clone(),
                    key: Some(key.clone()),
                });
            }
        });
    }

    fn dialog(&mut self, ui: &Ui, listing: &Listing, shared: &Shared) {
        let Some(dialog) = &mut self.dialog else {
            return;
        };
        let paths = &shared.paths;
        let (dismissed, step) =
            dialog_window(ui.ctx(), "contacts-dialog", 520.0, |ui| match dialog {
                Dialog::Add {
                    name,
                    address,
                    recipient,
                    problem,
                } => add_person(ui, [name, address, recipient], problem, paths),
                Dialog::Import {
                    name,
                    file,
                    text,
                    problem,
                } => import(ui, name.as_deref(), file, text, problem, shared),
                Dialog::Find(form) => find(ui, form, paths),
                Dialog::Preview(preview) => show_preview(ui, preview, paths),
                Dialog::Trust {
                    name,
                    has_address,
                    key,
                    confirmed,
                    sign,
                } => {
                    let marks = [confirmed, sign];
                    verify(ui, name, *has_address, key, marks, paths)
                }
                Dialog::Remove { name, key } => confirm_removal(ui, name, key.as_ref(), paths),
                Dialog::Publish {
                    chosen,
                    server,
                    confirmed,
                } => publish_key(ui, &listing.own, chosen, server, confirmed, paths),
            });
        match step {
            Step::Stay if !dismissed => {}
            Step::Stay | Step::Close => self.dialog = None,
            Step::Run(work) => {
                self.work = Some(work);
                self.dialog = None;
            }
            Step::Next(next) => self.dialog = Some(*next),
        }
    }
}

fn add_person(
    ui: &mut Ui,
    fields: [&mut String; 3],
    problem: &mut Option<String>,
    paths: &Paths,
) -> Step {
    let [name, address, recipient] = fields;
    ui.heading("Add person");
    text_field(ui, "Name", name, "Anna Berg");
    text_field(ui, "Mail address (optional)", address, "anna@example.org");
    let label = "Recipient for age (optional)";
    text_field(ui, label, recipient, "age1pq1…");
    if let Some(problem) = problem {
        ui.colored_label(ui.visuals().error_fg_color, problem.as_str());
    }
    match buttons(ui, "Save person", !name.trim().is_empty()) {
        (true, _) => Step::Close,
        (_, true) => {
            let (paths, name) = (paths.clone(), name.trim().to_owned());
            let given = |text: &str| Some(text.trim().to_owned()).filter(|t| !t.is_empty());
            let addresses: Vec<_> = given(address).into_iter().collect();
            let keys = given(recipient).map(|text| Candidate::age(&text, "typed"));
            let read = || -> Result<_> {
                let keys: Vec<_> = keys.transpose()?.into_iter().collect();
                let suspicious = !warnings(&open_book(&paths)?, &name, &keys).is_empty();
                Ok((keys, suspicious))
            };
            match read() {
                // The user sees the warning there, and has to agree.
                Ok((keys, true)) => {
                    let mut preview = Preview::new(keys, &paths, Some(name));
                    preview.addresses = addresses;
                    Step::Next(Box::new(Dialog::Preview(preview)))
                }
                Ok((keys, false)) => run(ui, move || {
                    add(&paths, &name, &addresses, &keys, &[])?;
                    Ok(format!("Saved {name}."))
                }),
                Err(error) => {
                    *problem = Some(format!("{error:#}"));
                    Step::Stay
                }
            }
        }
        _ => Step::Stay,
    }
}

fn import(
    ui: &mut Ui,
    name: Option<&str>,
    file: &mut FileField,
    text: &mut String,
    problem: &mut Option<String>,
    shared: &Shared,
) -> Step {
    match name {
        Some(name) => ui.heading(format!("Add a key of {}", printable(name))),
        None => ui.heading("Import keys"),
    };
    ui.label("OpenPGP keys, SSH public keys, and recipients for age.");
    file.show(ui, "Key file", "/path/to/key", shared);
    let caption = ui.label("Or paste the keys");
    egui::ScrollArea::vertical()
        .max_height(140.0)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(text)
                    .code_editor()
                    .desired_width(f32::INFINITY)
                    .desired_rows(5),
            )
            .labelled_by(caption.id);
        });
    if let Some(problem) = problem {
        ui.colored_label(ui.visuals().error_fg_color, problem.as_str());
    }
    match buttons(ui, "Continue", !file.is_empty() || !text.trim().is_empty()) {
        (true, _) => Step::Close,
        (_, true) => {
            let read = || {
                if text.trim().is_empty() {
                    let path = file.path();
                    let data = std::fs::read(&path)
                        .with_context(|| format!("cannot read {}", path.display()))?;
                    read_candidates(&data, &path.display().to_string())
                } else {
                    read_candidates(text.as_bytes(), "pasted text")
                }
            };
            match read() {
                Ok(keys) => {
                    let preview = Preview::new(keys, &shared.paths, name.map(str::to_owned));
                    Step::Next(Box::new(Dialog::Preview(preview)))
                }
                Err(error) => {
                    *problem = Some(format!("{error:#}"));
                    Step::Stay
                }
            }
        }
        _ => Step::Stay,
    }
}

fn find(ui: &mut Ui, form: &mut FindForm, paths: &Paths) -> Step {
    if let Some(task) = &mut form.running {
        task.poll();
        match form.running.take() {
            Some(Task::Done(Ok(keys))) => {
                let preview = Preview::new(keys, paths, None);
                return Step::Next(Box::new(Dialog::Preview(preview)));
            }
            Some(Task::Done(Err(problem))) => form.problem = Some(problem),
            Some(Task::Failed) => form.problem = Some("The search failed.".to_owned()),
            running => form.running = running,
        }
    }
    ui.heading("Find keys");
    let caption = ui.label("What to look for");
    ComboBox::from_id_salt("place")
        .selected_text(form.place.label())
        .width(320.0)
        .show_ui(ui, |ui| {
            for place in Place::ALL {
                if ui
                    .selectable_value(&mut form.place, place, place.label())
                    .clicked()
                {
                    form.server = match place {
                        Place::Forge => String::new(),
                        _ => keyserver::DEFAULT.to_owned(),
                    };
                }
            }
        })
        .response
        .labelled_by(caption.id);
    if matches!(form.place, Place::Keyserver | Place::Forge) {
        text_field(ui, "Server", &mut form.server, "git.example.org");
    }
    let (label, hint) = form.place.query();
    text_field(ui, label, &mut form.query, hint);
    let search = form.search();
    let servers = search.as_ref().map(Search::servers);
    match &servers {
        Ok(Ok(servers)) => {
            let text = format!("This asks {servers}, which will see your internet address.");
            ui.label(RichText::new(text).weak());
        }
        Err(problem) if !form.query.trim().is_empty() => {
            ui.label(RichText::new(problem.to_string()).weak());
        }
        _ => {}
    }
    if let Some(problem) = &form.problem {
        ui.colored_label(ui.visuals().error_fg_color, problem.as_str());
    }
    if form.running.is_some() {
        ui.spinner();
    }
    let ready = search.is_ok() && !form.query.trim().is_empty() && form.running.is_none();
    let clicked = buttons(ui, "Ask the server", ready);
    match (clicked, search) {
        ((true, _), _) => Step::Close,
        ((_, true), Ok(search)) => {
            form.problem = None;
            form.running = Some(Task::spawn(ui.ctx(), move || {
                search.run().map_err(|error| format!("{error:#}"))
            }));
            Step::Stay
        }
        _ => Step::Stay,
    }
}

fn show_candidate(ui: &mut Ui, candidate: &Candidate, chosen: &mut bool, notice: Option<&Notice>) {
    ui.horizontal_wrapped(|ui| {
        let name = candidate.name.as_deref().unwrap_or("Key without a name");
        let label = format!("{}: {}", candidate.key.kind.label(), printable(name));
        ui.checkbox(chosen, RichText::new(label).strong());
        if let Some(strength) = candidate.strength {
            strength_badge(ui, strength);
        }
    });
    let id = RichText::new(grouped(&candidate.key)).monospace();
    ui.add(egui::Label::new(id).wrap());
    if let Some(problem) = &candidate.problem {
        ui.colored_label(ui.visuals().warn_fg_color, problem);
    }
    match notice {
        Some(Notice::Known(text)) => {
            ui.label(RichText::new(text).weak());
        }
        Some(Notice::Warning(text)) => {
            let text = format!("{}  {text}", icon::WARNING);
            ui.colored_label(ui.visuals().error_fg_color, text);
        }
        None => {}
    }
    ui.add_space(6.0);
}

fn show_preview(ui: &mut Ui, preview: &mut Preview, paths: &Paths) -> Step {
    ui.heading("Add these keys?");
    text_field(ui, "Name of the contact", &mut preview.name, "Anna Berg");
    if preview.notices.as_ref().map(|(name, _)| name) != Some(&preview.name) {
        let book = open_book(paths);
        let notices = preview.keys.iter().map(|(candidate, _)| match &book {
            Ok(book) => compare(book, Some(&preview.name), candidate),
            Err(error) => Some(Notice::Warning(format!("{error:#}"))),
        });
        let notices = notices.collect();
        preview.notices = Some((preview.name.clone(), notices));
        preview.confirmed = false;
    }
    let notices = preview
        .notices
        .as_ref()
        .map_or(&[][..], |(_, notices)| notices);
    ui.add_space(4.0);
    egui::ScrollArea::vertical()
        .max_height(360.0)
        .show(ui, |ui| {
            for ((candidate, chosen), notice) in preview.keys.iter_mut().zip(notices) {
                show_candidate(ui, candidate, chosen, notice.as_ref());
            }
        });
    let suspicious = preview
        .keys
        .iter()
        .zip(notices)
        .any(|((_, chosen), notice)| *chosen && matches!(notice, Some(Notice::Warning(_))));
    if suspicious {
        let text = "I know why this key is different, and want to add it";
        ui.checkbox(&mut preview.confirmed, text);
    }
    let chosen = preview.keys.iter().any(|(_, chosen)| *chosen);
    let ready = chosen && !preview.name.trim().is_empty() && (!suspicious || preview.confirmed);
    match buttons(ui, "Add to contacts", ready) {
        (true, _) => Step::Close,
        (_, true) => {
            let (paths, name) = (paths.clone(), preview.name.trim().to_owned());
            let keys = preview.keys.iter().filter(|(_, chosen)| *chosen);
            let keys: Vec<_> = keys.map(|(candidate, _)| candidate.clone()).collect();
            let shown = preview.keys.iter().zip(notices);
            let accepted: Vec<_> = shown
                .filter_map(|((_, chosen), notice)| match notice {
                    Some(Notice::Warning(text)) if *chosen => Some(text.clone()),
                    _ => None,
                })
                .collect();
            let addresses = preview.addresses.clone();
            run(ui, move || {
                add(&paths, &name, &addresses, &keys, &accepted)?;
                Ok(format!(
                    "Saved the keys of {name}. Compare the fingerprint with them, then choose \
                     Verify."
                ))
            })
        }
        _ => Step::Stay,
    }
}

fn verify(
    ui: &mut Ui,
    name: &str,
    has_address: bool,
    key: &ContactKey,
    [confirmed, sign]: [&mut bool; 2],
    paths: &Paths,
) -> Step {
    let shown = printable(name);
    let is_new = key.trust != Trust::Verified;
    ui.heading(format!("Is this the key of {shown}?"));
    ui.label(format!(
        "Compare every character with {shown}, in person or by phone. A mail is not enough, \
         because an attacker could have changed it."
    ));
    ui.add_space(4.0);
    let id = RichText::new(grouped(key)).monospace().size(16.0);
    ui.add(egui::Label::new(id).wrap());
    ui.add_space(4.0);
    if is_new {
        let text = format!("{shown} confirmed exactly this fingerprint to me");
        ui.checkbox(confirmed, text);
    }
    if key.kind == Kind::Ssh {
        let text = "Also accept its signatures in git and ssh-keygen (allowed_signers)";
        ui.add_enabled(has_address, egui::Checkbox::new(sign, text));
        if !has_address {
            ui.label(RichText::new("This needs a mail address of the person.").weak());
        }
    }
    let ready = *confirmed && (is_new || *sign && has_address);
    let label = if is_new { "Trust this key" } else { "Allow" };
    match buttons(ui, label, ready) {
        (true, _) => Step::Close,
        (_, true) => {
            let (paths, name, id) = (paths.clone(), name.to_owned(), key.id.clone());
            let sign = *sign && has_address;
            run(ui, move || {
                set_trust(&paths, &name, &id, Trust::Verified)?;
                if sign {
                    allow_signing(&paths, &name, &id)?;
                }
                Ok(format!("The key of {name} is trusted now."))
            })
        }
        _ => Step::Stay,
    }
}

fn confirm_removal(ui: &mut Ui, name: &str, key: Option<&ContactKey>, paths: &Paths) -> Step {
    let shown = printable(name);
    match key {
        Some(key) => {
            ui.heading(format!("Remove this key of {shown}?"));
            let id = RichText::new(grouped(key)).monospace();
            ui.add(egui::Label::new(id).wrap());
        }
        None => {
            ui.heading(format!("Remove {shown}?"));
        }
    }
    ui.label(
        "This also forgets whether you trust the key. OpenPGP keys stay on the page OpenPGP keys.",
    );
    match buttons(ui, "Remove", true) {
        (true, _) => Step::Close,
        (_, true) => {
            let (paths, name) = (paths.clone(), name.to_owned());
            let id = key.map(|key| key.id.clone());
            run(ui, move || {
                remove(&paths, &name, id.as_deref())?;
                Ok(match id {
                    Some(_) => format!("Removed a key of {name}."),
                    None => format!("Removed {name}."),
                })
            })
        }
        _ => Step::Stay,
    }
}

fn publish_key(
    ui: &mut Ui,
    own: &[KeyEntry],
    chosen: &mut usize,
    server: &mut String,
    confirmed: &mut bool,
    paths: &Paths,
) -> Step {
    ui.heading("Publish my key");
    let Some(key) = own.get(*chosen) else {
        ui.label("You have no OpenPGP key yet. Create one on the page OpenPGP keys.");
        return match buttons(ui, "Publish", false) {
            (true, _) => Step::Close,
            _ => Step::Stay,
        };
    };
    let label = |key: &KeyEntry| {
        let id = &key.info.fingerprint;
        format!(
            "{} ({})",
            printable(key.info.name()),
            &id[..id.len().min(8)]
        )
    };
    let before = (*chosen, server.clone());
    let caption = ui.label("Key");
    ComboBox::from_id_salt("own-key")
        .selected_text(label(key))
        .width(420.0)
        .show_ui(ui, |ui| {
            for (index, key) in own.iter().enumerate() {
                ui.selectable_value(chosen, index, label(key));
            }
        })
        .response
        .labelled_by(caption.id);
    text_field(ui, "Server", server, keyserver::DEFAULT);
    if before != (*chosen, server.clone()) {
        // The user agreed to something else.
        *confirmed = false;
    }
    ui.label(
        "Everyone can then see the names and addresses on the key. This cannot be undone; you can \
         only revoke the key. Not every server accepts post-quantum keys yet.",
    );
    let parsed = server.parse::<km_discovery::server::Server>();
    let name = parsed
        .as_ref()
        .map_or_else(|_| "the server".to_owned(), ToString::to_string);
    let text = format!("Send this key to {name} and publish it there");
    ui.checkbox(confirmed, text);
    let clicked = buttons(ui, "Publish", *confirmed && parsed.is_ok());
    match (clicked, parsed) {
        ((true, _), _) => Step::Close,
        ((_, true), Ok(server)) => {
            let (paths, id) = (paths.clone(), key.info.fingerprint.clone());
            run(ui, move || {
                publish(&paths, &server, &id)?;
                Ok(format!(
                    "{server} accepted the key. It may ask you by mail to confirm your address."
                ))
            })
        }
        _ => Step::Stay,
    }
}
