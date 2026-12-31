//! Other people, their keys, and whom to trust.

use super::parts::{FileField, danger_button, danger_zone, identifier};
use super::{Page, Shared};
use crate::contacts::{
    Candidate, Notice, Search, add, allow_signing, compare, export, grouped, is_allowed_signer,
    open_book, publish, read_candidates, remove, set_trust, warnings,
};
use crate::dates;
use crate::gui::browser::{Badge, Browser, Entry, Group, Place, card_actions, line, view_switch};
use crate::gui::commands::Intent;
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    badge, buttons, callout, card, delete_buttons, description, description_text, field_width,
    item_text, item_title, labelled, loaded, page_header, primary_button, search_field,
    section_gap, strength_badge, symbol_button, text_field,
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
enum SearchIn {
    #[default]
    Directory,
    Keyserver,
    GitHub,
    GitLab,
    Forge,
}

impl SearchIn {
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
    place: SearchIn,
    query: String,
    server: String,
    running: Option<Task<Result<Vec<Candidate>, String>>>,
    problem: Option<String>,
}

impl FindForm {
    fn new() -> Self {
        Self {
            place: SearchIn::default(),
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
            SearchIn::Directory if !query.contains('@') => bail!("Enter a mail address."),
            SearchIn::Directory => Search::new(query, None),
            SearchIn::Keyserver => Search::new(query, Some(self.server.parse()?)),
            SearchIn::GitHub => account(GITHUB),
            SearchIn::GitLab => account(GITLAB),
            SearchIn::Forge => account(&self.server),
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

/// How many keys of a person are on the card. The details show all of them.
const KEYS_ON_CARD: usize = 3;

#[derive(Default)]
pub struct Contacts {
    listing: Option<Task<Result<Listing, String>>>,
    search: String,
    browser: Browser,
    dialogs: Dialogs<Dialog>,
}

/// Starts work that ends with a message.
fn run(ui: &Ui, work: impl FnOnce() -> Result<String> + Send + 'static) -> Step {
    Step::Run(Task::action(ui.ctx(), move || {
        work().map_err(|error| format!("{error:#}"))
    }))
}

/// What the user decided about a key.
fn trust_badge(trust: Trust) -> Badge {
    let (tone, why) = match trust {
        Trust::Unknown => (Tone::Warning, "Nobody has checked whose key this is"),
        Trust::Verified => (Tone::Good, "You compared the fingerprint with the owner"),
        Trust::Rejected => (Tone::Error, "This key must not be used"),
    };
    Badge::new(tone, trust.label(), why)
}

/// What the user decided about all keys of a person.
fn badges(keys: &[ContactKey]) -> Vec<Badge> {
    let count = |trust| keys.iter().filter(|key| key.trust == trust).count();
    let (verified, unknown) = (count(Trust::Verified), count(Trust::Unknown));
    let mut badges = Vec::new();
    if keys.is_empty() {
        let why = "There are no keys of this person yet";
        badges.push(Badge::new(Tone::Neutral, "No keys", why));
    } else if verified == keys.len() {
        badges.push(trust_badge(Trust::Verified));
    } else if verified > 0 {
        let text = format!("{verified} of {} verified", keys.len());
        let why = "Nobody has checked whose the other keys are, or you rejected them";
        badges.push(Badge::new(Tone::Warning, text, why));
    } else if unknown > 0 {
        badges.push(trust_badge(Trust::Unknown));
    }
    if count(Trust::Rejected) > 0 {
        badges.push(trust_badge(Trust::Rejected));
    }
    badges
}

fn entry(person: &Person) -> Entry {
    let contact = &person.contact;
    let count = match contact.keys.len() {
        0 => None,
        1 => Some("1 key".to_owned()),
        count => Some(format!("{count} keys")),
    };
    let addresses = contact.addresses.iter().map(|address| printable(address));
    Entry {
        id: contact.name.clone(),
        title: printable(&contact.name),
        subtitle: addresses.chain(count).collect::<Vec<_>>().join(" · "),
        badges: badges(&contact.keys),
        action: None,
    }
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

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if self.dialogs.collect(&mut shared.notices) {
            self.listing = None;
            if let Some(Dialog::Preview(preview)) = self.dialogs.current() {
                // The contacts may have changed.
                preview.notices = None;
            }
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Contacts",
            "Trust a key only after you compared its fingerprint with the owner.",
        );
        self.take_request(shared);
        self.toolbar(ui, shared);
        let paths = shared.paths.clone();
        // Taken out, so that the details can change the page.
        let mut task = self.listing.take().unwrap_or_else(|| {
            Task::spawn(ui.ctx(), move || {
                load(&paths).map_err(|error| format!("{error:#}"))
            })
        });
        if let Some(listing) = loaded(ui, &mut task, "The contacts could not be read.") {
            self.people(ui, listing, shared);
            self.dialog(ui, listing, shared);
        }
        self.listing = Some(task);
    }

    /// Opens the dialog for what was started elsewhere, or by dropping a file.
    fn take_request(&mut self, shared: &mut Shared) {
        let Some(request) = shared.take_request(Page::Contacts) else {
            return;
        };
        self.dialogs.open(match request.intent {
            Intent::AddContact => Dialog::add(),
            Intent::ImportContactKey => Dialog::import(None, request.file.as_deref()),
            _ => Dialog::Find(FindForm::new()),
        });
    }

    fn toolbar(&mut self, ui: &mut Ui, shared: &mut Shared) {
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, format!("{}  Find keys", icon::MAGNIFYING_GLASS), true) {
                self.dialogs.open(Dialog::Find(FindForm::new()));
            }
            if ui
                .button(format!("{}  Import keys", icon::DOWNLOAD_SIMPLE))
                .clicked()
            {
                self.dialogs.open(Dialog::import(None, None));
            }
            if ui
                .button(format!("{}  Add person", icon::USER_PLUS))
                .clicked()
            {
                self.dialogs.open(Dialog::add());
            }
            if ui
                .button(format!("{}  Publish my key", icon::UPLOAD_SIMPLE))
                .clicked()
            {
                self.dialogs.open(Dialog::Publish {
                    chosen: 0,
                    server: String::new(),
                    confirmed: false,
                });
            }
            search_field(ui, &mut self.search);
            view_switch(ui, &mut shared.settings.lists.view);
            if self.dialogs.is_working() {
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
        let found = listing.people.iter();
        let found = found.filter(|person| matches_search(person, &search));
        let groups = [Group {
            title: String::new(),
            entries: found.map(entry).collect(),
        }];
        if groups.iter().all(|group| group.entries.is_empty()) {
            description(ui, "Nobody matches the search.");
            return;
        }
        let view = shared.settings.lists.view;
        let mut browser = std::mem::take(&mut self.browser);
        browser.show(ui, view, &groups, |ui, name, place| {
            let mut people = listing.people.iter();
            if let Some(person) = people.find(|person| person.contact.name == name) {
                match place {
                    Place::Card => self.card(ui, person, shared),
                    Place::Details => self.details(ui, person, shared),
                }
            }
        });
        self.browser = browser;
    }

    fn details(&mut self, ui: &mut Ui, person: &Person, shared: &mut Shared) {
        let contact = &person.contact;
        if !contact.addresses.is_empty() {
            description(ui, printable(&contact.addresses.join(", ")));
        }
        ui.horizontal_wrapped(|ui| self.buttons(ui, contact, shared));
        if person.keys.is_empty() {
            ui.label("There are no keys of this person yet.");
        }
        for row in &person.keys {
            section_gap(ui);
            ui.push_id(&row.key.id, |ui| self.key(ui, contact, row, shared));
        }
        danger_zone(ui, |ui| self.removal(ui, contact));
    }

    /// The first keys with their actions, and those for the person.
    fn card(&mut self, ui: &mut Ui, person: &Person, shared: &mut Shared) {
        let contact = &person.contact;
        for row in person.keys.iter().take(KEYS_ON_CARD) {
            ui.push_id(&row.key.id, |ui| {
                let text = format!("{}  {}", row.key.kind.label(), grouped(&row.key));
                line(ui, description_text(text));
                ui.horizontal_wrapped(|ui| {
                    let trust = trust_badge(row.key.trust);
                    // With a single key, the person has the same one.
                    if person.keys.len() > 1 {
                        badge(ui, trust.tone, &trust.text).on_hover_text(trust.explanation);
                    }
                    self.key_buttons(ui, contact, row, shared);
                });
            });
        }
        let more = person.keys.len().saturating_sub(KEYS_ON_CARD);
        if more > 0 {
            description(ui, format!("and {more} more"));
        }
        card_actions(ui, |ui| {
            self.buttons(ui, contact, shared);
            self.removal(ui, contact);
        });
    }

    fn buttons(&mut self, ui: &mut Ui, contact: &Contact, shared: &mut Shared) {
        if ui.button(format!("{}  Add key", icon::PLUS)).clicked() {
            self.dialogs
                .open(Dialog::import(Some(contact.name.clone()), None));
        }
        let copy = egui::Button::new(format!("{}  Copy public keys", icon::COPY));
        if ui.add(copy).clicked() {
            match export(&shared.paths, contact) {
                Ok(text) => {
                    ui.ctx().copy_text(text);
                    shared.notices.success("Public keys copied.");
                }
                Err(error) => shared.notices.error(format!("{error:#}")),
            }
        }
    }

    fn removal(&mut self, ui: &mut Ui, contact: &Contact) {
        if danger_button(ui, format!("{}  Remove person", icon::USER_MINUS)).clicked() {
            self.dialogs.open(Dialog::Remove {
                name: contact.name.clone(),
                key: None,
            });
        }
    }

    fn key(&mut self, ui: &mut Ui, contact: &Contact, row: &KeyRow, shared: &Shared) {
        let key = &row.key;
        ui.horizontal_wrapped(|ui| {
            item_title(ui, key.kind.label());
            if let Some(strength) = row.strength {
                strength_badge(ui, strength);
            }
            let trust = trust_badge(key.trust);
            badge(ui, trust.tone, &trust.text).on_hover_text(trust.explanation);
        });
        identifier(ui, grouped(key));
        let mut note = format!("Added on {}", dates::format(key.added));
        if !key.source.is_empty() {
            // Writing to a string cannot fail.
            let _ = write!(note, " from {}", printable(&key.source));
        }
        if row.allowed {
            note += ". In the list of allowed signers";
        }
        description(ui, note + ".");
        if row.deleted {
            let text = "The key itself was deleted from the OpenPGP keys. Import it again to use \
                        it.";
            callout(ui, Tone::Warning, text);
        }
        if row.allowed && key.trust == Trust::Rejected {
            let file = crate::messages::allowed_signers_file(&shared.paths);
            let text = format!(
                "Git still accepts this key. Remove its line from {}.",
                file.display()
            );
            callout(ui, Tone::Error, &text);
        }
        ui.horizontal_wrapped(|ui| self.key_buttons(ui, contact, row, shared));
    }

    fn key_buttons(&mut self, ui: &mut Ui, contact: &Contact, row: &KeyRow, shared: &Shared) {
        let key = &row.key;
        let idle = !self.dialogs.is_working();
        let can_allow = key.kind == Kind::Ssh && !row.allowed;
        if key.trust != Trust::Verified || can_allow {
            let label = if key.trust == Trust::Verified {
                format!("{}  Allow for git", icon::GIT_COMMIT)
            } else {
                format!("{}  Verify", icon::SEAL_CHECK)
            };
            if ui.add_enabled(idle, egui::Button::new(label)).clicked() {
                self.dialogs.open(Dialog::Trust {
                    name: contact.name.clone(),
                    has_address: !contact.addresses.is_empty(),
                    key: key.clone(),
                    confirmed: key.trust == Trust::Verified,
                    sign: key.trust == Trust::Verified,
                });
            }
        }
        let (symbol, label, trust) = match key.trust {
            Trust::Unknown => (icon::PROHIBIT, "Reject", Trust::Rejected),
            Trust::Verified | Trust::Rejected => (
                icon::ARROW_COUNTER_CLOCKWISE,
                "Take decision back",
                Trust::Unknown,
            ),
        };
        if symbol_button(ui, idle, symbol, label).clicked() {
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
                self.dialogs.run(work);
            }
        }
        if danger_button(ui, format!("{}  Remove key", icon::TRASH)).clicked() {
            self.dialogs.open(Dialog::Remove {
                name: contact.name.clone(),
                key: Some(key.clone()),
            });
        }
    }

    fn dialog(&mut self, ui: &Ui, listing: &Listing, shared: &Shared) {
        let paths = &shared.paths;
        self.dialogs
            .show(ui.ctx(), "contacts-dialog", 520.0, |ui, dialog| {
                let step = match dialog {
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
                };
                match step {
                    Step::Stay => Action::None,
                    Step::Close => Action::Close,
                    Step::Run(work) => Action::Run(work),
                    Step::Next(next) => {
                        *dialog = *next;
                        Action::Next
                    }
                }
            });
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
        callout(ui, Tone::Error, problem);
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
    description(ui, "OpenPGP keys, SSH public keys, and recipients for age.");
    file.show(ui, "Key file", "/path/to/key", shared);
    labelled(ui, "Or paste the keys", |ui| {
        let area = egui::ScrollArea::vertical().max_height(140.0);
        let area = area.show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(text)
                    .code_editor()
                    .desired_width(f32::INFINITY)
                    .desired_rows(5),
            )
        });
        area.inner
    });
    if let Some(problem) = problem {
        callout(ui, Tone::Error, problem);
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
    labelled(ui, "What to look for", |ui| {
        let field = ComboBox::from_id_salt("place").selected_text(form.place.label());
        let field = field.width(field_width(ui)).show_ui(ui, |ui| {
            for place in SearchIn::ALL {
                if ui
                    .selectable_value(&mut form.place, place, place.label())
                    .clicked()
                {
                    form.server = match place {
                        SearchIn::Forge => String::new(),
                        _ => keyserver::DEFAULT.to_owned(),
                    };
                }
            }
        });
        field.response
    });
    if matches!(form.place, SearchIn::Keyserver | SearchIn::Forge) {
        text_field(ui, "Server", &mut form.server, "git.example.org");
    }
    let (label, hint) = form.place.query();
    text_field(ui, label, &mut form.query, hint);
    let search = form.search();
    let servers = search.as_ref().map(Search::servers);
    match &servers {
        Ok(Ok(servers)) => {
            let text = format!("This asks {servers}, which will see your internet address.");
            description(ui, text);
        }
        Err(problem) if !form.query.trim().is_empty() => {
            description(ui, problem.to_string());
        }
        _ => {}
    }
    if let Some(problem) = &form.problem {
        callout(ui, Tone::Error, problem);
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
        ui.checkbox(chosen, item_text(label));
        if let Some(strength) = candidate.strength {
            strength_badge(ui, strength);
        }
    });
    identifier(ui, grouped(&candidate.key));
    if let Some(problem) = &candidate.problem {
        callout(ui, Tone::Warning, problem);
    }
    match notice {
        Some(Notice::Known(text)) => {
            description(ui, text);
        }
        Some(Notice::Warning(text)) => callout(ui, Tone::Error, text),
        None => {}
    }
    section_gap(ui);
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
    section_gap(ui);
    let id = RichText::new(grouped(key)).monospace().size(16.0);
    ui.add(egui::Label::new(id).wrap());
    section_gap(ui);
    if is_new {
        let text = format!("{shown} confirmed exactly this fingerprint to me");
        ui.checkbox(confirmed, text);
    }
    if key.kind == Kind::Ssh {
        let text = "Also accept its signatures in git and ssh-keygen (allowed_signers)";
        ui.add_enabled(has_address, egui::Checkbox::new(sign, text));
        if !has_address {
            description(ui, "This needs a mail address of the person.");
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
            identifier(ui, grouped(key));
        }
        None => {
            ui.heading(format!("Remove {shown}?"));
        }
    }
    ui.label(
        "This also forgets whether you trust the key. OpenPGP keys stay on the page OpenPGP keys.",
    );
    match delete_buttons(ui, "Remove", true) {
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
    labelled(ui, "Key", |ui| {
        let field = ComboBox::from_id_salt("own-key").selected_text(label(key));
        let field = field.width(field_width(ui)).truncate();
        let field = field.show_ui(ui, |ui| {
            for (index, key) in own.iter().enumerate() {
                ui.selectable_value(chosen, index, label(key));
            }
        });
        field.response
    });
    text_field(ui, "Server", server, keyserver::DEFAULT);
    if before != (*chosen, server.clone()) {
        // The user agreed to something else.
        *confirmed = false;
    }
    let text = "Everyone can then see the names and addresses on the key. This cannot be undone; \
                you can only revoke the key. Not every server accepts post-quantum keys yet.";
    callout(ui, Tone::Warning, text);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::testing::{open, wait};
    use egui::Role;
    use egui_kittest::kittest::Queryable;
    use km_core::algorithm::SshAlgorithm;

    /// Stores a person with an SSH key, and returns the fingerprint.
    fn meet(paths: &Paths, name: &str, address: &str) -> String {
        let key = km_ssh::key::generate(SshAlgorithm::Ed25519, name, None).unwrap();
        let line = key.public_key().to_openssh().unwrap();
        let found = read_candidates(line.as_bytes(), "file").unwrap();
        add(paths, name, &[address.to_owned()], &found, &[]).unwrap();
        found[0].key.id.clone()
    }

    fn keys(trust: &[Trust]) -> Vec<ContactKey> {
        let key = km_ssh::key::generate(SshAlgorithm::Ed25519, "", None).unwrap();
        let line = key.public_key().to_openssh().unwrap();
        let found = read_candidates(line.as_bytes(), "file").unwrap();
        let with = |trust: &Trust| {
            let mut key = found[0].key.clone();
            key.trust = *trust;
            key
        };
        trust.iter().map(with).collect()
    }

    #[test]
    fn only_a_person_whose_keys_are_all_verified_looks_good() {
        use Trust::{Rejected, Unknown, Verified};
        for (trust, texts) in [
            (&[][..], &["No keys"][..]),
            (&[Verified, Verified], &["Verified"]),
            (&[Unknown], &["Not verified"]),
            (&[Verified, Unknown], &["1 of 2 verified"]),
            (&[Verified, Rejected], &["1 of 2 verified", "Rejected"]),
            (&[Unknown, Rejected], &["Not verified", "Rejected"]),
            (&[Rejected], &["Rejected"]),
        ] {
            let badges = badges(&keys(trust));
            let found: Vec<_> = badges.iter().map(|badge| badge.text.as_str()).collect();
            assert_eq!(found, texts);
            let is_good = badges.iter().any(|badge| badge.tone == Tone::Good);
            assert_eq!(is_good, texts == ["Verified"], "{texts:?}");
        }
    }

    #[test]
    fn details_show_the_keys_of_the_selected_person() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let anna = meet(&paths, "Anna", "anna@example.org");
        let ben = meet(&paths, "Ben", "ben@example.org");
        set_trust(&paths, "Ben", &ben, Trust::Verified).unwrap();
        let mut harness = open(Page::Contacts, paths);
        let button = Role::Button;
        wait(&mut harness, |h| {
            h.query_by_role_and_label(button, "Ben").is_some()
        });
        harness.get_by_role_and_label(button, "Anna").click();
        harness.run_steps(3);
        assert!(harness.query_by_label(&anna).is_some());
        assert!(harness.query_by_label(&ben).is_none());
        assert!(harness.query_by_label_contains("  Verify").is_some());
        harness.get_by_role_and_label(button, "Ben").click();
        harness.run_steps(3);
        assert!(harness.query_by_label(&anna).is_none());
        assert!(harness.query_by_label(&ben).is_some());
        assert!(harness.query_by_label_contains("  Verify").is_none());
    }
}
