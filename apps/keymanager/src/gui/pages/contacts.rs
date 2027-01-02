//! Other people, their keys, and whom to trust.

use super::parts::{FileField, danger_button, danger_zone, identifier};
use super::{Page, Shared};
use crate::contacts::{
    Candidate, Notice, Search, accepting_lists, add, allow_signing, compare, export, grouped,
    is_allowed_signer, open_book, publish, read_candidates, remove, set_trust, warnings,
};
use crate::dates;
use crate::gui::browser::{Badge, Browser, Entry, Group, Place, card_actions, line, view_switch};
use crate::gui::commands::Intent;
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    badge, buttons, callout, card, columns, delete_buttons, description, description_text,
    field_width, item_text, item_title, labelled, page_header, primary_button, search_field,
    section_gap, strength_badge, symbol_button, text_field, working,
};
use crate::gui::worker::{Latest, Task, Work};
use crate::messages::printable;
use anyhow::{Context as _, Result, bail};
use egui::{ComboBox, RichText, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::Strength;
use km_discovery::contacts::{Book, Contact, ContactKey, Kind, Trust};
use km_discovery::forge::{GITHUB, GITLAB};
use km_discovery::keyserver;
use km_pgp::store::{KeyEntry, KeyStore};
use km_platform::paths::Paths;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A key with what other parts of the application know about it.
#[derive(Clone)]
struct KeyRow {
    key: ContactKey,
    strength: Option<Strength>,
    /// Whether git and `ssh-keygen` accept signatures by it.
    allowed: bool,
    /// The lists because of which git accepts it although the user rejected it.
    still_in: Vec<PathBuf>,
    /// Whether an OpenPGP key was deleted on its own page.
    deleted: bool,
}

struct Person {
    contact: Contact,
    keys: Vec<KeyRow>,
}

struct Listing {
    /// The contacts as they are stored, or why they cannot be read.
    book: Result<Arc<Book>, String>,
    people: Vec<Person>,
    /// OpenPGP keys of the user, or why they cannot be read.
    own: Result<Vec<KeyEntry>, String>,
}

fn load(paths: &Paths) -> Listing {
    let book = open_book(paths).map(Arc::new);
    let own = KeyStore::new(paths.openpgp()).list();
    let is_complete = own.is_ok();
    let all = own.as_ref().map_or(&[][..], |list| &list.keys);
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
            still_in: if key.trust == Trust::Rejected {
                accepting_lists(paths, std::slice::from_ref(key))
            } else {
                Vec::new()
            },
            deleted: key.kind == Kind::OpenPgp && is_complete && !strengths.contains_key(&key.id),
            key: key.clone(),
        }
    };
    let contacts = book.as_ref().map_or(&[][..], |book| book.contacts());
    let people = contacts.iter().map(|contact| Person {
        keys: contact.keys.iter().map(row).collect(),
        contact: contact.clone(),
    });
    let people = people.collect();
    let mine = all.iter().filter(|key| key.own).cloned().collect();
    Listing {
        people,
        own: own.map(|_| mine).map_err(|error| error.to_string()),
        book: book.map_err(|error| format!("{error:#}")),
    }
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
    /// Whether the name is from the key. A contact with the same address may have another.
    is_suggested: bool,
    /// Addresses that the user typed.
    addresses: Vec<String>,
    keys: Vec<(Candidate, bool)>,
    /// The contacts and the name for which the notices were made.
    compared: Option<(Arc<Book>, String)>,
    /// What to say about each key.
    notices: Vec<Option<Notice>>,
    confirmed: bool,
}

impl Preview {
    fn new(candidates: Vec<Candidate>, name: Option<String>) -> Self {
        // Different OpenPGP keys for one address: the user has to choose.
        let several = candidates
            .iter()
            .filter(|c| c.key.kind == Kind::OpenPgp)
            .count()
            > 1;
        let suggested = || candidates.first().map(Candidate::suggested_name);
        Self {
            is_suggested: name.is_none(),
            name: name.or_else(suggested).unwrap_or_default(),
            addresses: Vec::new(),
            keys: candidates
                .into_iter()
                .map(|candidate| (candidate, !several))
                .collect(),
            compared: None,
            notices: Vec::new(),
            confirmed: false,
        }
    }

    /// Compares the keys with the contacts, if one of both has changed.
    fn compare(&mut self, book: &Arc<Book>) {
        let is_same =
            |(old, name): &(Arc<Book>, String)| Arc::ptr_eq(old, book) && *name == self.name;
        if self.compared.as_ref().is_some_and(is_same) {
            return;
        }
        if std::mem::take(&mut self.is_suggested) {
            let mut addresses = self.keys.iter().filter_map(|(key, _)| key.address.as_ref());
            let owner = addresses.next().and_then(|a| book.with_address(a));
            if let Some(owner) = owner {
                self.name.clone_from(&owner.name);
            }
        }
        let keys = self.keys.iter();
        let notices = keys.map(|(key, _)| compare(book, Some(&self.name), key));
        let notices: Vec<_> = notices.collect();
        if notices != self.notices {
            // The user agreed to something else.
            self.confirmed = false;
            self.notices = notices;
        }
        self.compared = Some((book.clone(), self.name.clone()));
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
        reading: Option<Task<Result<Vec<Candidate>, String>>>,
        problem: Option<String>,
    },
    Find(FindForm),
    Preview(Preview),
    Trust {
        name: String,
        /// A mail address for the person, if there is none yet.
        address: Option<String>,
        key: ContactKey,
        confirmed: bool,
        sign: bool,
    },
    Remove {
        name: String,
        key: Option<ContactKey>,
        /// The lists from which git still accepts the keys afterwards.
        lists: Task<Vec<PathBuf>>,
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

    /// Asks before a person, or only one of the keys, is removed.
    fn remove(ui: &Ui, contact: &Contact, key: Option<&ContactKey>, paths: &Paths) -> Self {
        let keys = key.map_or_else(|| contact.keys.clone(), |key| vec![key.clone()]);
        let paths = paths.clone();
        Self::Remove {
            name: contact.name.clone(),
            key: key.cloned(),
            lists: Task::spawn(ui.ctx(), move || accepting_lists(&paths, &keys)),
        }
    }

    /// Asks for keys, of the person with this name if there is one.
    fn import(name: Option<String>, path: Option<&Path>) -> Self {
        let mut file = FileField::default();
        file.path = path.map_or_default(|path| path.display().to_string());
        Self::Import {
            name,
            file,
            text: String::new(),
            reading: None,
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
    listing: Latest<Listing>,
    search: String,
    browser: Browser,
    dialogs: Dialogs<Dialog>,
    /// Whether the user wants the list to be read again.
    reload: bool,
}

/// Starts work that ends with a message.
fn run(ui: &Ui, work: impl FnOnce() -> Result<String> + Send + 'static) -> Step {
    Step::Run(Task::action(ui.ctx(), move || {
        work().map_err(|error| format!("{error:#}"))
    }))
}

/// Says where to remove keys that git accepts whatever the user thinks of them.
fn still_accepted(what: &str, lists: &[PathBuf]) -> String {
    let lists: Vec<_> = lists
        .iter()
        .map(|list| list.display().to_string())
        .collect();
    format!(
        "Git still accepts {what}. Remove its line from {}.",
        lists.join(" and from ")
    )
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
    pub const fn refresh(&mut self) {
        self.listing.refresh();
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if self.dialogs.collect(&mut shared.notices) {
            self.listing.refresh();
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
        // Taken out, so that the details can change the page.
        let mut latest = std::mem::take(&mut self.listing);
        if std::mem::take(&mut self.reload) {
            latest.refresh();
        }
        let (task, _) = latest.get(|| {
            let paths = shared.paths.clone();
            Task::spawn(ui.ctx(), move || load(&paths))
        });
        let listing = match task {
            Task::Done(listing) => Some(&*listing),
            Task::Running(_) => None,
            Task::Failed => {
                callout(ui, Tone::Error, "The contacts could not be read.");
                self.listing = latest;
                return;
            }
        };
        match listing {
            Some(Listing {
                book: Err(error), ..
            }) => callout(ui, Tone::Error, error),
            Some(listing) => self.people(ui, listing, shared),
            None => working(ui, "Reading your contacts"),
        }
        // Also with a damaged list, because not all dialogs need it.
        self.dialog(ui, listing, shared);
        self.listing = latest;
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
            let refresh = format!("{}  Refresh", icon::ARROWS_CLOCKWISE);
            self.reload |= ui.button(refresh).clicked();
            search_field(ui, &mut self.search);
            view_switch(ui, &mut shared.settings.lists.view);
            if self.dialogs.is_working() {
                working(ui, "Working");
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
                    Place::Row => self.row(ui, person, shared),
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
        danger_zone(ui, |ui| self.removal(ui, contact, shared));
    }

    /// All keys beside each other, and the actions for the person.
    fn row(&mut self, ui: &mut Ui, person: &Person, shared: &mut Shared) {
        let contact = &person.contact;
        columns(ui, person.keys.len(), 460.0, |ui, index| {
            let row = &person.keys[index];
            ui.push_id(&row.key.id, |ui| self.key(ui, contact, row, shared));
        });
        card_actions(ui, |ui| {
            self.buttons(ui, contact, shared);
            self.removal(ui, contact, shared);
        });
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
            self.removal(ui, contact, shared);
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

    fn removal(&mut self, ui: &mut Ui, contact: &Contact, shared: &Shared) {
        if danger_button(ui, format!("{}  Remove person", icon::USER_MINUS)).clicked() {
            let dialog = Dialog::remove(ui, contact, None, &shared.paths);
            self.dialogs.open(dialog);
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
        if !row.still_in.is_empty() {
            callout(ui, Tone::Error, &still_accepted("this key", &row.still_in));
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
                    address: contact.addresses.is_empty().then(String::new),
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
            let changed = key.clone();
            if let Step::Run(work) = run(ui, move || {
                set_trust(&paths, &name, &id, trust)?;
                let done = match trust {
                    Trust::Rejected => "Key rejected. Its signatures now show a warning.",
                    _ => "The key counts as not verified again.",
                };
                let lists = accepting_lists(&paths, &[changed]);
                Ok(if lists.is_empty() {
                    done.to_owned()
                } else {
                    format!("{done} {}", still_accepted("this key", &lists))
                })
            }) {
                self.dialogs.run(work);
            }
        }
        if danger_button(ui, format!("{}  Remove key", icon::TRASH)).clicked() {
            let dialog = Dialog::remove(ui, contact, Some(key), &shared.paths);
            self.dialogs.open(dialog);
        }
    }

    /// `listing` is `None` while the contacts are read for the first time.
    fn dialog(&mut self, ui: &Ui, listing: Option<&Listing>, shared: &Shared) {
        let paths = &shared.paths;
        let book = listing.map(|listing| &listing.book);
        self.dialogs
            .show(ui.ctx(), "contacts-dialog", 480.0, |ui, dialog| {
                let step = match dialog {
                    Dialog::Add {
                        name,
                        address,
                        recipient,
                        problem,
                    } => add_person(ui, [name, address, recipient], problem, book, paths),
                    Dialog::Import {
                        name,
                        file,
                        text,
                        reading,
                        problem,
                    } => {
                        let source = (file, text);
                        import(ui, name.as_deref(), source, reading, problem, shared)
                    }
                    Dialog::Find(form) => find(ui, form),
                    Dialog::Preview(preview) => show_preview(ui, preview, book, paths),
                    Dialog::Trust {
                        name,
                        address,
                        key,
                        confirmed,
                        sign,
                    } => {
                        let marks = [confirmed, sign];
                        verify(ui, name, address.as_mut(), key, marks, paths)
                    }
                    Dialog::Remove { name, key, lists } => {
                        confirm_removal(ui, name, key.as_ref(), lists, paths)
                    }
                    Dialog::Publish {
                        chosen,
                        server,
                        confirmed,
                    } => {
                        let own = listing.map(|listing| &listing.own);
                        publish_key(ui, own, chosen, server, confirmed, paths)
                    }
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

/// The contacts, once they were read, or why they cannot be read. Shows progress and
/// problems.
fn known_book<'a>(
    ui: &mut Ui,
    book: Option<&'a Result<Arc<Book>, String>>,
) -> Option<&'a Arc<Book>> {
    match book {
        Some(Ok(book)) => return Some(book),
        Some(Err(problem)) => callout(ui, Tone::Error, problem),
        None => working(ui, "Reading your contacts"),
    }
    None
}

fn add_person(
    ui: &mut Ui,
    fields: [&mut String; 3],
    problem: &mut Option<String>,
    book: Option<&Result<Arc<Book>, String>>,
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
    let book = known_book(ui, book);
    let clicked = buttons(ui, "Save person", !name.trim().is_empty() && book.is_some());
    match (clicked, book) {
        ((true, _), _) => Step::Close,
        ((_, true), Some(book)) => {
            let (paths, name) = (paths.clone(), name.trim().to_owned());
            let given = |text: &str| Some(text.trim().to_owned()).filter(|t| !t.is_empty());
            let addresses: Vec<_> = given(address).into_iter().collect();
            let keys = given(recipient).map(|text| Candidate::age(&text, "typed"));
            let read = || -> Result<_> {
                let keys: Vec<_> = keys.transpose()?.into_iter().collect();
                let suspicious = !warnings(book, &name, &keys).is_empty();
                Ok((keys, suspicious))
            };
            match read() {
                // The user sees the warning there, and has to agree.
                Ok((keys, true)) => {
                    let mut preview = Preview::new(keys, Some(name));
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
    (file, text): (&mut FileField, &mut String),
    reading: &mut Option<Task<Result<Vec<Candidate>, String>>>,
    problem: &mut Option<String>,
    shared: &Shared,
) -> Step {
    match poll(reading) {
        Some(Ok(keys)) => {
            let preview = Preview::new(keys, name.map(str::to_owned));
            return Step::Next(Box::new(Dialog::Preview(preview)));
        }
        Some(Err(error)) => *problem = Some(error),
        None => {}
    }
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
    if reading.is_some() {
        working(ui, "Reading the key");
    }
    let is_given = !file.is_empty() || !text.trim().is_empty();
    match buttons(ui, "Continue", is_given && reading.is_none()) {
        (true, _) => Step::Close,
        (_, true) => {
            let (path, text) = (file.path(), text.clone());
            let read = move || {
                if text.trim().is_empty() {
                    let data = std::fs::read(&path)
                        .with_context(|| format!("cannot read {}", path.display()))?;
                    read_candidates(&data, &path.display().to_string())
                } else {
                    read_candidates(text.as_bytes(), "pasted text")
                }
            };
            *problem = None;
            *reading = Some(Task::spawn(ui.ctx(), move || {
                read().map_err(|error| format!("{error:#}"))
            }));
            Step::Stay
        }
        _ => Step::Stay,
    }
}

/// Takes the keys once they were read or found, or why that failed.
fn poll(
    task: &mut Option<Task<Result<Vec<Candidate>, String>>>,
) -> Option<Result<Vec<Candidate>, String>> {
    task.as_mut()?.poll();
    match task.take() {
        Some(Task::Done(result)) => Some(result),
        Some(Task::Failed) => Some(Err("The keys could not be read.".to_owned())),
        running => {
            *task = running;
            None
        }
    }
}

fn find(ui: &mut Ui, form: &mut FindForm) -> Step {
    match poll(&mut form.running) {
        Some(Ok(keys)) => {
            let preview = Preview::new(keys, None);
            return Step::Next(Box::new(Dialog::Preview(preview)));
        }
        Some(Err(problem)) => form.problem = Some(problem),
        None => {}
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
        working(ui, "Asking the server");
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

/// `is_new` tells that the contact does not have the address on the key yet.
fn show_candidate(
    ui: &mut Ui,
    candidate: &Candidate,
    chosen: &mut bool,
    notice: Option<&Notice>,
    is_new: bool,
) {
    ui.horizontal_wrapped(|ui| {
        let name = candidate.name.as_deref().unwrap_or("Key without a name");
        let label = format!("{}: {}", candidate.key.kind.label(), printable(name));
        ui.checkbox(chosen, item_text(label));
        if let Some(strength) = candidate.strength {
            strength_badge(ui, strength);
        }
    });
    identifier(ui, grouped(&candidate.key));
    if let Some(address) = candidate.address.as_ref().filter(|_| is_new && *chosen) {
        let text = "The contact also gets the mail address on the key: ";
        description(ui, format!("{text}{}", printable(address)));
    }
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

fn show_preview(
    ui: &mut Ui,
    preview: &mut Preview,
    book: Option<&Result<Arc<Book>, String>>,
    paths: &Paths,
) -> Step {
    ui.heading("Add these keys?");
    let typed = text_field(ui, "Name of the contact", &mut preview.name, "Anna Berg");
    preview.is_suggested &= !typed.changed();
    let book = known_book(ui, book);
    if let Some(book) = book {
        preview.compare(book);
    } else {
        preview.notices.resize_with(preview.keys.len(), || None);
    }
    let person = book.and_then(|book| book.named(&preview.name));
    let has_address = |address: &String| {
        let known = person.map_or(&[][..], |person| &person.addresses);
        known
            .iter()
            .any(|known| known.eq_ignore_ascii_case(address))
    };
    let notices = &preview.notices;
    let mut has_changed = false;
    egui::ScrollArea::vertical()
        .max_height(360.0)
        .show(ui, |ui| {
            for ((candidate, chosen), notice) in preview.keys.iter_mut().zip(notices) {
                let is_new = !candidate.address.as_ref().is_some_and(has_address);
                let before = *chosen;
                show_candidate(ui, candidate, chosen, notice.as_ref(), is_new);
                has_changed |= *chosen != before;
            }
        });
    if has_changed {
        // The user agreed to something else.
        preview.confirmed = false;
    }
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
    let is_complete = chosen && !preview.name.trim().is_empty() && book.is_some();
    let ready = is_complete && (!suspicious || preview.confirmed);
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
    address: Option<&mut String>,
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
        ui.checkbox(sign, text);
    }
    let mut new_address = Vec::new();
    if *sign && let Some(address) = address {
        let label = format!("Mail address of {shown}, as in the commits");
        text_field(ui, label.as_str(), address, "anna@example.org");
        description(ui, "Git finds the key by this address.");
        new_address.push(address.trim().to_owned());
    }
    let has_address = new_address.iter().all(|address| address.contains('@'));
    let ready = *confirmed && has_address && (is_new || *sign);
    let label = if is_new { "Trust this key" } else { "Allow" };
    // Enter does nothing, so that nobody trusts a key by accident.
    match delete_buttons(ui, label, ready) {
        (true, _) => Step::Close,
        (_, true) => {
            let (paths, name, id) = (paths.clone(), name.to_owned(), key.id.clone());
            let sign = *sign;
            run(ui, move || {
                if !new_address.is_empty() {
                    add(&paths, &name, &new_address, &[], &[])?;
                }
                let mut done = "Git accepts the signatures by this key now.".to_owned();
                if is_new {
                    set_trust(&paths, &name, &id, Trust::Verified)?;
                    done = format!("The key of {name} is trusted now.");
                }
                if sign && let Some(todo) = allow_signing(&paths, &name, &id)? {
                    done = format!("{done} {todo}");
                }
                Ok(done)
            })
        }
        _ => Step::Stay,
    }
}

fn confirm_removal(
    ui: &mut Ui,
    name: &str,
    key: Option<&ContactKey>,
    lists: &mut Task<Vec<PathBuf>>,
    paths: &Paths,
) -> Step {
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
    lists.poll();
    if let Task::Done(lists) = lists
        && !lists.is_empty()
    {
        // Afterwards, nobody would find the key in this program any more.
        let what = match key {
            Some(_) => "this key",
            None => "a key of this person",
        };
        callout(ui, Tone::Warning, &still_accepted(what, lists));
    }
    let is_checked = !matches!(lists, Task::Running(_));
    match delete_buttons(ui, "Remove", is_checked) {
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
    own: Option<&Result<Vec<KeyEntry>, String>>,
    chosen: &mut usize,
    server: &mut String,
    confirmed: &mut bool,
    paths: &Paths,
) -> Step {
    ui.heading("Publish my key");
    let keys = own.and_then(|own| own.as_deref().ok()).unwrap_or_default();
    let Some(key) = keys.get(*chosen) else {
        match own {
            None => working(ui, "Reading your keys"),
            Some(Err(problem)) => callout(ui, Tone::Error, problem),
            Some(Ok(_)) => {
                ui.label("You have no OpenPGP key yet. Create one on the page OpenPGP keys.");
            }
        }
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
            for (index, key) in keys.iter().enumerate() {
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
    use crate::gui::pages::Pages;
    use crate::gui::pages::testing::{open, wait};
    use egui::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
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

    fn is_open(harness: &Harness<'_, Pages>, title: &str) -> bool {
        harness.query_by_label(title).is_some()
    }

    #[test]
    fn dialogs_work_with_a_damaged_list_and_while_it_is_read_again() {
        let shows =
            |h: &Harness<'_, Pages>, text: &str| h.query_all_by_label(text).next().is_some();
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        meet(&paths, "Anna", "anna@example.org");
        let mut harness = open(Page::Contacts, paths.clone());
        wait(&mut harness, |h| {
            h.query_by_role_and_label(Role::Button, "Anna").is_some()
        });
        harness.get_by_label_contains("  Add person").click();
        harness.run_steps(3);
        for _ in 0..5 {
            harness.state_mut().contacts.refresh();
            harness.run_steps(1);
            assert!(is_open(&harness, "Mail address (optional)"));
            assert!(shows(&harness, "Anna"));
        }
        std::fs::write(crate::contacts::book_file(&paths), "{").unwrap();
        harness.state_mut().contacts.refresh();
        wait(&mut harness, |h| !shows(h, "Anna"));
        assert!(is_open(&harness, "Mail address (optional)"));
        harness.get_by_label("Cancel").click();
        harness.run_steps(3);
        // Publishing does not need the contacts.
        harness.get_by_label_contains("  Publish my key").click();
        harness.run_steps(3);
        let text = "You have no OpenPGP key yet. Create one on the page OpenPGP keys.";
        assert!(is_open(&harness, text));
        harness.get_by_label("Cancel").click();
        harness.run_steps(3);
        // Once it is repaired, the user can have it read again.
        std::fs::remove_file(crate::contacts::book_file(&paths)).unwrap();
        harness.get_by_label_contains("  Refresh").click();
        wait(&mut harness, |h| is_open(h, "No contacts yet"));
    }

    /// The key of a new contact without an address.
    fn unverified(paths: &Paths) -> ContactKey {
        let key = keys(&[Trust::Unknown]).remove(0);
        let line = key.public_key.unwrap();
        let found = read_candidates(line.as_bytes(), "file").unwrap();
        add(paths, "Ben", &[], &found, &[]).unwrap();
        found[0].key.clone()
    }

    #[test]
    fn trusting_a_key_needs_a_click_and_takes_an_address_for_git() {
        if !km_testkit::have_tools(&["git"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let key = unverified(&paths);
        let mut harness = open(Page::Contacts, paths.clone());
        harness.state_mut().contacts.dialogs.open(Dialog::Trust {
            name: "Ben".to_owned(),
            address: Some(String::new()),
            key: key.clone(),
            confirmed: true,
            sign: true,
        });
        harness.run_steps(3);
        let field = "Mail address of Ben, as in the commits";
        let is_ready = |h: &Harness<'_, Pages>| {
            let button = h.get_by_label("Trust this key");
            !button.accesskit_node().is_disabled()
        };
        assert!(!is_ready(&harness));
        harness.get_by_label(field).type_text("ben@example.org");
        harness.run_steps(3);
        assert!(is_ready(&harness));
        harness.key_press(egui::Key::Enter);
        harness.run_steps(3);
        assert!(!harness.state().contacts.dialogs.is_working());
        harness.get_by_label("Trust this key").click();
        wait(&mut harness, |h| !is_open(h, field));
        let book = open_book(&paths).unwrap();
        let ben = book.named("Ben").unwrap();
        assert_eq!(ben.addresses, ["ben@example.org"]);
        assert_eq!(ben.keys[0].trust, Trust::Verified);
        assert!(is_allowed_signer(&paths, &key));
    }

    #[test]
    fn removing_a_person_says_that_git_still_accepts_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let key = unverified(&paths);
        let list = crate::messages::allowed_signers_file(&paths);
        std::fs::create_dir_all(list.parent().unwrap()).unwrap();
        let line = format!("ben@example.org {}\n", key.public_key.unwrap());
        std::fs::write(&list, line).unwrap();
        let mut harness = open(Page::Contacts, paths);
        wait(&mut harness, |h| {
            h.query_by_label_contains("  Remove person").is_some()
        });
        harness.get_by_label_contains("  Remove person").click();
        wait(&mut harness, |h| {
            h.query_by_label_contains("Git still accepts a key of this person")
                .is_some()
        });
    }

    #[test]
    fn agreement_does_not_count_for_other_keys() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        meet(&paths, "Anna Berg", "anna@example.org");
        let candidate = |name: &str| {
            let key = km_ssh::key::generate(SshAlgorithm::Ed25519, name, None).unwrap();
            let line = key.public_key().to_openssh().unwrap();
            let mut found = read_candidates(line.as_bytes(), "file").unwrap();
            found[0].address = Some("anna@example.org".to_owned());
            found.remove(0)
        };
        let preview = Preview::new(vec![candidate("one"), candidate("two")], None);
        let mut harness = open(Page::Contacts, paths);
        let dialogs = &mut harness.state_mut().contacts.dialogs;
        dialogs.open(Dialog::Preview(preview));
        let text = "I know why this key is different, and want to add it";
        wait(&mut harness, |h| h.query_by_label(text).is_some());
        let agreed = |h: &Harness<'_, Pages>| h.get_by_label(text).accesskit_node().toggled();
        harness.get_by_label(text).click();
        harness.run_steps(3);
        assert_eq!(agreed(&harness), Some(egui::accesskit::Toggled::True));
        let is_key = |node: &egui_kittest::Node<'_>| {
            let label = node.accesskit_node().label();
            label.is_some_and(|label| label != text)
        };
        let key = harness.query_all_by_role(Role::CheckBox).find(is_key);
        key.unwrap().click();
        harness.run_steps(3);
        assert_eq!(agreed(&harness), Some(egui::accesskit::Toggled::False));
    }

    #[test]
    fn preview_names_the_address_that_is_added() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        meet(&paths, "Anna Berg", "anna@example.org");
        let key = km_ssh::key::generate(SshAlgorithm::Ed25519, "a@work.org", None).unwrap();
        let line = key.public_key().to_openssh().unwrap();
        let found = read_candidates(line.as_bytes(), "file").unwrap();
        let mut harness = open(Page::Contacts, paths);
        let mut preview = |address: &str| {
            let mut found = found.clone();
            found[0].address = Some(address.to_owned());
            let preview = Preview::new(found, None);
            harness
                .state_mut()
                .contacts
                .dialogs
                .open(Dialog::Preview(preview));
            wait(&mut harness, |h| {
                h.query_by_label_contains("This is a DIFFERENT key")
                    .is_some()
                    == (address == "anna@example.org")
            });
            harness.run_steps(3);
            let text = "The contact also gets the mail address on the key: ";
            let text = format!("{text}{address}");
            let is_told = harness.query_by_label(&text);
            let is_told = is_told.is_some();
            let name = harness.get_by_label("Name of the contact").value();
            (is_told, name.unwrap())
        };
        // The contact with the address may have another name than the key.
        assert_eq!(preview("anna@example.org"), (false, "Anna Berg".into()));
        assert_eq!(preview("a@work.org"), (true, "a@work.org".into()));
    }

    #[test]
    fn list_shows_the_keys_of_every_person() {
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
        for (name, id) in [("Anna", &anna), ("Ben", &ben)] {
            let entry = harness.get_by_role_and_label(button, name).rect();
            let key = harness.get_by_label(id).rect();
            assert!(entry.contains_rect(key), "{name}");
        }
        // Only the key of Anna is not verified yet.
        let entry = harness.get_by_role_and_label(button, "Anna").rect();
        let verify = harness.get_by_label_contains("  Verify").rect();
        assert!(entry.contains_rect(verify));
    }
}
