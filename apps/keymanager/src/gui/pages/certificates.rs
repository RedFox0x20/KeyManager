//! Certificates: own authorities, what they issued, and orders from public ones.

mod examine;
mod forms;
mod list;
mod order;

use super::parts::{Groups, Reading, danger_button, danger_zone};
use super::smime::{TrustQuestion, WeakChoice, stop_trusting, warning};
use super::{Page, Shared, parts};
use crate::activity;
use crate::certificates::{certificate_parts, is_due, report_lines, request_parts, sentence};
use crate::gui::advisory::closes_forms;
use crate::gui::browser::{Browser, Place, card_actions, line, view_switch};
use crate::gui::commands::{Intent, Request};
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::facts::{facts, facts_in_columns};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    announced_callout, callout, card, description, description_text, follow_focus, item_title,
    page_header, primary_button, search_field, section_gap, strength_badge, symbol_button, working,
};
use crate::gui::worker::Task;
use crate::messages::{printable, printable_lines};
use crate::smime::{authorities, certificate_check, needs_trust, system_authorities};
use anyhow::{Context as _, Result};
use egui::{RichText, Ui};
use egui_phosphor::regular as icon;
use examine::{Examine, Wish};
use forms::{Dialog, OwnIssue, Purpose};
use km_core::algorithm::CertAlgorithm;
use km_platform::paths::Paths;
use km_x509::chain::Certificate;
use km_x509::inspect;
use km_x509::issue::Template;
use km_x509::manage::{self, Kind, Stored};
use km_x509::store::{PrivatePart, Store};
use km_x509::verify::{Outcome, Report};
use km_x509::weak::Weak;
use order::{Order, Progress};
use std::sync::Arc;

/// Where the certificates are, and where actions are noted.
#[derive(Clone)]
struct Places {
    store: Store,
    paths: Paths,
}

impl Places {
    /// Changes something in the background, and notes it if it worked.
    fn run(
        &self,
        ui: &Ui,
        action: &'static str,
        subject: String,
        work: impl FnOnce(&Store) -> Result<String> + Send + 'static,
    ) -> Action {
        let places = self.clone();
        Action::Run(Task::action(ui.ctx(), move || {
            let message = work(&places.store).map_err(|error| format!("{error:#}"))?;
            activity::record(&places.paths, action, &subject);
            Ok(message)
        }))
    }
}

/// Reads what the user entered or chose.
fn load(source: parts::Source) -> Result<Vec<u8>> {
    match source {
        parts::Source::Text(text) => Ok(text.as_bytes().to_vec()),
        parts::Source::File(path) => {
            std::fs::read(&path).with_context(|| format!("cannot read {}", path.display()))
        }
    }
}

/// The result of a check, and why authorities of the system are missing.
type Outcomes = (Report, Option<String>);

/// The check of a stored certificate.
struct Checked {
    name: String,
    work: Option<Task<Result<Outcomes>>>,
    report: Option<Outcomes>,
    weak: WeakChoice,
}

impl Checked {
    fn start(ctx: &egui::Context, stored: &Stored, places: &Places, accepted: Weak) -> Self {
        let (places, chain) = (places.clone(), stored.entry.chain.clone());
        let work = Task::spawn(ctx, move || {
            let chain = inspect::read_certificates(chain.as_bytes())?;
            let (mut check, problem) = certificate_check(&places.paths, chain, &[])?;
            check.accepted = accepted;
            Ok((check.run()?, problem))
        });
        Self {
            name: stored.entry.name.clone(),
            work: Some(work),
            report: None,
            weak: WeakChoice::default(),
        }
    }
}

/// What the page shows.
#[derive(Default)]
struct Listing {
    all: Vec<Stored>,
    /// The certificates that the user chose to trust.
    trusted: Vec<Certificate>,
    /// Those of the system that count.
    system: Vec<Certificate>,
    /// Why the choices of the user cannot be read.
    problem: Option<String>,
}

fn read(paths: &Paths) -> Result<Listing, String> {
    let store = Store::new(paths.certificates());
    let all = manage::list(&store).map_err(|error| printable_lines(&error.to_string()))?;
    let lists = authorities(paths);
    // A damaged file should not hide the certificates.
    let (trusted, distrusted) = (lists.list(), lists.distrusted());
    let errors = [trusted.as_ref().err(), distrusted.as_ref().err()];
    let problem = errors.into_iter().flatten().next();
    let problem = problem.map(|error| sentence(&format!("{error}.")));
    let distrusted = distrusted.unwrap_or_default();
    let mut system = system_authorities(paths).certificates;
    system.retain(|own| !distrusted.iter().any(|other| own.is_same_owner(other)));
    Ok(Listing {
        all,
        trusted: trusted.unwrap_or_default(),
        system,
        problem,
    })
}

#[derive(Default)]
pub struct Certificates {
    list: Reading<Listing>,
    groups: Groups<Listing>,
    question: TrustQuestion,
    search: String,
    browser: Browser,
    checked: Option<Checked>,
    /// A certificate whose details should open, because a check started on its
    /// card.
    to_open: Option<String>,
    dialogs: Dialogs<Dialog>,
    order: Option<Order>,
    examine: Examine,
    /// An action that waits for the list of certificates.
    request: Option<Request>,
}

impl Certificates {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.list.refresh();
        self.checked = None;
        self.examine.forget();
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if self.dialogs.collect(&mut shared.notices) {
            self.refresh();
        }
        match self.order.as_mut().map(|order| order.collect(shared)) {
            Some(Progress::Finished(name)) => {
                shared.notices.success(format!("{name} is ready."));
                self.order = None;
                self.browser.find(name);
                self.refresh();
            }
            // A failed order can still leave a certificate.
            Some(Progress::Failed) => self.refresh(),
            _ => {}
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Certificates",
            "For servers, people and devices, from your own or public authorities.",
        );
        let places = Places {
            store: Store::new(shared.paths.certificates()),
            paths: shared.paths.clone(),
        };
        if let Some(request) = shared.take_request(Page::Certificates) {
            if self.order.is_some() {
                let text = "Finish or cancel the order first.";
                shared.notices.error(text);
            } else {
                self.request = Some(request);
            }
        }
        if let Some(order) = &mut self.order {
            let progress = egui::ScrollArea::vertical()
                .auto_shrink(false)
                .show(ui, |ui| {
                    let progress = order.show(ui, shared, &places);
                    follow_focus(ui);
                    progress
                })
                .inner;
            if matches!(progress, Progress::Closed) || closes_forms(ui.ctx()) {
                self.order = None;
            }
            return;
        }
        let listing = self.list.get(ui.ctx(), &shared.paths, read);
        let is_there = listing.is_some();
        let listing = listing.unwrap_or_default();
        let all = &listing.all;
        // An old list may lack the best issuer, or have one that is gone.
        if self.list.is_current()
            && is_there
            && let Some(request) = self.request.take()
        {
            self.start(&request, all, shared);
        }
        self.toolbar(ui, shared);
        if is_there {
            self.entries(ui, &listing, shared, &places);
        } else {
            self.list.show_state(ui);
        }
        match self.examine.show(ui, shared, &places) {
            Some(Wish::Trust(root)) => self.question.ask(root),
            Some(Wish::Revoke(certificate)) => {
                let is_issuer = |other: &&Stored| other.entry.name == certificate.authority;
                match all.iter().find(is_issuer) {
                    Some(authority) => self.dialogs.open(Dialog::revoke(certificate, authority)),
                    None => shared.notices.error(NEW_AUTHORITY),
                }
            }
            None => {}
        }
        if let Some(work) = self.question.show(ui, &places.paths) {
            self.dialogs.run(work);
        }
        self.dialog(ui, all, shared, &places);
    }

    /// Does what was started elsewhere, or by dropping a file on the window.
    fn start(&mut self, request: &Request, all: &[Stored], shared: &Shared) {
        let algorithm = shared.settings.defaults.certificate;
        match request.intent {
            Intent::NewCertificate => {
                self.dialogs
                    .open(Dialog::create(Purpose::Certificate, algorithm, all));
            }
            Intent::NewAuthority => {
                self.dialogs
                    .open(Dialog::create(Purpose::Authority, algorithm, all));
            }
            Intent::OrderCertificate => self.order = Some(Order::new()),
            Intent::ImportCertificate => {
                self.dialogs
                    .open(Dialog::import(None, request.file.as_deref()));
            }
            _ => {
                if let Some(path) = &request.file {
                    self.examine.choose(path);
                }
                self.examine.is_open = true;
            }
        }
    }

    fn toolbar(&mut self, ui: &mut Ui, shared: &mut Shared) {
        let request = |intent| Some(Request { intent, file: None });
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, format!("{}  New certificate", icon::PLUS), true) {
                self.request = request(Intent::NewCertificate);
            }
            let mut button = |symbol, label| ui.button(format!("{symbol}  {label}")).clicked();
            if button(icon::TREE_STRUCTURE, "New authority") {
                self.request = request(Intent::NewAuthority);
            }
            if button(icon::PAPER_PLANE_TILT, "New request") {
                let algorithm = shared.settings.defaults.certificate;
                self.dialogs
                    .open(Dialog::create(Purpose::Request, algorithm, &[]));
            }
            if button(icon::DOWNLOAD_SIMPLE, "Import") {
                self.dialogs.open(Dialog::import(None, None));
            }
            if button(icon::MAGNIFYING_GLASS, "Inspect") {
                self.examine.is_open = true;
            }
            let order = ui
                .button(format!("{}  Order", icon::GLOBE))
                .on_hover_text("From a public authority, such as Let's Encrypt");
            if order.clicked() {
                self.order = Some(Order::new());
            }
            let mut button = |symbol, label| ui.button(format!("{symbol}  {label}")).clicked();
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

    fn entries(
        &mut self,
        ui: &mut Ui,
        listing: &Arc<Listing>,
        shared: &mut Shared,
        places: &Places,
    ) {
        if let Some(problem) = &listing.problem {
            let text = format!("Your list of trusted authorities is damaged. {problem}");
            announced_callout(ui, Tone::Error, &printable(&text));
        }
        let all = &listing.all;
        if all.is_empty() {
            card(ui, "No certificates yet", |ui| {
                ui.label(
                    "For your own servers and devices, create an authority and let it issue \
                     certificates. For a public website, order one from a public authority.",
                );
            });
            return;
        }
        let due = all.iter().filter(|stored| is_due(stored)).count();
        if due > 0 {
            let text = match due {
                1 => "One certificate should be renewed now.".to_owned(),
                _ => format!("{due} certificates should be renewed now."),
            };
            callout(ui, Tone::Warning, &text);
        }
        let groups = self.groups.get(listing, &self.search, |search| {
            list::groups(all, search).into()
        });
        if groups.iter().all(|group| group.entries.is_empty()) {
            description(ui, "No certificate matches the search.");
            return;
        }
        let view = shared.settings.lists.view;
        let mut browser = std::mem::take(&mut self.browser);
        browser.show(ui, view, &groups, |ui, name, place| {
            if let Some(stored) = all.iter().find(|stored| stored.entry.name == name) {
                match place {
                    Place::Card => self.card(ui, stored, all, shared, places),
                    Place::Row => self.row(ui, stored, listing, shared, places),
                    Place::Details => self.details(ui, stored, listing, shared, places),
                }
            }
        });
        if let Some(name) = self.to_open.take() {
            browser.open(name);
        }
        self.browser = browser;
    }

    /// Who issued it, and what can be done with it.
    fn card(
        &mut self,
        ui: &mut Ui,
        stored: &Stored,
        all: &[Stored],
        shared: &mut Shared,
        places: &Places,
    ) {
        let info = stored.certificate.as_ref();
        if let Some(info) = info.filter(|info| !info.self_signed) {
            let text = format!("Issued by {}", printable(&info.issuer));
            line(ui, description_text(text));
        }
        card_actions(ui, |ui| {
            self.actions(ui, stored, all, shared, places, Place::Card);
            self.removal(ui, stored, all, shared, places);
        });
    }

    /// Everything about a certificate that its title and badges do not tell.
    fn row(
        &mut self,
        ui: &mut Ui,
        stored: &Stored,
        listing: &Listing,
        shared: &mut Shared,
        places: &Places,
    ) {
        let all = &listing.all;
        let parts = match (&stored.certificate, &stored.request) {
            (Some(info), _) => certificate_parts(info),
            (None, Some(info)) => request_parts(info),
            (None, None) => Vec::new(),
        };
        facts_in_columns(ui, part_lines(&parts));
        show_problems(ui, stored, all);
        show_order(ui, stored);
        self.show_trust(ui, stored, listing, places);
        card_actions(ui, |ui| {
            self.actions(ui, stored, all, shared, places, Place::Row);
            self.removal(ui, stored, all, shared, places);
        });
        self.show_check(ui, &stored.entry.name, shared);
    }

    fn details(
        &mut self,
        ui: &mut Ui,
        stored: &Stored,
        listing: &Listing,
        shared: &mut Shared,
        places: &Places,
    ) {
        let all = &listing.all;
        if let Some(key) = list::key(stored) {
            ui.horizontal_wrapped(|ui| {
                if let Some(strength) = key.strength {
                    strength_badge(ui, strength);
                }
                ui.label(&key.name);
            });
        }
        show_problems(ui, stored, all);
        if stored.entry.private == PrivatePart::Unencrypted {
            let text = "The key has no password. Anyone who copies the file can use it.";
            callout(ui, Tone::Warning, text);
        }
        ui.horizontal_wrapped(|ui| self.actions(ui, stored, all, shared, places, Place::Details));
        self.show_check(ui, &stored.entry.name, shared);
        if let Some(info) = &stored.certificate {
            let mut rest = certificate_parts(info);
            for (title, labels) in PARTS {
                let is_part =
                    |(label, _): &(&str, String)| labels.is_empty() || labels.contains(label);
                let (parts, others) = rest.into_iter().partition::<Vec<_>, _>(is_part);
                rest = others;
                section_gap(ui);
                item_title(ui, title);
                show_parts(ui, &parts);
            }
        } else if let Some(info) = &stored.request {
            section_gap(ui);
            item_title(ui, "Request");
            show_parts(ui, &request_parts(info));
        }
        show_order(ui, stored);
        self.show_trust(ui, stored, listing, places);
        danger_zone(ui, |ui| {
            self.removal(ui, stored, all, shared, places);
        });
    }

    fn show_check(&mut self, ui: &mut Ui, name: &str, shared: &mut Shared) {
        let Some(checked) = self.checked.as_mut().filter(|c| c.name == name) else {
            return;
        };
        if let Some(report) = parts::collect(&mut checked.work, shared) {
            checked.report = Some(report);
        }
        if checked.work.is_some() {
            working(ui, "Checking the certificate");
        }
        if let Some((report, problem)) = &checked.report {
            if let Some(problem) = problem {
                warning(ui, problem);
            }
            if let Some(root) = show_report(ui, report) {
                self.question.ask(root);
            }
            checked.weak.show(ui, report.needs);
        }
    }

    /// Lets the user decide about a certificate that was only imported.
    fn show_trust(&mut self, ui: &mut Ui, stored: &Stored, listing: &Listing, places: &Places) {
        // Nobody knows what the user chose if the list is damaged.
        if stored.entry.private != PrivatePart::Missing || listing.problem.is_some() {
            return;
        }
        let is_idle = !self.dialogs.is_working();
        let title = |ui: &mut Ui| {
            section_gap(ui);
            item_title(ui, "Trust");
        };
        let button = |ui: &mut Ui, label| ui.add_enabled(is_idle, egui::Button::new(label));
        let counts = |list: &[Certificate]| needs_trust(&stored.entry, list);
        if let Some(certificate) = counts(&listing.trusted).and_then(|_| counts(&listing.system)) {
            title(ui);
            ui.label("It signed itself, and you did not choose to trust it.");
            if button(ui, "Trust it").clicked() {
                self.question.ask(certificate);
            }
        } else if let Some(certificate) = listed(stored, &listing.system)
            && listed(stored, &listing.trusted).is_none()
        {
            title(ui);
            ui.label("This system trusts it.");
            if button(ui, "Stop trusting it").clicked() {
                self.dialogs
                    .run(stop_trusting(ui, &places.paths, certificate));
            }
        } else if let Some(certificate) = listed(stored, &listing.trusted) {
            title(ui);
            ui.label("You chose to trust it.");
            if button(ui, "Stop trusting it").clicked() {
                self.dialogs
                    .run(stop_trusting(ui, &places.paths, certificate));
            }
        }
    }

    fn actions(
        &mut self,
        ui: &mut Ui,
        stored: &Stored,
        all: &[Stored],
        shared: &mut Shared,
        places: &Places,
        place: Place,
    ) {
        let mut next = None;
        let ctx = ui.ctx().clone();
        let mut button = |symbol, label| ui.button(format!("{symbol}  {label}")).clicked();
        if stored.certificate.is_some() && button(icon::SEAL_CHECK, "Check") {
            let accepted = self
                .checked
                .as_mut()
                .filter(|checked| checked.name == stored.entry.name)
                .map_or_default(|checked| checked.weak.take());
            self.checked = Some(Checked::start(&ctx, stored, places, accepted));
            // The result is too long for a card.
            self.to_open = (place == Place::Card).then(|| stored.entry.name.clone());
        }
        if stored.order.is_some() && button(icon::ARROWS_CLOCKWISE, "Renew") {
            self.order = Some(Order::renew(stored.clone()));
        }
        if is_replaceable(stored, all) && button(icon::ARROWS_CLOCKWISE, "Renew") {
            let algorithm = shared.settings.defaults.certificate;
            match renew(stored, all, &places.store, algorithm) {
                Ok(dialog) => next = Some(dialog),
                Err(error) => shared.notices.error(sentence(&format!("{error:#}."))),
            }
        }
        if stored.kind == Kind::Request && button(icon::DOWNLOAD_SIMPLE, "Add certificate") {
            next = Some(Dialog::import(Some(stored.entry.name.clone()), None));
        }
        if stored.can_issue() {
            if button(icon::STAMP, "Sign request") {
                next = Some(Dialog::read_request(&stored.entry.name));
            }
            let list = symbol_button(ui, true, icon::LIST_CHECKS, "New revocation list");
            if list.clicked() {
                next = Some(Dialog::revocation_list(stored));
            }
        }
        if stored.kind != Kind::Unreadable
            && symbol_button(ui, true, icon::FLOPPY_DISK, "Export").clicked()
        {
            next = Some(Dialog::export(stored));
        }
        // Rarely needed, so the cards stay small without it.
        if place != Place::Card
            && stored.kind != Kind::Unreadable
            && stored.entry.private != PrivatePart::Missing
            && symbol_button(ui, true, icon::PASSWORD, "Change password").clicked()
        {
            next = Some(Dialog::change_passphrase(stored));
        }
        if let Some(dialog) = next {
            self.dialogs.open(dialog);
        }
    }

    /// The actions that cannot be undone.
    fn removal(
        &mut self,
        ui: &mut Ui,
        stored: &Stored,
        all: &[Stored],
        shared: &mut Shared,
        places: &Places,
    ) {
        if is_revocable(stored, all)
            && danger_button(ui, format!("{}  Revoke", icon::PROHIBIT)).clicked()
        {
            match revoke(stored, all, &places.store) {
                Ok(dialog) => self.dialogs.open(dialog),
                Err(error) => shared.notices.error(sentence(&format!("{error:#}."))),
            }
        }
        if danger_button(ui, format!("{}  Delete", icon::TRASH)).clicked() {
            self.dialogs.open(Dialog::delete(stored));
        }
    }

    fn dialog(&mut self, ui: &Ui, all: &[Stored], shared: &mut Shared, places: &Places) {
        let ctx = ui.ctx();
        self.dialogs
            .show(ctx, "certificate-dialog", 480.0, |ui, dialog| {
                dialog.show(ui, all, shared, places)
            });
    }
}

/// Finds a stored certificate among those that the user chose to trust.
fn listed<'a>(stored: &Stored, trusted: &'a [Certificate]) -> Option<&'a Certificate> {
    let der = inspect::read_certificates(stored.entry.chain.as_bytes()).ok()?;
    trusted
        .iter()
        .find(|c| Some(c.der()) == der.first().map(Vec::as_slice))
}

/// Whether one of our authorities may have issued a certificate, going by the
/// names.
fn is_issued_here(stored: &Stored, all: &[Stored]) -> bool {
    let Some(info) = &stored.certificate else {
        return false;
    };
    let is_issuer = |other: &Stored| {
        let subject = other.certificate.as_ref().map(|info| &info.subject);
        other.can_issue() && subject == Some(&info.issuer)
    };
    !info.self_signed && all.iter().any(is_issuer)
}

fn is_revocable(stored: &Stored, all: &[Stored]) -> bool {
    stored.revoked.is_none() && is_issued_here(stored, all)
}

/// Whether one of our authorities may be able to renew a certificate.
/// [`manage::replaceable`] decides.
fn is_replaceable(stored: &Stored, all: &[Stored]) -> bool {
    stored.kind == Kind::Certificate
        && stored.entry.private != PrivatePart::Missing
        && stored.order.is_none()
        && stored.order_problem.is_none()
        && is_issued_here(stored, all)
}

const NEW_AUTHORITY: &str = "The authority is new. Press Refresh";

/// Finds the authority that signed a certificate (DER). Others can have the same name.
fn issuer_of<'a>(der: &[u8], all: &'a [Stored], store: &Store) -> Result<&'a Stored> {
    let name = manage::issuer_of(store, der)?;
    let authority = all.iter().find(|other| other.entry.name == name);
    authority.context(NEW_AUTHORITY)
}

/// Starts to revoke a certificate with the authority that signed it.
fn revoke(stored: &Stored, all: &[Stored], store: &Store) -> Result<Dialog> {
    let der = inspect::read_certificates(stored.entry.chain.as_bytes())?.swap_remove(0);
    let authority = issuer_of(&der, all, store)?;
    let certificate = OwnIssue {
        name: stored.entry.name.clone(),
        chain: stored.entry.chain.clone(),
        authority: authority.entry.name.clone(),
    };
    Ok(Dialog::revoke(certificate, authority))
}

/// Starts to renew a certificate with the authority that signed it. `usual` is the kind
/// of key if the old one is not possible any more.
fn renew(stored: &Stored, all: &[Stored], store: &Store, usual: CertAlgorithm) -> Result<Dialog> {
    let der = manage::replaceable(store, &stored.entry.name)?;
    let template = Template::from_certificate(&der, 0)
        .context("This certificate cannot be renewed. Create a new one instead")?;
    let kind = &inspect::certificate(&der)?.key.name;
    let same = CertAlgorithm::ALL
        .iter()
        .find(|known| known.label() == kind);
    let algorithm = same.copied().unwrap_or(usual);
    let issuer = issuer_of(&der, all, store)?;
    Ok(Dialog::renew(stored, issuer, template, algorithm))
}

/// What a certificate says, by topic. The last one gets everything else.
const PARTS: [(&str, &[&str]); 3] = [
    (
        "Identity",
        &["Owner", "Valid for", "Issuer", "Authority", "Used for"],
    ),
    ("Validity", &["Valid from", "Valid until", "Revocations"]),
    ("Key and signature", &[]),
];

/// Everything about a certificate that the user should do something about.
fn show_problems(ui: &mut Ui, stored: &Stored, all: &[Stored]) {
    if stored.certificate.is_none() && stored.request.is_none() {
        let text = "The files of this certificate are damaged or incomplete.";
        callout(ui, Tone::Error, text);
    } else if let Some(problem) = list::problem(stored, all) {
        callout(ui, problem.tone, &printable(&problem.explanation));
    }
    if let Some(info) = &stored.certificate {
        parts::warnings(ui, &info.outdated);
    }
}

/// Where a certificate was ordered, and whether it can be renewed by itself.
fn show_order(ui: &mut Ui, stored: &Stored) {
    if let Some(problem) = &stored.order_problem {
        section_gap(ui);
        item_title(ui, "Renewal");
        let text = "It cannot be renewed, because nobody can read how it was ordered. Order a new \
                    one before it expires.";
        callout(ui, Tone::Warning, text);
        description(ui, printable(&sentence(&format!("{problem}."))));
    }
    let Some(order) = &stored.order else {
        return;
    };
    section_gap(ui);
    item_title(ui, "Renewal");
    ui.label(format!(
        "Ordered from {}.",
        printable(&order.server.description())
    ));
    let text = if stored.entry.private == PrivatePart::Unencrypted {
        "A timer can renew it with `keymanager cert acme renew --batch`."
    } else {
        "The key has a password, so a timer cannot renew the certificate."
    };
    description(ui, text);
}

/// Shows the fields of a long form. They scroll if the window is too small, so
/// that the buttons below them stay visible.
fn scrolling(ui: &mut Ui, contents: impl FnOnce(&mut Ui)) {
    let height = (ui.ctx().content_rect().height() - 200.0).max(100.0);
    egui::ScrollArea::vertical()
        .max_height(height)
        // Otherwise the dialog would not grow with its contents.
        .min_scrolled_height(height)
        .auto_shrink([false, true])
        .show(ui, contents);
}

/// Shows labels and values, without the empty ones.
fn show_parts(ui: &mut Ui, parts: &[(&str, String)]) {
    facts(ui, part_lines(parts));
}

/// The facts that there are, as texts.
fn part_lines<'a>(parts: &[(&'a str, String)]) -> impl Iterator<Item = (&'a str, RichText)> {
    let parts = parts.iter().filter(|(_, value)| !value.is_empty());
    parts.map(|(label, value)| {
        let text = RichText::new(printable(value));
        let is_code = matches!(*label, "Serial" | "SHA-256");
        (*label, if is_code { text.monospace() } else { text })
    })
}

/// Shows the result of a check, and every certificate on the way. Returns the
/// root if the user wants to trust it.
fn show_report(ui: &mut Ui, report: &Report) -> Option<Certificate> {
    let tone = match report.outcome() {
        Outcome::Trusted => Tone::Good,
        Outcome::UnknownAuthority => Tone::Warning,
        Outcome::Invalid => Tone::Error,
    };
    let mut lines = report_lines(report).into_iter();
    callout(ui, tone, &lines.next().unwrap_or_default());
    for line in lines {
        description(ui, line.trim());
    }
    parts::warnings(ui, &report.outdated);
    if report.distrusted.is_some() {
        ui.label("You can trust it again on the page S/MIME.");
    }
    let root = report.root_to_trust()?;
    ui.label("If you know that the root is genuine, you can trust it.");
    let is_wanted = ui.button("Trust the root").clicked();
    is_wanted
        .then(|| Certificate::from_der(root).ok())
        .flatten()
}

#[cfg(test)]
mod tests;
