//! Certificates: own authorities, what they issued, and orders from public ones.

mod examine;
mod forms;
mod list;
mod order;

use super::parts::{danger_button, danger_zone};
use super::smime::{TrustQuestion, WeakChoice, stop_trusting, warning};
use super::{Page, Shared, finish_work, parts};
use crate::activity;
use crate::certificates::{certificate_parts, is_due, report_lines, request_parts, sentence};
use crate::gui::browser::{Browser, Place, card_actions, line, view_switch};
use crate::gui::commands::{Intent, Request};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    Action, callout, card, description, description_text, follow_focus,
    form_dialog as dialog_window, item_title, loaded, page_header, primary_button, search_field,
    section_gap, strength_badge, symbol_button,
};
use crate::gui::worker::{Task, Work};
use crate::messages::{printable, printable_lines};
use crate::smime::{authorities, certificate_check, needs_trust, system_authorities};
use anyhow::{Context as _, Result};
use egui::{Grid, RichText, Ui};
use egui_phosphor::regular as icon;
use examine::Examine;
use forms::{Dialog, Purpose};
use km_platform::paths::Paths;
use km_x509::chain::Certificate;
use km_x509::inspect;
use km_x509::manage::{self, Kind, Stored};
use km_x509::store::{PrivatePart, Store};
use km_x509::verify::{Outcome, Report};
use km_x509::weak::Weak;
use order::{Order, Progress};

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
        Action::Run(Task::spawn(ui.ctx(), move || {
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
struct Listing {
    all: Vec<Stored>,
    /// The certificates that the user chose to trust.
    trusted: Vec<Certificate>,
    /// Those of the system that count.
    system: Vec<Certificate>,
}

#[derive(Default)]
pub struct Certificates {
    list: Option<Task<Result<Listing, String>>>,
    trusted: Vec<Certificate>,
    system: Vec<Certificate>,
    question: TrustQuestion,
    search: String,
    browser: Browser,
    checked: Option<Checked>,
    /// A certificate whose details should open, because a check started on its
    /// card.
    to_open: Option<String>,
    dialog: Option<Dialog>,
    work: Option<Work>,
    order: Option<Order>,
    examine: Examine,
    /// An action that waits for the list of certificates.
    request: Option<Request>,
}

impl Certificates {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.list = None;
        self.checked = None;
        self.examine.forget();
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Certificates",
            "For servers, people and devices, from your own or public authorities.",
        );
        if finish_work(&mut self.work, shared) {
            self.refresh();
        }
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
            match progress {
                Progress::Open => {}
                Progress::Closed => {
                    self.order = None;
                    // A failed order can still leave a certificate.
                    self.refresh();
                }
                Progress::Finished(name) => {
                    shared.notices.success(format!("{name} is ready."));
                    self.order = None;
                    self.browser.selected = Some(name);
                    self.refresh();
                }
            }
            return;
        }
        let all = self.load_list(ui, &places);
        if let Some(all) = &all
            && let Some(request) = self.request.take()
        {
            self.start(&request, all, shared);
        }
        let is_there = all.is_some();
        let all = all.unwrap_or_default();
        self.toolbar(ui, shared, &all);
        if is_there {
            self.entries(ui, &all, shared, &places);
        } else if let Some(list) = &mut self.list {
            loaded(ui, list, "The certificates could not be read.");
        }
        if let Some(root) = self.examine.show(ui, shared, &places) {
            self.question.ask(root);
        }
        if let Some(work) = self.question.show(ui, &places.paths) {
            self.work = Some(work);
        }
        self.dialog(ui, &all, shared, &places);
    }

    /// Does what was started elsewhere, or by dropping a file on the window.
    fn start(&mut self, request: &Request, all: &[Stored], shared: &Shared) {
        let algorithm = shared.settings.defaults.certificate;
        match request.intent {
            Intent::NewCertificate => {
                self.dialog = Some(Dialog::create(Purpose::Certificate, algorithm, all));
            }
            Intent::NewAuthority => {
                self.dialog = Some(Dialog::create(Purpose::Authority, algorithm, all));
            }
            Intent::OrderCertificate => self.order = Some(Order::new()),
            Intent::ImportCertificate => {
                self.dialog = Some(Dialog::import(None, request.file.as_deref()));
            }
            _ => {
                if let Some(path) = &request.file {
                    self.examine.choose(path);
                }
                self.examine.is_open = true;
            }
        }
    }

    /// Returns the stored certificates once they are there.
    fn load_list(&mut self, ui: &Ui, places: &Places) -> Option<Vec<Stored>> {
        let list = self.list.get_or_insert_with(|| {
            let places = places.clone();
            Task::spawn(ui.ctx(), move || {
                let all = manage::list(&places.store)
                    .map_err(|error| printable_lines(&error.to_string()))?;
                // A check reports a damaged list. It should not hide everything.
                let lists = authorities(&places.paths);
                let trusted = lists.list().unwrap_or_default();
                let distrusted = lists.distrusted().unwrap_or_default();
                let mut system = system_authorities(&places.paths).certificates;
                system.retain(|own| !distrusted.iter().any(|other| own.is_same_owner(other)));
                Ok(Listing {
                    all,
                    trusted,
                    system,
                })
            })
        });
        list.poll();
        let Task::Done(Ok(listing)) = list else {
            return None;
        };
        self.trusted.clone_from(&listing.trusted);
        self.system.clone_from(&listing.system);
        Some(listing.all.clone())
    }

    fn toolbar(&mut self, ui: &mut Ui, shared: &mut Shared, all: &[Stored]) {
        let algorithm = shared.settings.defaults.certificate;
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, format!("{}  New certificate", icon::PLUS), true) {
                self.dialog = Some(Dialog::create(Purpose::Certificate, algorithm, all));
            }
            let mut button = |symbol, label| ui.button(format!("{symbol}  {label}")).clicked();
            if button(icon::TREE_STRUCTURE, "New authority") {
                self.dialog = Some(Dialog::create(Purpose::Authority, algorithm, all));
            }
            if button(icon::PAPER_PLANE_TILT, "New request") {
                self.dialog = Some(Dialog::create(Purpose::Request, algorithm, all));
            }
            if button(icon::DOWNLOAD_SIMPLE, "Import") {
                self.dialog = Some(Dialog::import(None, None));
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
            if self.work.is_some() {
                ui.spinner();
            }
        });
    }

    fn entries(&mut self, ui: &mut Ui, all: &[Stored], shared: &mut Shared, places: &Places) {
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
        let groups = list::groups(all, &self.search.to_lowercase());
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
                    Place::Details => self.details(ui, stored, all, shared, places),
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
            self.actions(ui, stored, places, Place::Card);
            self.removal(ui, stored, all, shared, places);
        });
    }

    fn details(
        &mut self,
        ui: &mut Ui,
        stored: &Stored,
        all: &[Stored],
        shared: &mut Shared,
        places: &Places,
    ) {
        if let Some(key) = list::key(stored) {
            ui.horizontal_wrapped(|ui| {
                if let Some(strength) = key.strength {
                    strength_badge(ui, strength);
                }
                ui.label(&key.name);
            });
        }
        show_problems(ui, stored, all);
        ui.horizontal_wrapped(|ui| self.actions(ui, stored, places, Place::Details));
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
                show_parts(ui, title, &parts);
            }
        } else if let Some(info) = &stored.request {
            section_gap(ui);
            item_title(ui, "Request");
            show_parts(ui, "request", &request_parts(info));
        }
        show_order(ui, stored);
        self.show_trust(ui, stored, places);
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
            ui.spinner();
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
    fn show_trust(&mut self, ui: &mut Ui, stored: &Stored, places: &Places) {
        if stored.entry.private != PrivatePart::Missing {
            return;
        }
        let is_idle = self.work.is_none();
        let title = |ui: &mut Ui| {
            section_gap(ui);
            item_title(ui, "Trust");
        };
        let button = |ui: &mut Ui, label| ui.add_enabled(is_idle, egui::Button::new(label));
        let counts = |list: &[Certificate]| needs_trust(&stored.entry, list);
        if let Some(certificate) = counts(&self.trusted).and_then(|_| counts(&self.system)) {
            title(ui);
            ui.label("It signed itself, and you did not choose to trust it.");
            if button(ui, "Trust it").clicked() {
                self.question.ask(certificate);
            }
        } else if let Some(certificate) = listed(stored, &self.system)
            && listed(stored, &self.trusted).is_none()
        {
            title(ui);
            ui.label("This system trusts it.");
            if button(ui, "Stop trusting it").clicked() {
                self.work = Some(stop_trusting(ui, &places.paths, certificate));
            }
        } else if let Some(certificate) = listed(stored, &self.trusted) {
            title(ui);
            ui.label("You chose to trust it.");
            if button(ui, "Stop trusting it").clicked() {
                self.work = Some(stop_trusting(ui, &places.paths, certificate));
            }
        }
    }

    fn actions(&mut self, ui: &mut Ui, stored: &Stored, places: &Places, place: Place) {
        let mut next = None;
        let ctx = ui.ctx().clone();
        let mut button = |symbol, label| ui.button(format!("{symbol}  {label}")).clicked();
        if stored.certificate.is_some() && button(icon::SEAL_CHECK, "Check") {
            let accepted = self
                .checked
                .as_mut()
                .filter(|checked| checked.name == stored.entry.name)
                .map(|checked| checked.weak.take())
                .unwrap_or_default();
            self.checked = Some(Checked::start(&ctx, stored, places, accepted));
            // The result is too long for a card.
            self.to_open = (place == Place::Card).then(|| stored.entry.name.clone());
        }
        if stored.order.is_some() && button(icon::ARROWS_CLOCKWISE, "Renew") {
            self.order = Some(Order::renew(stored.clone()));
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
        if next.is_some() {
            self.dialog = next;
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
                Ok(dialog) => self.dialog = Some(dialog),
                Err(error) => shared.notices.error(format!("{error:#}")),
            }
        }
        if danger_button(ui, format!("{}  Delete", icon::TRASH)).clicked() {
            self.dialog = Some(Dialog::delete(stored));
        }
    }

    fn dialog(&mut self, ui: &Ui, all: &[Stored], shared: &mut Shared, places: &Places) {
        let Some(dialog) = &mut self.dialog else {
            return;
        };
        let (dismissed, action) = dialog_window(ui.ctx(), "certificate-dialog", 480.0, |ui| {
            dialog.show(ui, all, shared, places)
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

/// Finds a stored certificate among those that the user chose to trust.
fn listed<'a>(stored: &Stored, trusted: &'a [Certificate]) -> Option<&'a Certificate> {
    let der = inspect::read_certificates(stored.entry.chain.as_bytes()).ok()?;
    trusted
        .iter()
        .find(|c| Some(c.der()) == der.first().map(Vec::as_slice))
}

/// Whether one of our authorities may have issued a certificate, going by the
/// names.
fn is_revocable(stored: &Stored, all: &[Stored]) -> bool {
    let Some(info) = &stored.certificate else {
        return false;
    };
    let is_issuer = |other: &Stored| {
        let subject = other.certificate.as_ref().map(|info| &info.subject);
        other.can_issue() && subject == Some(&info.issuer)
    };
    !info.self_signed && stored.revoked.is_none() && all.iter().any(is_issuer)
}

/// Starts to revoke a certificate with the authority that signed it. Others can
/// have the same name.
fn revoke(stored: &Stored, all: &[Stored], store: &Store) -> Result<Dialog> {
    let der = inspect::read_certificates(stored.entry.chain.as_bytes())?.swap_remove(0);
    let name = manage::issuer_of(store, &der)?;
    let authority = all.iter().find(|other| other.entry.name == name);
    let authority = authority.context("The authority is new. Press Refresh.")?;
    Ok(Dialog::revoke(stored, authority))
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
    if stored.entry.private == PrivatePart::Unencrypted {
        let text = "The key has no passphrase. Anyone who copies the file can use it.";
        callout(ui, Tone::Warning, text);
    }
}

/// Where a certificate was ordered, and whether it can be renewed by itself.
fn show_order(ui: &mut Ui, stored: &Stored) {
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
        "The key has a passphrase, so a timer cannot renew the certificate."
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
fn show_parts(ui: &mut Ui, id: &str, parts: &[(&str, String)]) {
    // The same for every part, so that the values are below each other.
    let labels = 90.0;
    let gap = ui.spacing().item_spacing.x;
    let width = (ui.available_width() - labels - gap).max(120.0);
    Grid::new(("certificate-parts", id))
        .num_columns(2)
        .min_row_height(20.0)
        .min_col_width(labels)
        .spacing([gap, 6.0])
        .max_col_width(width)
        .show(ui, |ui| {
            for (label, value) in parts.iter().filter(|(_, value)| !value.is_empty()) {
                ui.label(RichText::new(*label).weak());
                let mut text = RichText::new(printable(value));
                if matches!(*label, "Serial" | "SHA-256") {
                    text = text.monospace();
                }
                ui.add(egui::Label::new(text).wrap());
                ui.end_row();
            }
        });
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
