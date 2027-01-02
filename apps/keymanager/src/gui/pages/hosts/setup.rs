//! The form that sets up a host for the first time: creates a key if the user
//! wants a new one, installs it there, and adds the host to the SSH configuration.
//!
//! The host is added last, so that the configuration has only hosts that are ready.

use super::install::{
    BothWays, Direction, Installing, LOGS_IN_ONCE, Wish, above_the_end, access_here, called,
    called_in_title, changed_lines, form_width, parse_port, short_name,
};
use super::{Hosts, host_id};
use crate::activity::record;
use crate::gui::pages::Shared;
use crate::gui::pages::ssh_keys::SshKeys;
use crate::gui::pages::ssh_keys::new_key::{NewKey, Request};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    Caption, callout, card_beside, columns, description, form_dialog, item_title, labelled,
    sentence, step_buttons, text_field, working,
};
use crate::gui::worker::Task;
use crate::messages::printable;
use crate::ssh_include;
use crate::tailnet::{self, Entry, Key, Plan, TAILSCALE_SSH, check_login};
use egui::{ComboBox, Ui};
use km_platform::paths::Paths;
use km_ssh::config::Document;
use km_ssh::store::KeyEntry;
use km_ssh::tailscale::Device;

/// Why a change is not saved that differs from the one in the form.
const CHANGED: &str = "Your SSH configuration has changed in the meantime. Check the new preview, \
    then save again.";

/// The two halves of the form. In a narrow window, each has a tab of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Ours,
    Theirs,
}

/// What the user did with the buttons at the end.
#[derive(Default)]
struct Pressed {
    cancel: bool,
    go: bool,
}

/// The key to log in with.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyChoice {
    /// Installs none, and leaves the choice to OpenSSH.
    Any,
    New,
    Existing(String),
}

/// What the user typed about the host.
#[derive(Debug, Clone, Default)]
struct Input {
    address: String,
    /// Empty stands for the address.
    name: String,
    user: String,
    port: String,
}

impl Input {
    fn entry<'a>(&'a self, key: Option<Key<'a>>) -> Result<Entry<'a>, String> {
        let given = |text: &&str| !text.is_empty();
        let address = self.address.trim();
        Ok(Entry {
            name: Some(self.name.trim()).filter(given).unwrap_or(address),
            address,
            user: Some(self.user.trim()).filter(given),
            port: parse_port(&self.port)?,
            key,
        })
    }
}

/// How far the work in the background came.
struct Finished {
    /// Name of the new key, which exists even if a later step failed.
    created: Option<String>,
    /// What to tell about the configuration, if it was changed.
    result: Result<Option<String>, String>,
}

pub(super) struct Setup {
    /// The device in the Tailscale network, unless the user types an address.
    device: Option<Device>,
    input: Input,
    key: KeyChoice,
    /// The fields for a new key, once the user wants one.
    new_key: Option<NewKey>,
    /// Whether to choose a key once the existing ones are known.
    awaits_key: bool,
    /// The key with which the user came here.
    brought: Option<String>,
    /// What is shown if only one half fits.
    side: Side,
    /// Height of what stays below the two halves, as it was drawn last.
    end_height: f32,
    /// The key of the host, which may log in here too.
    both_ways: BothWays,
    /// What the user has to do so that OpenSSH finds the host, if anything.
    advice: Option<String>,
    /// Whether the key is on the host by now.
    is_installed: bool,
    /// Whether the input is usable, apart from the configuration.
    login: Result<(), String>,
    /// What saving would do with the current input.
    plan: Result<Plan, String>,
    work: Option<Task<Finished>>,
    installing: Option<Installing>,
    /// What the installation has done.
    messages: Vec<String>,
    /// Why the last attempt failed.
    error: Option<String>,
}

fn describe(error: &anyhow::Error) -> String {
    sentence(&error.to_string())
}

impl Setup {
    /// `device` comes with the address of this computer in the same network. `brought` is the
    /// key that the user wants to install. Otherwise, a new one is offered.
    pub(super) fn new(
        device: Option<(Device, Option<&str>)>,
        brought: Option<String>,
        shared: &Shared,
    ) -> Self {
        let (device, here) = device.unzip();
        let has_tailscale_ssh = device.as_ref().is_some_and(|d| d.has_tailscale_ssh);
        let of_device = |get: fn(&Device) -> &String| device.as_ref().map(get).cloned();
        let direction = if has_tailscale_ssh {
            // No key makes a difference there.
            Direction::ToHost
        } else {
            Direction::Both
        };
        let mut setup = Self {
            input: Input {
                address: of_device(|d| &d.address).unwrap_or_default(),
                name: of_device(|d| &d.name).unwrap_or_default(),
                ..Input::default()
            },
            key: KeyChoice::Any,
            new_key: None,
            awaits_key: !has_tailscale_ssh,
            brought,
            side: Side::Ours,
            end_height: 60.0,
            both_ways: BothWays::new(direction, here.flatten(), shared),
            advice: None,
            is_installed: false,
            device,
            login: Ok(()),
            plan: Err(String::new()),
            work: None,
            installing: None,
            messages: Vec::new(),
            error: None,
        };
        setup.update(&shared.paths);
        setup
    }

    const fn direction(&self) -> Direction {
        self.both_ways.direction
    }

    /// The key with which we log in there, if that is set up.
    fn our_key(&self) -> &KeyChoice {
        if self.direction().goes_there() {
            &self.key
        } else {
            &KeyChoice::Any
        }
    }

    fn has_tailscale_ssh(&self) -> bool {
        self.device.as_ref().is_some_and(|d| d.has_tailscale_ssh)
    }

    fn entry(&self) -> Result<Entry<'_>, String> {
        self.input.entry(match self.our_key() {
            KeyChoice::Any => None,
            KeyChoice::New => self.new_key.as_ref().map(|key| Key::New(key.name())),
            KeyChoice::Existing(name) => Some(Key::Existing(name)),
        })
    }

    fn update(&mut self, paths: &Paths) {
        let (login, plan) = match self.entry() {
            Err(problem) => (Err(problem.clone()), Err(problem)),
            Ok(entry) => (
                check_login(&entry).map_err(|e| describe(&e)),
                make_plan(paths, &entry, self.direction()),
            ),
        };
        self.login = login;
        self.advice = ssh_include::advice(paths);
        self.plan = plan;
    }

    /// Chooses a new key, unless the user came with one.
    fn choose_key(&mut self, keys: &[KeyEntry]) {
        let brought = self.brought.take();
        let known = brought.filter(|name| keys.iter().any(|key| key.name == *name));
        self.key = known.map_or(KeyChoice::New, KeyChoice::Existing);
    }

    /// Whether a key is installed on either side.
    fn installs(&self) -> bool {
        let has_keys = *self.our_key() != KeyChoice::Any || self.direction().comes_here();
        has_keys && !self.has_tailscale_ssh()
    }

    /// The name of the host, as far as the user has entered it.
    fn host(&self) -> &str {
        let name = self.input.name.trim();
        if name.is_empty() {
            self.input.address.trim()
        } else {
            name
        }
    }

    /// What the two halves are called: from which computer to which one the key leads.
    fn titles(&self) -> (String, String) {
        let (there, back) = self.directions();
        let goes_there = if *self.our_key() == KeyChoice::Any {
            ""
        } else {
            " key"
        };
        let theirs = if self.direction().comes_here() {
            format!("{back} key")
        } else {
            // Only our key is added there.
            called_in_title(self.host())
        };
        (format!("{there}{goes_there}"), theirs)
    }

    /// The names of the two directions, as they are offered.
    fn directions(&self) -> (String, String) {
        let here = printable(self.both_ways.own_name());
        let there = called_in_title(self.host());
        (format!("{here} to {there}"), format!("{there} to {here}"))
    }

    /// Names a new key after the host.
    fn suggest_name(&mut self, keys: &[KeyEntry]) {
        let host = short_name(self.host()).to_owned();
        if let Some(key) = &mut self.new_key {
            key.suggest_for(&host, keys);
        }
    }

    /// Name of the key that is installed there.
    fn key_name(&self) -> &str {
        match self.our_key() {
            KeyChoice::Any => "",
            KeyChoice::New => self.new_key.as_ref().map_or("", NewKey::name),
            KeyChoice::Existing(name) => name,
        }
    }

    /// Whether the next step is to install the key.
    fn has_to_install(&self) -> bool {
        self.installs() && !self.is_installed
    }

    /// Why a new key cannot be created here yet.
    fn our_problem(&self) -> Option<String> {
        let key = self.new_key.as_ref();
        key.filter(|_| *self.our_key() == KeyChoice::New)
            .and_then(NewKey::problem)
    }

    /// The same, here or on the host.
    fn key_problem(&self) -> Option<String> {
        self.our_problem()
            .or_else(|| self.both_ways.problem().filter(|_| self.has_to_install()))
    }

    fn is_ready(&self) -> bool {
        !self.awaits_key && self.login.is_ok() && self.key_problem().is_none() && self.plan.is_ok()
    }

    /// Starts to create the key, and to change the configuration if the host is ready.
    fn start(&mut self, ui: &Ui, paths: &Paths) {
        self.error = None;
        let (input, paths) = (self.input.clone(), paths.clone());
        let approved = if self.has_to_install() {
            None
        } else {
            match std::mem::replace(&mut self.plan, Err(String::new())) {
                Ok(plan) => Some(plan),
                Err(_) => return,
            }
        };
        let (request, existing) = match self.our_key().clone() {
            KeyChoice::Any => (None, None),
            KeyChoice::New => (self.new_key.as_mut().map(NewKey::take), None),
            KeyChoice::Existing(name) => (None, Some(name)),
        };
        let direction = self.direction();
        self.work = Some(Task::action(ui.ctx(), move || {
            carry_out(
                &paths,
                &input,
                direction,
                (request.as_ref(), existing),
                approved,
            )
        }));
    }

    /// Takes the result of the work, once it is there.
    fn finished(&mut self) -> Option<Finished> {
        let mut work = self.work.take()?;
        work.poll();
        match work {
            Task::Running(_) => {
                self.work = Some(work);
                None
            }
            Task::Done(finished) => Some(finished),
            Task::Failed => Some(Finished {
                created: None,
                result: Err("The operation failed unexpectedly.".to_owned()),
            }),
        }
    }
}

/// What saving would do. If only the host logs in here, one that is known already needs no
/// change.
fn make_plan(paths: &Paths, entry: &Entry<'_>, direction: Direction) -> Result<Plan, String> {
    let plan = || {
        if !direction.goes_there() && tailnet::is_known(paths, entry.name)? {
            return tailnet::no_change(paths);
        }
        tailnet::plan(paths, entry)
    };
    plan().map_err(|error| describe(&error))
}

/// Creates the key, and makes the change that the user has seen.
fn carry_out(
    paths: &Paths,
    input: &Input,
    direction: Direction,
    (request, existing): (Option<&Request>, Option<String>),
    approved: Option<Plan>,
) -> Finished {
    if let Some(Err(error)) = request.map(|request| request.run(paths)) {
        return Finished {
            created: None,
            result: Err(sentence(&error)),
        };
    }
    let created = request.map(|request| request.name.clone());
    let key = created.clone().or(existing);
    let result = approved.map(|plan| save(paths, input, direction, key.as_deref(), &plan));
    Finished {
        created,
        result: result.transpose(),
    }
}

/// Adds the host to the configuration, and tells what to know about it.
fn save(
    paths: &Paths,
    input: &Input,
    direction: Direction,
    key: Option<&str>,
    approved: &Plan,
) -> Result<String, String> {
    let entry = input.entry(key.map(Key::Existing))?;
    let mut plan = make_plan(paths, &entry, direction)?;
    let is_same = plan.file.path() == approved.file.path()
        && plan.file.text() == approved.file.text()
        && plan.text == approved.text;
    if !is_same {
        return Err(CHANGED.to_owned());
    }
    if plan.text == plan.file.text() {
        return Ok(format!(
            "{} was in your SSH configuration before.",
            entry.name
        ));
    }
    let saved = plan.file.save(&plan.text);
    saved.map_err(|error| sentence(&error.to_string()))?;
    let path = plan.file.path().display().to_string();
    record(paths, "Changed the SSH configuration", &path);
    let name = entry.name;
    let is_new = !Document::parse(approved.file.text()).names_host(name);
    let done = if is_new { "Added" } else { "Updated" };
    let saved = format!("{done} {name} in ~/.ssh/keymanager.conf.");
    Ok(match ssh_include::advice(paths) {
        Some(advice) => format!("{saved}\n\n{advice}"),
        None => saved,
    })
}

impl Hosts {
    pub(super) fn setup(&mut self, ui: &Ui, shared: &mut Shared, keys: &mut SshKeys) {
        self.go_on(ui, shared, keys);
        self.watch_installation(ui, shared);
        let Some(setup) = &mut self.setup else {
            return;
        };
        let keys = keys.listed(ui, shared);
        if setup.awaits_key
            && let Some(keys) = keys
        {
            setup.awaits_key = false;
            if let Ok(keys) = keys {
                setup.choose_key(keys);
                setup.offer_new_key(shared, keys);
            }
            setup.update(&shared.paths);
        }
        let is_working = setup.work.is_some();
        // In one column, the buttons would be below the end of most windows.
        let has_two = setup.installs() && setup.installing.is_none();
        let (is_wide, width) = form_width(ui.ctx(), has_two);
        let (dismissed, pressed) = form_dialog(ui.ctx(), "host-setup", width, |ui| {
            if let Some(installing) = &mut setup.installing {
                let cancel = installing.show(ui);
                return Pressed { cancel, go: false };
            }
            let form = |ui: &mut Ui| form(ui, setup, shared, keys, is_wide);
            ui.add_enabled_ui(!is_working, form).inner
        });
        let cancel = pressed.cancel || dismissed;
        if let Some(installing) = &setup.installing {
            if pressed.cancel || dismissed && installing.can_stop() {
                setup.installing = None;
                setup.update(&shared.paths);
            }
        } else if is_working {
            // The work would go on without the form, and then ask questions.
        } else if cancel {
            self.setup = None;
        } else if pressed.go {
            setup.start(ui, &shared.paths);
        }
    }

    /// Continues when the work in the background has ended.
    fn go_on(&mut self, ui: &Ui, shared: &mut Shared, keys: &mut SshKeys) {
        let Some(setup) = &mut self.setup else {
            return;
        };
        let Some(finished) = setup.finished() else {
            return;
        };
        let mut news = Vec::new();
        if let Some(name) = finished.created {
            news.push(format!("Created {name}."));
            // From now on it is like any other key, so that another attempt
            // cannot create a second one.
            setup.key = KeyChoice::Existing(name.clone());
            setup.new_key = None;
            self.key = name;
            keys.refresh();
        }
        match finished.result {
            Err(error) => {
                setup.update(&shared.paths);
                news.push(error);
                setup.error = Some(news.join(" "));
            }
            Ok(saved) => {
                let is_saved = saved.is_some();
                let messages = std::mem::take(&mut setup.messages);
                // More than that the key works has to be read in peace.
                let mut long = None;
                if is_saved && messages.len() > 1 {
                    long = Some([messages, saved.into_iter().collect()].concat());
                } else {
                    news.extend(messages);
                    news.extend(saved);
                }
                if !news.is_empty() {
                    shared.notices.success(news.join(" "));
                }
                if is_saved {
                    let host = setup.entry().map(|entry| entry.name.to_owned());
                    shared.ssh_config_changed = true;
                    if setup.device.is_none()
                        && let Ok(entry) = setup.entry()
                    {
                        self.wanted = Some(host_id(entry.name, 0));
                    }
                    self.refresh();
                    self.setup = None;
                    if let (Some(messages), Ok(host)) = (long, host) {
                        self.tell_outcome(shared, &host, messages);
                    }
                } else if setup.has_to_install() {
                    setup.install(ui, shared);
                }
            }
        }
    }

    /// Continues when the installation has ended. The host is added only if it worked.
    fn watch_installation(&mut self, ui: &Ui, shared: &mut Shared) {
        let Some(setup) = &mut self.setup else {
            return;
        };
        let result = setup.installing.as_mut().and_then(Installing::result);
        let Some(result) = result else {
            return;
        };
        setup.installing = None;
        match result {
            Err(problem) => {
                let problem = problem.trim_end();
                let end = if problem.ends_with('.') { "" } else { "." };
                let advice = if setup.direction().goes_there() {
                    let (only_there, _) = setup.directions();
                    format!(
                        " To add only the host, choose \u{201c}{only_there}\u{201d} and \
                         \u{201c}No key\u{201d}."
                    )
                } else {
                    String::new()
                };
                setup.error = Some(format!(
                    "{problem}{end}\n\nThe host was not added. Try again.{advice}"
                ));
                setup.update(&shared.paths);
            }
            Ok(messages) => {
                setup.is_installed = true;
                setup.messages = messages;
                setup.start(ui, &shared.paths);
            }
        }
    }
}

impl Setup {
    /// Starts to install the key.
    fn install(&mut self, ui: &Ui, shared: &Shared) {
        let key = match self.our_key().clone() {
            KeyChoice::Any => None,
            KeyChoice::Existing(key) => Some(key),
            // It is created first, and then exists.
            KeyChoice::New => return,
        };
        let both_ways = self.both_ways.take();
        let started = self.entry().and_then(|entry| {
            let wish = Wish {
                // Not by the new name, which OpenSSH does not know yet.
                host: entry.login(),
                port: entry.port,
                key,
                both_ways,
            };
            Installing::start(ui, shared, wish)
        });
        match started {
            Ok(installing) => self.installing = Some(installing),
            Err(error) => {
                self.error = Some(error);
                self.update(&shared.paths);
            }
        }
    }

    /// Prepares the fields for a new key, if one is chosen.
    fn offer_new_key(&mut self, shared: &Shared, keys: &[KeyEntry]) {
        if self.key == KeyChoice::New && self.new_key.is_none() {
            self.new_key = Some(NewKey::for_host(&shared.settings.defaults, keys));
            self.suggest_name(keys);
        }
    }
}

/// Draws the form, with our key on the left and the one of the host on the right.
fn form(
    ui: &mut Ui,
    setup: &mut Setup,
    shared: &Shared,
    keys: Option<Result<&[KeyEntry], &str>>,
    is_wide: bool,
) -> Pressed {
    if let Some(device) = &setup.device {
        ui.heading(format!("Set up {}", printable(&device.name)));
        if device.has_tailscale_ssh {
            callout(ui, Tone::Info, TAILSCALE_SSH);
        }
    } else {
        ui.heading("Add a host");
    }
    let mut changed = false;
    if !setup.has_tailscale_ssh() {
        let host = setup.host().to_owned();
        let can_choose = !setup.is_installed;
        let choose = |ui: &mut Ui| setup.both_ways.choose_direction(ui, &host);
        changed |= ui.add_enabled_ui(can_choose, choose).inner;
    }
    let has_tabs = !is_wide && setup.installs();
    if !has_tabs {
        setup.side = Side::Ours;
    } else if setup.is_installed {
        // Only the configuration here is left to do.
        setup.side = Side::Ours;
    } else {
        tabs(ui, setup);
    }
    let is_open = !setup.is_installed;
    let count = if is_wide && setup.installs() { 2 } else { 1 };
    above_the_end(ui, setup.end_height, |ui| {
        columns(ui, count, 380.0, |ui, index| {
            if index == 1 || (has_tabs && setup.side == Side::Theirs) {
                their_side(ui, setup, is_open);
            } else {
                changed |= our_side(ui, setup, shared, keys, is_open);
            }
        });
    });
    let start = ui.cursor().top();
    let pressed = end(ui, setup, has_tabs, changed, &shared.paths);
    setup.end_height = ui.cursor().top() - start;
    pressed
}

/// What stays below the two halves: problems and the buttons.
fn end(ui: &mut Ui, setup: &mut Setup, has_tabs: bool, changed: bool, paths: &Paths) -> Pressed {
    if changed {
        setup.error = None;
        setup.update(paths);
    }
    if setup.work.is_some() {
        working(ui, "Setting up the host");
    } else {
        show_problems(ui, setup);
    }
    if has_tabs && setup.side == Side::Ours && !setup.is_installed {
        // What is missing here is shown above.
        let is_done = !setup.awaits_key && setup.login.is_ok() && setup.our_problem().is_none();
        let (cancel, _, go) = step_buttons(ui, false, "Continue", is_done);
        if go {
            setup.side = Side::Theirs;
        }
        return Pressed { cancel, go: false };
    }
    let label = if setup.has_to_install() {
        "Set up"
    } else {
        "Save"
    };
    let has_back = setup.side == Side::Theirs;
    let (cancel, back, go) = step_buttons(ui, has_back, label, setup.is_ready());
    if back {
        setup.side = Side::Ours;
    }
    Pressed { cancel, go }
}

/// Lets the user switch between the two halves.
fn tabs(ui: &mut Ui, setup: &mut Setup) {
    let (ours, theirs) = setup.titles();
    ui.horizontal_wrapped(|ui| {
        ui.selectable_value(&mut setup.side, Side::Ours, ours);
        ui.selectable_value(&mut setup.side, Side::Theirs, theirs);
    });
}

/// Our key, and what changes on this computer. Returns whether something changed that the
/// configuration contains.
fn our_side(
    ui: &mut Ui,
    setup: &mut Setup,
    shared: &Shared,
    keys: Option<Result<&[KeyEntry], &str>>,
    is_open: bool,
) -> bool {
    let (title, _) = setup.titles();
    card_beside(ui, &title, |ui| {
        // After the installation, the key would be on another host than the one in the form.
        let mut changed = login_fields(ui, setup, is_open);
        if changed {
            setup.suggest_name(keys.and_then(Result::ok).unwrap_or_default());
        }
        if setup.direction().goes_there() {
            let fields = |ui: &mut Ui| key_fields(ui, setup, shared, keys);
            changed |= ui.add_enabled_ui(is_open, fields).inner;
        } else {
            description(ui, LOGS_IN_ONCE);
        }
        let host = called(setup.host());
        ui.add_space(8.0);
        item_title(ui, "Changes on this computer");
        if let Ok(plan) = &setup.plan {
            let diff = similar::TextDiff::from_lines(plan.file.text(), &plan.text);
            let lines = diff.iter_all_changes().filter_map(|change| {
                let line = change.value().trim_end();
                let is_change = change.tag() != similar::ChangeTag::Equal && !line.is_empty();
                is_change.then_some((change.tag() == similar::ChangeTag::Insert, line))
            });
            if plan.text == plan.file.text() {
                description(
                    ui,
                    format!("{host} stays as it is in your SSH configuration."),
                );
            } else {
                changed_lines(ui, "~/.ssh/keymanager.conf", lines);
            }
        }
        if setup.has_to_install() && setup.direction().comes_here() {
            access_here(ui, &host);
        }
        changed
    })
}

/// The key of the host, and what changes there.
fn their_side(ui: &mut Ui, setup: &mut Setup, is_open: bool) {
    let host = setup.host().to_owned();
    let (_, title) = setup.titles();
    card_beside(ui, &title, |ui| {
        if setup.direction().comes_here() {
            ui.add_enabled_ui(is_open, |ui| setup.both_ways.show(ui, &host));
            ui.add_space(8.0);
        }
        let key = Some(setup.key_name()).filter(|name| !name.is_empty());
        setup.both_ways.changes(ui, &host, key);
    });
}

/// How this computer reaches the host. Returns whether something changed.
fn login_fields(ui: &mut Ui, setup: &mut Setup, is_open: bool) -> bool {
    let input = &mut setup.input;
    let mut changed = false;
    let mut field = |ui: &mut Ui, is_open, label: Caption<'_>, text: &mut String, hint| {
        let field = |ui: &mut Ui| text_field(ui, label, text, hint).changed();
        changed |= ui.add_enabled_ui(is_open, field).inner;
    };
    columns(ui, 2, 160.0, |ui, index| {
        if index == 0 {
            let label = "Address".into();
            field(ui, is_open, label, &mut input.address, "server.example.org");
        } else {
            let label = Caption::said("User name", "User name there");
            field(ui, is_open, label, &mut input.user, "same as here");
        }
    });
    columns(ui, 2, 160.0, |ui, index| {
        if index == 0 {
            field(ui, is_open, "Port".into(), &mut input.port, "22");
        } else {
            // The name matters only here, so it can change until the end.
            let label = "Name in the configuration".into();
            field(ui, true, label, &mut input.name, "same as the address");
        }
    });
    changed
}

/// The choice of the key, and the fields for a new one. Returns whether
/// something changed that the configuration contains.
fn key_fields(
    ui: &mut Ui,
    setup: &mut Setup,
    shared: &Shared,
    keys: Option<Result<&[KeyEntry], &str>>,
) -> bool {
    let known = keys.and_then(Result::ok).unwrap_or_default();
    let (before, name) = (setup.key.clone(), setup.key_name().to_owned());
    let count = 1 + usize::from(setup.key == KeyChoice::New);
    columns(ui, count, 160.0, |ui, index| {
        if index == 0 {
            key_choice(ui, setup, known);
        } else if let Some(key) = &mut setup.new_key {
            key.name_field(ui);
        }
    });
    if let Some(Err(error)) = keys {
        callout(ui, Tone::Error, error);
    }
    if setup.key != before {
        // The user was faster than the list.
        setup.awaits_key = false;
        setup.offer_new_key(shared, known);
    }
    if setup.key == KeyChoice::New
        && let Some(key) = &mut setup.new_key
    {
        key.show_short(ui);
        if let Some(problem) = key.problem() {
            callout(ui, Tone::Warning, &problem);
        }
    }
    setup.key != before || setup.key_name() != name
}

fn key_choice(ui: &mut Ui, setup: &mut Setup, known: &[KeyEntry]) {
    let (new, any) = ("New key", "No key");
    labelled(ui, "Key", |ui| {
        let chosen = match &setup.key {
            _ if setup.awaits_key => "Looking for keys",
            KeyChoice::Any => any,
            KeyChoice::New => new,
            KeyChoice::Existing(name) => name,
        };
        ComboBox::from_id_salt("setup-key")
            .selected_text(chosen.to_owned())
            .width(ui.available_width().min(220.0))
            .truncate()
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut setup.key, KeyChoice::New, new);
                for key in known {
                    let choice = KeyChoice::Existing(key.name.clone());
                    ui.selectable_value(&mut setup.key, choice, &key.name);
                }
                ui.selectable_value(&mut setup.key, KeyChoice::Any, any)
                    .on_hover_text("Adds only the host to your SSH configuration");
            })
            .response
    });
}

/// Tells what is wrong with the input, apart from the keys.
fn show_problems(ui: &mut Ui, setup: &Setup) {
    if setup.is_installed {
        ui.label("The key is installed there. The host still has to be added.");
    }
    if setup.input.address.trim().is_empty() {
        description(ui, "Enter the address of the host.");
    } else if let Err(problem) = &setup.login {
        callout(ui, Tone::Warning, problem);
    } else if setup.our_problem().is_some() {
        // It is beside the field.
    } else if let Err(problem) = &setup.plan {
        callout(ui, Tone::Warning, problem);
    }
    if let Some(advice) = &setup.advice {
        callout(ui, Tone::Warning, advice);
    }
    if let Some(error) = &setup.error {
        callout(ui, Tone::Error, error);
    }
}
