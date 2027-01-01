//! The form that sets up a host for the first time: creates a key if the user
//! wants a new one, adds the host to the SSH configuration, and installs the key
//! there.

use super::{Hosts, host_id, install_key, remote_name_field, remote_name_problem};
use crate::activity::record;
use crate::gui::pages::Shared;
use crate::gui::pages::ssh_keys::SshKeys;
use crate::gui::pages::ssh_keys::new_key::{NewKey, Request};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    buttons, callout, columns, description, diff_lines, form_dialog, item_title, labelled,
    section_gap, sentence, text_field, working,
};
use crate::gui::worker::Task;
use crate::messages::printable;
use crate::tailnet::{self, Entry, Key, NEEDS_INCLUDE, Plan, TAILSCALE_SSH, check_login};
use egui::{ComboBox, Ui};
use km_platform::paths::Paths;
use km_ssh::store::KeyEntry;
use km_ssh::tailscale::Device;

/// What to know before leaving the configuration alone.
const NOT_SAVED: &str = "Nothing is written to your SSH configuration. OpenSSH then finds the key \
    only if it has a usual name, such as id_ed25519, or is in your agent.";
/// Why a change is not saved that differs from the one in the form.
const CHANGED: &str = "Your SSH configuration has changed in the meantime. Check the new preview, \
    then save again.";
/// What is left to do if no terminal opened.
const ONLY_INSTALL: &str = "The host is in your SSH configuration. The key still has to be \
    installed there.";

/// Width of the form with two columns, and with one, which is as wide as the
/// widest field.
const WIDE: f32 = 860.0;
const NARROW: f32 = 480.0;

/// The key to log in with.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyChoice {
    /// Leaves the choice to OpenSSH.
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
    fn port(&self) -> Result<Option<u16>, String> {
        match self.port.trim() {
            "" => Ok(None),
            text => match text.parse() {
                Ok(port) if port > 0 => Ok(Some(port)),
                _ => Err("The port must be a number from 1 to 65535.".to_owned()),
            },
        }
    }

    fn entry<'a>(&'a self, key: Option<Key<'a>>) -> Result<Entry<'a>, String> {
        let given = |text: &&str| !text.is_empty();
        let address = self.address.trim();
        Ok(Entry {
            name: Some(self.name.trim()).filter(given).unwrap_or(address),
            address,
            user: Some(self.user.trim()).filter(given),
            port: self.port()?,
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

// Each one is a checkbox or a wish of the page, and every combination is valid.
#[expect(clippy::struct_excessive_bools, reason = "independent choices")]
pub(super) struct Setup {
    /// The device in the Tailscale network, unless the user types an address.
    device: Option<Device>,
    input: Input,
    key: KeyChoice,
    /// The fields for a new key, once the user wants one.
    new_key: Option<NewKey>,
    /// Whether to choose a key once the existing ones are known.
    awaits_key: bool,
    install: bool,
    /// Whether the host may log in here too.
    both_ways: bool,
    /// File name for the key of the host. Empty for the usual one.
    remote_name: String,
    /// Whether to add the host to the configuration.
    save: bool,
    /// Whether the host is in the configuration by now.
    is_saved: bool,
    /// Whether the input is usable, apart from the configuration.
    login: Result<(), String>,
    /// What saving would do with the current input.
    plan: Result<Plan, String>,
    work: Option<Task<Finished>>,
    /// Why the last attempt failed.
    error: Option<String>,
}

fn describe(error: &anyhow::Error) -> String {
    sentence(&error.to_string())
}

impl Setup {
    pub(super) fn new(device: Option<Device>, paths: &Paths) -> Self {
        let has_tailscale_ssh = device.as_ref().is_some_and(|d| d.has_tailscale_ssh);
        let of_device = |get: fn(&Device) -> &String| device.as_ref().map(get).cloned();
        let mut setup = Self {
            input: Input {
                address: of_device(|d| &d.address).unwrap_or_default(),
                name: of_device(|d| &d.name).unwrap_or_default(),
                ..Input::default()
            },
            key: KeyChoice::Any,
            new_key: None,
            awaits_key: !has_tailscale_ssh,
            install: !has_tailscale_ssh,
            both_ways: false,
            remote_name: String::new(),
            // An entry that OpenSSH does not read yet would be of little use.
            save: !tailnet::needs_include(paths),
            is_saved: false,
            device,
            login: Ok(()),
            plan: Err(String::new()),
            work: None,
            error: None,
        };
        setup.update(paths);
        setup
    }

    fn has_tailscale_ssh(&self) -> bool {
        self.device.as_ref().is_some_and(|d| d.has_tailscale_ssh)
    }

    fn entry(&self) -> Result<Entry<'_>, String> {
        self.input.entry(match &self.key {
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
                tailnet::plan(paths, &entry).map_err(|e| describe(&e)),
            ),
        };
        self.login = login;
        self.plan = plan;
    }

    /// Chooses the key of the page, or a new one if there is none.
    fn choose_key(&mut self, preferred: &str, keys: &[KeyEntry]) {
        let is_known = keys.iter().any(|key| key.name == preferred);
        self.key = match keys.first() {
            None => KeyChoice::New,
            Some(_) if is_known => KeyChoice::Existing(preferred.to_owned()),
            Some(first) => KeyChoice::Existing(first.name.clone()),
        };
    }

    fn installs(&self) -> bool {
        self.install && self.key != KeyChoice::Any
    }

    fn sets_up_both_ways(&self) -> bool {
        self.installs() && self.both_ways
    }

    /// Why a new key cannot be created yet.
    fn key_problem(&self) -> Option<String> {
        let key = self.new_key.as_ref();
        key.filter(|_| self.key == KeyChoice::New)?.problem()
    }

    fn is_ready(&self) -> bool {
        let has_problem = self.key_problem().is_some()
            || (self.sets_up_both_ways() && remote_name_problem(&self.remote_name).is_some());
        if self.awaits_key || self.login.is_err() || has_problem {
            return false;
        }
        if self.save && !self.is_saved {
            self.plan.is_ok()
        } else {
            self.installs()
        }
    }

    /// Starts to create the key and to change the configuration.
    fn start(&mut self, ui: &Ui, paths: &Paths) {
        self.error = None;
        let (input, paths) = (self.input.clone(), paths.clone());
        let approved = if self.save && !self.is_saved {
            match std::mem::replace(&mut self.plan, Err(String::new())) {
                Ok(plan) => Some(plan),
                Err(_) => return,
            }
        } else {
            None
        };
        let (request, existing) = match &self.key {
            KeyChoice::Any => (None, None),
            KeyChoice::New => (self.new_key.as_mut().map(NewKey::take), None),
            KeyChoice::Existing(name) => (None, Some(name.clone())),
        };
        self.work = Some(Task::action(ui.ctx(), move || {
            carry_out(&paths, &input, request.as_ref(), existing, approved)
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

/// Creates the key, and makes the change that the user has seen.
fn carry_out(
    paths: &Paths,
    input: &Input,
    request: Option<&Request>,
    existing: Option<String>,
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
    let result = approved.map(|plan| save(paths, input, key.as_deref(), &plan));
    Finished {
        created,
        result: result.transpose(),
    }
}

/// Adds the host to the configuration, and tells what to know about it.
fn save(
    paths: &Paths,
    input: &Input,
    key: Option<&str>,
    approved: &Plan,
) -> Result<String, String> {
    let entry = input.entry(key.map(Key::Existing))?;
    let mut plan = tailnet::plan(paths, &entry).map_err(|e| describe(&e))?;
    let is_same = plan.file.path() == approved.file.path()
        && plan.file.text() == approved.file.text()
        && plan.text == approved.text;
    if !is_same {
        return Err(CHANGED.to_owned());
    }
    let saved = plan.file.save(&plan.text);
    saved.map_err(|error| sentence(&error.to_string()))?;
    let path = plan.file.path().display().to_string();
    record(paths, "Changed the SSH configuration", &path);
    Ok(if plan.needs_include {
        format!("Saved. {NEEDS_INCLUDE}")
    } else {
        format!("Added {} to your SSH configuration.", entry.name)
    })
}

impl Hosts {
    pub(super) fn setup(&mut self, ui: &Ui, shared: &mut Shared, keys: &mut SshKeys) {
        self.go_on(shared, keys);
        let Some(setup) = &mut self.setup else {
            return;
        };
        let keys = keys.listed(ui, shared);
        if setup.awaits_key
            && let Some(keys) = keys
        {
            setup.awaits_key = false;
            if let Ok(keys) = keys {
                setup.choose_key(&self.key, keys);
                setup.offer_new_key(shared, keys);
            }
            setup.update(&shared.paths);
        }
        let is_working = setup.work.is_some();
        // In one column, the buttons would be below the end of most windows.
        let is_wide = ui.ctx().content_rect().width() >= WIDE + 80.0;
        let width = if is_wide { WIDE } else { NARROW };
        let (dismissed, (cancel, go)) = form_dialog(ui.ctx(), "host-setup", width, |ui| {
            let form = |ui: &mut Ui| form(ui, setup, shared, keys);
            ui.add_enabled_ui(!is_working, form).inner
        });
        if is_working {
            // The work would go on without the form, and then open a terminal.
        } else if cancel || dismissed {
            self.setup = None;
        } else if go {
            if setup.is_saved {
                self.install_new(shared);
            } else {
                setup.start(ui, &shared.paths);
            }
        }
    }

    /// Continues when the work in the background has ended.
    fn go_on(&mut self, shared: &mut Shared, keys: &mut SshKeys) {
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
        setup.update(&shared.paths);
        match finished.result {
            Err(error) => {
                news.push(error);
                setup.error = Some(news.join(" "));
            }
            Ok(saved) => {
                let is_saved = saved.is_some();
                news.extend(saved);
                if !news.is_empty() {
                    shared.notices.success(news.join(" "));
                }
                if is_saved {
                    setup.is_saved = true;
                    shared.ssh_config_changed = true;
                    if setup.device.is_none()
                        && let Ok(entry) = setup.entry()
                    {
                        self.wanted = Some(host_id(entry.name, 0));
                    }
                    self.refresh();
                }
                self.install_new(shared);
            }
        }
    }

    /// Installs the key if the user wants that. The form closes unless that
    /// fails.
    fn install_new(&mut self, shared: &Shared) {
        let Some(setup) = &mut self.setup else {
            return;
        };
        if let KeyChoice::Existing(key) = &setup.key
            && setup.install
            && let Ok(entry) = setup.entry()
        {
            // Not by the new name: that would offer only the new key, which the
            // host does not accept yet.
            let login = entry.login();
            let both_ways = setup.both_ways.then_some(setup.remote_name.as_str());
            if let Err(error) = install_key(shared, key, &login, entry.port, both_ways) {
                setup.error = Some(error);
                return;
            }
        }
        self.setup = None;
    }
}

impl Setup {
    /// Prepares the fields for a new key, if one is chosen.
    fn offer_new_key(&mut self, shared: &Shared, keys: &[KeyEntry]) {
        if self.key == KeyChoice::New && self.new_key.is_none() {
            self.new_key = Some(NewKey::new(&shared.settings.defaults, keys));
        }
    }
}

/// Draws the form. Returns whether to cancel and whether to go on.
fn form(
    ui: &mut Ui,
    setup: &mut Setup,
    shared: &Shared,
    keys: Option<Result<&[KeyEntry], &str>>,
) -> (bool, bool) {
    if let Some(device) = &setup.device {
        ui.heading(format!("Set up {}", printable(&device.name)));
        description(ui, &device.address);
        if device.has_tailscale_ssh {
            callout(ui, Tone::Info, TAILSCALE_SSH);
        }
    } else {
        ui.heading("Add a host");
    }
    let mut changed = false;
    columns(ui, 2, 380.0, |ui, index| {
        if index == 0 {
            // What is in the configuration is changed there from now on.
            let fields = ui.add_enabled_ui(!setup.is_saved, |ui| {
                let changed = login_fields(ui, setup);
                key_fields(ui, setup, shared, keys) || changed
            });
            changed |= fields.inner;
            return;
        }
        ui.scope(|ui| {
            // The choices belong together.
            ui.spacing_mut().item_spacing.y = 2.0;
            choices(ui, setup);
        });
        if !setup.is_saved && setup.save {
            let (label, hint) = ("Name in the configuration", "same as the address");
            changed |= text_field(ui, label, &mut setup.input.name, hint).changed();
        }
        if changed {
            setup.error = None;
            setup.update(&shared.paths);
        }
        section_gap(ui);
        if setup.work.is_some() {
            working(ui, "Setting up the host");
        } else {
            show_outcome(ui, setup);
        }
    });
    if let Some(error) = &setup.error {
        callout(ui, Tone::Error, error);
    }
    let label = match (setup.is_saved, setup.save) {
        (true, _) => "Install key",
        (_, true) => "Save",
        _ => "Set up",
    };
    buttons(ui, label, setup.is_ready())
}

/// What to do with the key and the configuration.
fn choices(ui: &mut Ui, setup: &mut Setup) {
    if setup.key != KeyChoice::Any && !setup.has_tailscale_ssh() {
        ui.checkbox(&mut setup.install, "Install the key there")
            .on_hover_text("Opens a terminal, where you may have to enter a password once");
        ui.add_enabled_ui(setup.install, |ui| {
            let text = "Set up both ways: also let it log in to this computer";
            ui.checkbox(&mut setup.both_ways, text)
                .on_hover_text("The terminal asks you to confirm this");
        });
        if setup.sets_up_both_ways() {
            ui.indent("both-ways", |ui| {
                remote_name_field(ui, &mut setup.remote_name);
            });
        }
    }
    if !setup.is_saved {
        ui.checkbox(&mut setup.save, "Add it to your SSH configuration");
    }
}

/// Returns whether something changed.
fn login_fields(ui: &mut Ui, setup: &mut Setup) -> bool {
    let input = &mut setup.input;
    let mut changed = false;
    if setup.device.is_none() {
        let hint = "server.example.org";
        changed |= text_field(ui, "Address", &mut input.address, hint).changed();
    }
    columns(ui, 2, 160.0, |ui, index| {
        changed |= if index == 0 {
            text_field(ui, "User name there", &mut input.user, "same as here").changed()
        } else {
            text_field(ui, "Port", &mut input.port, "22").changed()
        };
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
    let (new, any) = ("New key…", "Whatever OpenSSH finds");
    let before = setup.key.clone();
    labelled(ui, "Key", |ui| {
        let chosen = match &setup.key {
            _ if setup.awaits_key => "Looking for keys",
            KeyChoice::Any => any,
            KeyChoice::New => new,
            KeyChoice::Existing(name) => name,
        };
        ComboBox::from_id_salt("setup-key")
            .selected_text(chosen.to_owned())
            .width(220.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut setup.key, KeyChoice::New, new);
                ui.selectable_value(&mut setup.key, KeyChoice::Any, any);
                for key in known {
                    let choice = KeyChoice::Existing(key.name.clone());
                    ui.selectable_value(&mut setup.key, choice, &key.name);
                }
            })
            .response
    });
    if let Some(Err(error)) = keys {
        callout(ui, Tone::Error, error);
    }
    let mut changed = setup.key != before;
    if changed {
        // The user was faster than the list.
        setup.awaits_key = false;
        setup.offer_new_key(shared, known);
    }
    if setup.key == KeyChoice::New
        && let Some(key) = &mut setup.new_key
    {
        let name = key.name().to_owned();
        ui.indent("new-key", |ui| key.show_short(ui));
        changed |= key.name() != name;
    }
    changed
}

/// Tells what is wrong with the input, or what will happen.
fn show_outcome(ui: &mut Ui, setup: &Setup) {
    if setup.is_saved {
        ui.label(ONLY_INSTALL);
        return;
    }
    if setup.input.address.trim().is_empty() {
        description(ui, "Enter the address of the host.");
        return;
    }
    if let Err(problem) = &setup.login {
        callout(ui, Tone::Warning, problem);
        return;
    }
    if let Some(problem) = setup.key_problem() {
        description(ui, problem);
    }
    if !setup.save {
        description(ui, NOT_SAVED);
        return;
    }
    match &setup.plan {
        Err(problem) => callout(ui, Tone::Warning, problem),
        Ok(plan) => {
            item_title(ui, "Change to your SSH configuration");
            let path = plan.file.path().display();
            description(ui, format!("Added to {path}, after a backup."));
            ui.scope(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                diff_lines(ui, plan.file.text(), &plan.text);
            });
            if plan.needs_include {
                callout(ui, Tone::Warning, NEEDS_INCLUDE);
            }
        }
    }
}
