//! The form that sets up a host for the first time: installs a key there, and
//! adds the host to the SSH configuration if the user wants that.

use super::{Hosts, install_key};
use crate::activity::record;
use crate::gui::commands::Intent;
use crate::gui::pages::Shared;
use crate::gui::widgets::{buttons, dialog, diff_lines, sentence, text_field};
use crate::tailnet::{self, Entry, NEEDS_INCLUDE, Plan, TAILSCALE_SSH, check_login};
use egui::{ComboBox, RichText, Ui};
use egui_phosphor::regular as icon;
use km_platform::paths::Paths;
use km_ssh::tailscale::Device;

/// What to know before leaving the configuration alone.
const NOT_SAVED: &str = "Nothing is written to your SSH configuration. OpenSSH then finds the key \
    only if it has a usual name, such as id_ed25519, or is in your agent.";

// Each one is a checkbox or a wish of the page, and every combination is valid.
#[expect(clippy::struct_excessive_bools, reason = "independent choices")]
pub(super) struct Setup {
    /// The device in the Tailscale network, unless the user types an address.
    device: Option<Device>,
    address: String,
    /// Empty stands for the address.
    name: String,
    user: String,
    port: String,
    /// Name of the key to log in with. Empty leaves the choice to OpenSSH.
    key: String,
    /// Whether to take the key of the page, once the keys are known.
    awaits_key: bool,
    install: bool,
    /// Whether the host may log in here too.
    both_ways: bool,
    /// Whether to add the host to the configuration.
    save: bool,
    /// Whether the input is usable, apart from the configuration.
    login: Result<(), String>,
    /// What saving would do with the current input.
    plan: Result<Plan, String>,
}

impl Setup {
    pub(super) fn new(device: Option<Device>, paths: &Paths) -> Self {
        let has_tailscale_ssh = device.as_ref().is_some_and(|d| d.has_tailscale_ssh);
        let of_device = |get: fn(&Device) -> &String| device.as_ref().map(get).cloned();
        let mut setup = Self {
            address: of_device(|d| &d.address).unwrap_or_default(),
            name: of_device(|d| &d.name).unwrap_or_default(),
            user: String::new(),
            port: String::new(),
            key: String::new(),
            awaits_key: !has_tailscale_ssh,
            install: !has_tailscale_ssh,
            both_ways: false,
            // An entry that OpenSSH does not read yet would be of little use.
            save: !tailnet::needs_include(paths),
            device,
            login: Ok(()),
            plan: Err(String::new()),
        };
        setup.update(paths);
        setup
    }

    fn has_tailscale_ssh(&self) -> bool {
        self.device.as_ref().is_some_and(|d| d.has_tailscale_ssh)
    }

    fn port(&self) -> Result<Option<u16>, String> {
        match self.port.trim() {
            "" => Ok(None),
            text => match text.parse() {
                Ok(port) if port > 0 => Ok(Some(port)),
                _ => Err("The port must be a number from 1 to 65535.".to_owned()),
            },
        }
    }

    fn entry(&self) -> Result<Entry<'_>, String> {
        let given = |text: &&str| !text.is_empty();
        let address = self.address.trim();
        Ok(Entry {
            name: Some(self.name.trim()).filter(given).unwrap_or(address),
            address,
            user: Some(self.user.trim()).filter(given),
            port: self.port()?,
            key: Some(self.key.as_str()).filter(given),
        })
    }

    fn update(&mut self, paths: &Paths) {
        let describe = |error: anyhow::Error| sentence(&error.to_string());
        let (login, plan) = match self.entry() {
            Err(problem) => (Err(problem.clone()), Err(problem)),
            Ok(entry) => (
                check_login(&entry).map_err(describe),
                tailnet::plan(paths, &entry).map_err(describe),
            ),
        };
        self.login = login;
        self.plan = plan;
    }

    fn installs(&self) -> bool {
        self.install && !self.key.is_empty()
    }

    fn is_ready(&self) -> bool {
        self.login.is_ok()
            && if self.save {
                self.plan.is_ok()
            } else {
                self.installs()
            }
    }
}

impl Hosts {
    pub(super) fn setup(&mut self, ui: &Ui, shared: &mut Shared, keys: &[String]) {
        let Some(setup) = &mut self.setup else {
            return;
        };
        if setup.awaits_key && !keys.is_empty() {
            setup.awaits_key = false;
            setup.key.clone_from(&self.key);
            setup.update(&shared.paths);
        }
        let (dismissed, (cancel, go)) = dialog(ui.ctx(), "host-setup", 520.0, |ui| {
            form(ui, setup, shared, keys)
        });
        if go {
            self.finish_setup(shared);
        } else if cancel || dismissed {
            self.setup = None;
        }
    }

    fn finish_setup(&mut self, shared: &mut Shared) {
        let Some(mut setup) = self.setup.take() else {
            return;
        };
        if setup.save && !save(&mut setup, shared) {
            self.setup = Some(setup);
            return;
        }
        if setup.save {
            self.refresh();
        }
        if let Ok(entry) = setup.entry()
            && let Some(key) = entry.key.filter(|_| setup.install)
        {
            // Not by the new name: that would offer only the new key, which the
            // host does not accept yet.
            install_key(shared, key, &entry.login(), entry.port, setup.both_ways);
        }
    }
}

/// Adds the host to the configuration. Returns whether that worked.
fn save(setup: &mut Setup, shared: &mut Shared) -> bool {
    let Ok(plan) = &mut setup.plan else {
        return false;
    };
    if let Err(error) = plan.file.save(&plan.text) {
        // The file may have changed since the form was opened.
        shared.notices.error(sentence(&error.to_string()));
        setup.update(&shared.paths);
        return false;
    }
    let path = plan.file.path().display().to_string();
    record(&shared.paths, "Changed the SSH configuration", &path);
    shared.ssh_config_changed = true;
    let needs_include = plan.needs_include;
    let name = setup.entry().map_or("", |entry| entry.name);
    shared.notices.success(if needs_include {
        format!("Saved. {NEEDS_INCLUDE}")
    } else {
        format!("Added {name} to your SSH configuration.")
    });
    true
}

/// Draws the form. Returns whether to cancel and whether to go on.
fn form(ui: &mut Ui, setup: &mut Setup, shared: &mut Shared, keys: &[String]) -> (bool, bool) {
    let mut changed = false;
    if let Some(device) = &setup.device {
        ui.heading(format!("Set up {}", device.name));
        ui.label(RichText::new(&device.address).weak());
        if device.has_tailscale_ssh {
            ui.label(TAILSCALE_SSH);
        }
    } else {
        ui.heading("Add a host");
        changed |= text_field(ui, "Address", &mut setup.address, "server.example.org").changed();
    }
    changed |= text_field(ui, "User name there", &mut setup.user, "same as here").changed();
    changed |= text_field(ui, "Port", &mut setup.port, "22").changed();

    let caption = ui.label("Key");
    let any = "Whatever OpenSSH finds";
    let chosen = if setup.key.is_empty() {
        any
    } else {
        &setup.key
    };
    let chosen = chosen.to_owned();
    ComboBox::from_id_salt("setup-key")
        .selected_text(chosen)
        .show_ui(ui, |ui| {
            changed |= ui
                .selectable_value(&mut setup.key, String::new(), any)
                .changed();
            for name in keys {
                changed |= ui
                    .selectable_value(&mut setup.key, name.clone(), name)
                    .changed();
            }
        })
        .response
        .labelled_by(caption.id);
    let mut leave = false;
    if keys.is_empty()
        && ui
            .button(format!("{}  Create a key first", icon::KEY))
            .clicked()
    {
        shared.start(Intent::NewSshKey, None);
        leave = true;
    }
    if !setup.key.is_empty() && !setup.has_tailscale_ssh() {
        ui.checkbox(&mut setup.install, "Install the key there")
            .on_hover_text("Opens a terminal, where you may have to enter a password once");
        ui.add_enabled_ui(setup.install, |ui| {
            let text = "Set up both ways: also let it log in to this computer";
            ui.checkbox(&mut setup.both_ways, text)
                .on_hover_text("The terminal asks you to confirm this");
        });
    }
    ui.checkbox(&mut setup.save, "Add it to your SSH configuration");
    if setup.save {
        changed |= text_field(
            ui,
            "Name in the configuration",
            &mut setup.name,
            "same as the address",
        )
        .changed();
    }
    if changed {
        setup.update(&shared.paths);
    }

    ui.separator();
    show_outcome(ui, setup);
    let label = if setup.save { "Save" } else { "Set up" };
    let (cancel, go) = buttons(ui, label, setup.is_ready());
    (cancel || leave, go)
}

/// Tells what is wrong with the input, or what will happen.
fn show_outcome(ui: &mut Ui, setup: &Setup) {
    if setup.address.trim().is_empty() {
        ui.label("Enter the address of the host.");
        return;
    }
    if let Err(problem) = &setup.login {
        ui.label(problem);
        return;
    }
    if !setup.save {
        ui.label(NOT_SAVED);
        return;
    }
    match &setup.plan {
        Err(problem) => {
            ui.label(problem);
        }
        Ok(plan) => {
            let path = plan.file.path().display();
            ui.label(format!("This is added to {path}, after a backup:"));
            diff_lines(ui, plan.file.text(), &plan.text);
            if plan.needs_include {
                ui.label(NEEDS_INCLUDE);
            }
        }
    }
}
