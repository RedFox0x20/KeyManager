//! Devices in the Tailscale network, for which the configuration may have no
//! entry yet.

use super::{Hosts, connect, install_key};
use crate::activity::record;
use crate::gui::commands::Intent;
use crate::gui::pages::Shared;
use crate::gui::widgets::{buttons, card, dialog, diff_lines, search_field, sentence, text_field};
use crate::gui::worker::Task;
use crate::rotation::user_files;
use crate::tailnet::{self, Entry, NEEDS_INCLUDE, NOT_DIRECT, Plan, TAILSCALE_SSH};
use egui::{ComboBox, RichText, Ui};
use egui_phosphor::regular as icon;
use km_platform::paths::Paths;
use km_ssh::tailscale::{Device, Tailscale};

/// Number of devices from which on the list can be filtered.
const MANY: usize = 8;

struct Row {
    device: Device,
    /// Name in the SSH configuration.
    host: Option<String>,
}

struct Listed {
    rows: Vec<Row>,
    is_direct: bool,
}

type Loading = Task<Result<Listed, String>>;

#[derive(Default)]
pub(super) struct Tailnet {
    /// What was found last, which stays visible while it is read again.
    listed: Option<Result<Listed, String>>,
    loading: Option<Loading>,
    is_outdated: bool,
    show_all: bool,
    filter: String,
    setup: Option<Setup>,
}

/// The form for a new entry in the configuration.
struct Setup {
    device: Device,
    name: String,
    user: String,
    /// Name of the key to log in with. Empty leaves the choice to OpenSSH.
    key: String,
    install: bool,
    /// Whether the device may log in here too.
    both_ways: bool,
    /// What saving would do with the current input.
    plan: Result<Plan, String>,
}

impl Setup {
    fn new(device: Device, key: String, paths: &Paths) -> Self {
        let mut setup = Self {
            name: device.name.clone(),
            user: String::new(),
            install: !device.has_tailscale_ssh,
            both_ways: false,
            device,
            key,
            plan: Err(String::new()),
        };
        setup.update(paths);
        setup
    }

    fn entry(&self) -> Entry<'_> {
        let given = |text: &str| !text.is_empty();
        Entry {
            name: self.name.trim(),
            address: &self.device.address,
            user: Some(self.user.trim()).filter(|text| given(text)),
            key: Some(self.key.as_str()).filter(|text| given(text)),
        }
    }

    fn update(&mut self, paths: &Paths) {
        self.plan = tailnet::plan(paths, &self.entry()).map_err(|e| sentence(&e.to_string()));
    }
}

fn load(tailscale: &Tailscale, paths: &Paths) -> Result<Listed, String> {
    let network = tailscale.network().map_err(|e| sentence(&e.to_string()))?;
    // The page shows this error for the configured hosts already.
    let files = user_files(paths).unwrap_or_default();
    let row = |device| Row {
        host: tailnet::configured_as(&files, &device),
        device,
    };
    Ok(Listed {
        is_direct: network.is_direct,
        rows: network.devices.into_iter().map(row).collect(),
    })
}

impl Tailnet {
    /// Asks for the devices again, once they are shown.
    pub(super) const fn refresh(&mut self) {
        self.is_outdated = true;
    }

    fn poll(&mut self, ui: &Ui, tailscale: &Tailscale, paths: &Paths) {
        if self.loading.is_none() && (self.is_outdated || self.listed.is_none()) {
            self.is_outdated = false;
            let (tailscale, paths) = (tailscale.clone(), paths.clone());
            self.loading = Some(Task::spawn(ui.ctx(), move || load(&tailscale, &paths)));
        }
        let Some(mut task) = self.loading.take() else {
            return;
        };
        task.poll();
        match task {
            Task::Running(_) => self.loading = Some(task),
            Task::Done(result) => self.listed = Some(result),
            Task::Failed => {
                self.listed = Some(Err("Reading the devices failed unexpectedly.".to_owned()));
            }
        }
    }
}

impl Hosts {
    /// Shows the devices, if Tailscale is installed.
    pub(super) fn tailnet(&mut self, ui: &mut Ui, shared: &mut Shared, keys: &[String]) {
        let Some(tailscale) = shared.tailscale.clone() else {
            return;
        };
        self.tailnet.poll(ui, &tailscale, &shared.paths);
        card(ui, "Tailscale", |ui| {
            // Taken out, since the buttons change the other parts of the page.
            match self.tailnet.listed.take() {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Looking for devices");
                    });
                }
                Some(listed) => {
                    match &listed {
                        Ok(listed) => self.devices(ui, listed, shared),
                        Err(error) => {
                            ui.label(error);
                        }
                    }
                    self.tailnet.listed = Some(listed);
                }
            }
        });
        self.setup(ui, shared, keys);
    }

    fn devices(&mut self, ui: &mut Ui, listed: &Listed, shared: &mut Shared) {
        ui.label(
            RichText::new("Devices in your Tailscale network, reached with SSH like other hosts.")
                .weak(),
        );
        if !listed.is_direct {
            ui.label(NOT_DIRECT);
        }
        let hidden = listed.rows.iter().any(|row| !row.device.is_candidate());
        if hidden {
            let text = "Also show phones and devices that are offline";
            ui.checkbox(&mut self.tailnet.show_all, text);
        }
        if listed.rows.len() > MANY {
            search_field(ui, &mut self.tailnet.filter);
        } else {
            self.tailnet.filter.clear();
        }
        let filter = self.tailnet.filter.trim().to_lowercase();
        let show_all = self.tailnet.show_all;
        let rows: Vec<_> = listed
            .rows
            .iter()
            .filter(|row| show_all || row.device.is_candidate())
            .filter(|row| {
                let host = row.host.as_deref().unwrap_or_default();
                [&row.device.name, &row.device.address, host]
                    .iter()
                    .any(|text| text.to_lowercase().contains(&filter))
            })
            .collect();
        if rows.is_empty() {
            ui.label("There is no such device now.");
        }
        for row in rows {
            ui.separator();
            ui.push_id(&row.device.address, |ui| self.device(ui, row, shared));
        }
    }

    fn device(&mut self, ui: &mut Ui, row: &Row, shared: &mut Shared) {
        let device = &row.device;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&device.name).strong());
            let mut details = vec![device.address.as_str(), device.os.as_str()];
            if !device.is_online {
                details.push("offline");
            }
            ui.label(RichText::new(details.join(" · ")).weak());
            if device.has_tailscale_ssh {
                ui.label("Tailscale SSH").on_hover_text(TAILSCALE_SSH);
            }
        });
        if let Some(host) = &row.host {
            ui.label(format!("In your SSH configuration as {host}"));
            return;
        }
        if device.is_mobile() {
            return;
        }
        ui.horizontal_wrapped(|ui| {
            let connect_label = format!("{}  Connect", icon::TERMINAL_WINDOW);
            if ui
                .add_enabled(device.is_online, egui::Button::new(connect_label))
                .on_hover_text("Log in with the same user name as here")
                .clicked()
            {
                connect(shared, &device.address);
            }
            let test_label = format!("{}  Test", icon::PULSE);
            if ui
                .add_enabled(device.is_online, egui::Button::new(test_label))
                .clicked()
            {
                self.start_test(ui, shared, device.address.clone());
            }
            if ui
                .button(format!("{}  Set up", icon::PLUS))
                .on_hover_text("Choose a user name and a key, and add it to your SSH configuration")
                .clicked()
            {
                let key = if self.key_exists && !device.has_tailscale_ssh {
                    self.key.clone()
                } else {
                    String::new()
                };
                self.tailnet.setup = Some(Setup::new(device.clone(), key, &shared.paths));
            }
        });
        self.test_result(ui, &device.address);
    }

    fn setup(&mut self, ui: &Ui, shared: &mut Shared, keys: &[String]) {
        let Some(setup) = &mut self.tailnet.setup else {
            return;
        };
        let (dismissed, (cancel, save)) = dialog(ui.ctx(), "tailscale-setup", 520.0, |ui| {
            form(ui, setup, shared, keys)
        });
        if save {
            self.save_setup(shared);
        } else if cancel || dismissed {
            self.tailnet.setup = None;
        }
    }

    fn save_setup(&mut self, shared: &mut Shared) {
        let Some(mut setup) = self.tailnet.setup.take() else {
            return;
        };
        let Ok(plan) = &mut setup.plan else {
            self.tailnet.setup = Some(setup);
            return;
        };
        if let Err(error) = plan.file.save(&plan.text) {
            // The file may have changed since the form was opened.
            shared.notices.error(sentence(&error.to_string()));
            setup.update(&shared.paths);
            self.tailnet.setup = Some(setup);
            return;
        }
        let path = plan.file.path().display().to_string();
        record(&shared.paths, "Changed the SSH configuration", &path);
        shared.ssh_config_changed = true;
        shared.notices.success(if plan.needs_include {
            format!("Saved. {NEEDS_INCLUDE}")
        } else {
            format!("Added {} to your SSH configuration.", setup.name.trim())
        });
        self.refresh();
        let entry = setup.entry();
        if let Some(key) = entry.key.filter(|_| setup.install) {
            // Not by the new name: that would offer only the new key, which the
            // device does not accept yet.
            let login = entry.login();
            install_key(shared, key, &login, setup.both_ways);
        }
    }
}

/// Draws the form. Returns whether to cancel and whether to save.
fn form(ui: &mut Ui, setup: &mut Setup, shared: &mut Shared, keys: &[String]) -> (bool, bool) {
    ui.heading(format!("Set up {}", setup.device.name));
    ui.label(RichText::new(&setup.device.address).weak());
    if setup.device.has_tailscale_ssh {
        ui.label(TAILSCALE_SSH);
    }
    let mut changed = text_field(ui, "Name in the configuration", &mut setup.name, "server")
        .changed()
        | text_field(ui, "User name there", &mut setup.user, "same as here").changed();

    let caption = ui.label("Key");
    let any = "Whatever OpenSSH finds";
    let chosen = if setup.key.is_empty() {
        any
    } else {
        &setup.key
    };
    let chosen = chosen.to_owned();
    ComboBox::from_id_salt("tailscale-key")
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
    if !setup.key.is_empty() && !setup.device.has_tailscale_ssh {
        ui.checkbox(&mut setup.install, "Install the key there after saving")
            .on_hover_text("Opens a terminal, where you may have to enter a password once");
        ui.add_enabled_ui(setup.install, |ui| {
            let text = "Set up both ways: also let it log in to this computer";
            ui.checkbox(&mut setup.both_ways, text)
                .on_hover_text("The terminal asks you to confirm this");
        });
    }
    if changed {
        setup.update(&shared.paths);
    }

    ui.separator();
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
    let (cancel, save) = buttons(ui, "Save", setup.plan.is_ok());
    (cancel || leave, save)
}
