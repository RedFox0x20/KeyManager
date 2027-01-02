//! Devices in the Tailscale network, for which the configuration may have no
//! entry yet.

use super::Hosts;
use super::setup::Setup;
use crate::gui::browser::{Badge, Entry, Place, card_actions, line};
use crate::gui::pages::Shared;
use crate::gui::theme::Tone;
use crate::gui::widgets::{badge, callout, description, description_text, sentence, working};
use crate::gui::worker::Task;
use crate::messages::printable;
use crate::rotation::user_files;
use crate::tailnet::{self, NOT_DIRECT, TAILSCALE_SSH};
use egui::Ui;
use egui_phosphor::regular as icon;
use km_platform::paths::Paths;
use km_ssh::tailscale::{Device, Tailscale};

pub(super) struct Row {
    pub(super) id: String,
    device: Device,
    /// Name in the SSH configuration.
    host: Option<String>,
}

impl Row {
    /// What to connect to. The configuration may know the user name and the key.
    pub(super) fn target(&self) -> &str {
        self.host.as_deref().unwrap_or(&self.device.address)
    }

    fn can_connect(&self) -> bool {
        self.device.is_candidate()
    }

    /// Whether a key can be installed there. Tailscale SSH needs none, and without
    /// an entry in the configuration, the user name is not known.
    const fn takes_keys(&self) -> bool {
        self.host.is_some() && !self.device.has_tailscale_ssh
    }

    fn badges(&self) -> Vec<Badge> {
        let device = &self.device;
        let mut badges = vec![if device.is_online {
            Badge::new(
                Tone::Good,
                "● Online",
                "Connected to your Tailscale network",
            )
        } else {
            let why = "Not connected to your Tailscale network";
            Badge::new(Tone::Neutral, "○ Offline", why)
        }];
        if !device.os.is_empty() {
            badges.push(Badge::new(Tone::Neutral, system(&device.os), "System"));
        }
        if device.has_tailscale_ssh {
            badges.push(Badge::new(Tone::Info, "Tailscale SSH", TAILSCALE_SSH));
        }
        badges
    }

    fn entry(&self) -> Entry {
        let title = printable(&self.device.name);
        Entry {
            id: self.id.clone(),
            subtitle: self.device.address.clone(),
            badges: self.badges(),
            title,
        }
    }

    fn matches(&self, search: &str) -> bool {
        let host = self.host.as_deref().unwrap_or_default();
        [&self.device.name, &self.device.address, host]
            .iter()
            .any(|text| text.to_lowercase().contains(search))
    }
}

/// The name of a system as people write it.
fn system(os: &str) -> String {
    match os {
        "linux" => "Linux".to_owned(),
        "windows" => "Windows".to_owned(),
        "android" => "Android".to_owned(),
        other => printable(other),
    }
}

pub(super) struct Listed {
    pub(super) rows: Vec<Row>,
    /// Where the devices reach this computer.
    own_address: Option<String>,
    is_direct: bool,
}

type Loading = Task<Result<Listed, String>>;

#[derive(Default)]
pub(super) struct Tailnet {
    /// What was found last, which stays visible while it is read again.
    pub(super) listed: Option<Result<Listed, String>>,
    loading: Option<Loading>,
    is_outdated: bool,
    show_all: bool,
}

fn load(tailscale: &Tailscale, paths: &Paths) -> Result<Listed, String> {
    let network = tailscale.network().map_err(|e| sentence(&e.to_string()))?;
    // The page shows this error for the configured hosts already.
    let files = user_files(paths).unwrap_or_default();
    let row = |device: Device| Row {
        id: format!("device {}", device.address),
        host: tailnet::configured_as(&files, &device),
        device,
    };
    Ok(Listed {
        is_direct: network.is_direct,
        own_address: network.own_address,
        rows: network.devices.into_iter().map(row).collect(),
    })
}

impl Tailnet {
    /// Asks for the devices again, once they are shown.
    pub(super) const fn refresh(&mut self) {
        self.is_outdated = true;
    }

    /// Reads the devices in the background, if Tailscale is installed.
    pub(super) fn poll(&mut self, ui: &Ui, shared: &Shared) {
        let Some(tailscale) = &shared.tailscale else {
            return;
        };
        if self.loading.is_none() && (self.is_outdated || self.listed.is_none()) {
            self.is_outdated = false;
            let (tailscale, paths) = (tailscale.clone(), shared.paths.clone());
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

    /// Shows progress, and the choice to see all devices if some are hidden.
    pub(super) fn toolbar(&mut self, ui: &mut Ui) {
        if self.loading.is_some() && self.listed.is_none() {
            working(ui, "Looking for devices");
        }
        if let Some(Ok(listed)) = &self.listed
            && listed.rows.iter().any(|row| !row.device.is_candidate())
        {
            ui.checkbox(&mut self.show_all, "Show all devices")
                .on_hover_text("Includes phones and offline devices");
        }
    }

    /// Tells why devices are missing or cannot be reached.
    pub(super) fn problems(&self, ui: &mut Ui) {
        match &self.listed {
            Some(Err(error)) => callout(ui, Tone::Warning, error),
            Some(Ok(listed)) if !listed.is_direct => callout(ui, Tone::Warning, NOT_DIRECT),
            _ => {}
        }
    }

    /// The devices to show that match a search.
    pub(super) fn entries(&self, search: &str) -> Vec<Entry> {
        let Some(Ok(listed)) = &self.listed else {
            return Vec::new();
        };
        let is_shown = |row: &&Row| self.show_all || row.device.is_candidate();
        let rows = listed.rows.iter().filter(is_shown);
        rows.filter(|row| row.matches(search))
            .map(Row::entry)
            .collect()
    }
}

/// What to know about a device. Returns whether it can run an SSH server.
fn about_device(ui: &mut Ui, row: &Row) -> bool {
    if let Some(host) = &row.host {
        ui.label(format!("In your SSH configuration as {host}"));
    }
    if row.device.is_mobile() {
        description(ui, "Phones and televisions run no SSH server.");
        return false;
    }
    if row.device.has_tailscale_ssh {
        description(ui, TAILSCALE_SSH);
    }
    true
}

impl Hosts {
    pub(super) fn device(&mut self, ui: &mut Ui, row: &Row, shared: &mut Shared) {
        let device = &row.device;
        description(ui, &device.address);
        ui.horizontal_wrapped(|ui| {
            for about in row.badges() {
                badge(ui, about.tone, &about.text).on_hover_text(about.explanation);
            }
        });
        if !about_device(ui, row) {
            return;
        }
        ui.horizontal_wrapped(|ui| {
            self.device_buttons(ui, row, shared);
            if row.takes_keys() {
                self.manage_button(ui, row.target(), row.can_connect(), shared);
            }
        });
        self.test_result(ui, row.target(), Place::Details, shared);
        if row.takes_keys() {
            self.key_section(ui, row.target(), shared);
        }
    }

    /// Everything about a device that its title and badges do not tell.
    pub(super) fn device_row(&mut self, ui: &mut Ui, row: &Row, shared: &mut Shared) {
        if !about_device(ui, row) {
            return;
        }
        card_actions(ui, |ui| {
            self.device_buttons(ui, row, shared);
            if row.takes_keys() {
                self.key_buttons(ui, row.target(), shared);
                self.manage_button(ui, row.target(), row.can_connect(), shared);
            }
        });
        self.test_result(ui, row.target(), Place::Row, shared);
    }

    pub(super) fn device_card(&mut self, ui: &mut Ui, row: &Row, shared: &mut Shared) {
        if let Some(host) = &row.host {
            line(ui, description_text(format!("Configured as {host}")));
        }
        if row.device.is_mobile() {
            return;
        }
        card_actions(ui, |ui| {
            self.device_buttons(ui, row, shared);
            if row.takes_keys() {
                self.key_buttons(ui, row.target(), shared);
                self.manage_button(ui, row.target(), row.can_connect(), shared);
            }
        });
        self.test_result(ui, row.target(), Place::Card, shared);
    }

    fn device_buttons(&mut self, ui: &mut Ui, row: &Row, shared: &mut Shared) {
        self.connect_buttons(ui, row.target(), row.can_connect(), shared);
        let hint = "Choose a user name and a key, and add it to your SSH configuration";
        if row.host.is_none()
            && ui
                .button(format!("{}  Set up", icon::PLUS))
                .on_hover_text(hint)
                .clicked()
        {
            let listed = self
                .tailnet
                .listed
                .as_ref()
                .and_then(|list| list.as_ref().ok());
            let here = listed.and_then(|listed| listed.own_address.as_deref());
            let device = Some((row.device.clone(), here));
            self.setup = Some(Setup::new(device, None, shared));
        }
    }
}
