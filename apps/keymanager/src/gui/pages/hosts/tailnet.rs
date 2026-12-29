//! Devices in the Tailscale network, for which the configuration may have no
//! entry yet.

use super::setup::Setup;
use super::{Hosts, connect};
use crate::gui::pages::Shared;
use crate::gui::widgets::{card, search_field, sentence};
use crate::gui::worker::Task;
use crate::rotation::user_files;
use crate::tailnet::{self, NOT_DIRECT, TAILSCALE_SSH};
use egui::{RichText, Ui};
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
    pub(super) fn tailnet(&mut self, ui: &mut Ui, shared: &mut Shared) {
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
                self.setup = Some(Setup::new(Some(device.clone()), &shared.paths));
            }
        });
        self.test_result(ui, &device.address);
    }
}
