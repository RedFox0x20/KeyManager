//! Overview of the system and the defaults for new keys.

use super::{Page, Pages};
use crate::gui::widgets::{card, page_header, strength_badge};
use crate::gui::worker::Task;
use egui::{Grid, RichText, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::Strength;
use km_platform::tools::{self, Tool};

impl Pages {
    pub(super) fn dashboard(&mut self, ui: &mut Ui) {
        page_header(
            ui,
            "Dashboard",
            "What your system supports, and how new keys are created.",
        );
        card(ui, "Defaults for new keys", |ui| self.defaults_overview(ui));
        ui.add_space(4.0);
        card(ui, "System", |ui| self.system_check(ui));
    }

    fn defaults_overview(&mut self, ui: &mut Ui) {
        let defaults = &self.shared.settings.defaults;
        let rows: [(&str, &str, Strength); 3] = [
            ("SSH", defaults.ssh.label(), defaults.ssh.strength()),
            ("OpenPGP", defaults.pgp.label(), defaults.pgp.strength()),
            (
                "Certificates",
                defaults.certificate.label(),
                defaults.certificate.strength(),
            ),
        ];
        let space = ui.available_width();
        Grid::new("defaults").num_columns(3).show(ui, |ui| {
            for (purpose, algorithm, strength) in rows {
                let start = ui.cursor().left();
                ui.label(RichText::new(purpose).weak());
                strength_badge(ui, strength);
                // A grid does not limit its last column by itself.
                let used = ui.cursor().left() - start;
                ui.scope(|ui| {
                    ui.set_max_width((space - used).max(80.0));
                    ui.add(egui::Label::new(algorithm).wrap());
                });
                ui.end_row();
            }
        });
        if ui.button("Change defaults").clicked() {
            self.shared.requested = Some(Page::Settings);
        }
    }

    fn system_check(&mut self, ui: &mut Ui) {
        let task = self
            .tools
            .get_or_insert_with(|| Task::spawn(ui.ctx(), tools::detect));
        task.poll();
        match task {
            Task::Running(_) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Checking installed programs");
                });
            }
            Task::Failed => {
                ui.label("The system check failed.");
            }
            Task::Done(tools) => {
                for tool in tools {
                    tool_row(ui, tool);
                }
            }
        }
        if !matches!(self.tools, Some(Task::Running(_))) && ui.button("Check again").clicked() {
            self.tools = None;
        }
    }
}

fn tool_row(ui: &mut Ui, tool: &Tool) {
    let (symbol, explanation) = match (&tool.version, tool.post_quantum) {
        (None, _) => (icon::X_CIRCLE, Some("Not installed.")),
        (Some(_), Some(false)) => (
            icon::WARNING,
            Some("Too old for post-quantum SSH keys. Version 10.6 or later is needed."),
        ),
        (Some(_), Some(true)) => (icon::CHECK_CIRCLE, Some("Supports post-quantum SSH keys.")),
        (Some(_), None) => (icon::CHECK_CIRCLE, None),
    };
    ui.horizontal_wrapped(|ui| {
        ui.label(symbol);
        ui.label(RichText::new(tool.name).strong());
        if let Some(version) = &tool.version {
            ui.label(RichText::new(version).weak());
        }
    });
    if let Some(explanation) = explanation {
        ui.label(explanation);
    }
}
