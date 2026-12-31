//! Signed commits and tags.

use super::parts::{KeyList, SignerField, SigningKey, output_box};
use super::smime::{CertificateField, CertificateList};
use super::{Page, Shared, finish_work};
use crate::activity::record;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    callout, card, columns, description, item_title, page_header, primary_button,
};
use crate::gui::worker::{Task, Work};
use crate::messages::printable;
use crate::signing_setup::{git, plan_certificate, plan_pgp, plan_ssh, program_warning};
use egui::{Grid, RichText, Ui};
use egui_phosphor::regular as icon;
use km_agent::git::{Current, Plan, Scope, to_home_manager};
use km_platform::paths::Paths;
use std::path::PathBuf;

/// The changes for a key, and whether they can be written.
struct Preview {
    plan: Plan,
    read_only: Option<PathBuf>,
}

/// What commits are signed with.
#[derive(Clone, PartialEq, Eq)]
enum Signer {
    Key(SigningKey),
    /// Name of a stored certificate.
    Certificate(String),
}

#[derive(Default)]
pub struct GitSigning {
    current: Option<Task<Result<Current, String>>>,
    keys: KeyList,
    key: SignerField,
    with_certificate: bool,
    certificates: CertificateList,
    certificate: CertificateField,
    /// The key that the preview is for.
    previewed: Option<Signer>,
    preview: Option<Task<Result<Preview, String>>>,
    work: Option<Work>,
}

fn preview(paths: &Paths, key: &Signer) -> anyhow::Result<Preview> {
    let plan = match key {
        Signer::Key(SigningKey::Ssh(name)) => plan_ssh(paths, &Scope::Global, name)?,
        Signer::Key(SigningKey::Pgp(id)) => plan_pgp(paths, &Scope::Global, id)?,
        Signer::Certificate(name) => plan_certificate(paths, &Scope::Global, name)?,
    };
    let read_only = git(paths).read_only(&Scope::Global)?;
    Ok(Preview { plan, read_only })
}

impl GitSigning {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.current = None;
        self.keys.refresh();
        self.certificates.refresh();
        self.preview = None;
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if finish_work(&mut self.work, shared) {
            self.current = None;
            self.preview = None;
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Git signing",
            "Changes your global git configuration, for all repositories.",
        );
        columns(ui, 2, 380.0, |ui, part| {
            if part == 0 {
                card(ui, "How git signs now", |ui| self.current(ui, shared));
            } else {
                card(ui, "Sign with another key", |ui| self.setup(ui, shared));
            }
        });
    }

    fn current(&mut self, ui: &mut Ui, shared: &Shared) {
        let paths = &shared.paths;
        let task = self.current.get_or_insert_with(|| {
            let git = git(paths);
            Task::spawn(ui.ctx(), move || {
                git.current(&Scope::Global).map_err(|e| e.to_string())
            })
        });
        task.poll();
        let current = match task {
            Task::Running(_) => {
                ui.spinner();
                return;
            }
            Task::Failed => {
                callout(ui, Tone::Error, "Git could not be asked.");
                return;
            }
            Task::Done(Err(error)) => {
                callout(ui, Tone::Error, error);
                return;
            }
            Task::Done(Ok(current)) => current,
        };
        let commits = if current.signs_commits { "Yes" } else { "No" };
        let or_none = |value: &Option<String>| match value {
            Some(value) => printable(value),
            None => "Not set".to_owned(),
        };
        let rows = [
            ("Signs all commits", commits.to_owned()),
            ("Kind of signature", printable(&current.format)),
            ("Key", or_none(&current.key)),
            ("Your address", or_none(&current.address)),
        ];
        // Leaves space for the names. Paths and fingerprints can be long.
        let width = (ui.available_width() - 150.0).max(100.0);
        let grid = Grid::new("git-current").num_columns(2).spacing([20.0, 8.0]);
        grid.min_row_height(0.0)
            .max_col_width(width)
            .show(ui, |ui| {
                for (name, value) in rows {
                    description(ui, name);
                    ui.add(egui::Label::new(value).wrap());
                    ui.end_row();
                }
            });
        let idle = self.work.is_none();
        let ready = idle && current.key.is_some() && shared.may_open_windows;
        let button = egui::Button::new(format!("{}  Make a test signature", icon::SEAL_CHECK));
        let hint = "Signs a commit that is not kept, and lets git check it";
        if ui.add_enabled(ready, button).on_hover_text(hint).clicked() {
            let git = git(paths);
            self.work = Some(Task::action(ui.ctx(), move || {
                git.test(&Scope::Global, false)
                    .map(|_| "Git signed a test commit and accepts the signature.".to_owned())
                    .map_err(|e| e.to_string())
            }));
        }
        if !idle {
            ui.spinner();
        }
    }

    /// Lets the user choose a key or a certificate.
    fn choose(&mut self, ui: &mut Ui, shared: &Shared) -> Option<Signer> {
        ui.horizontal(|ui| {
            let choice = &mut self.with_certificate;
            ui.selectable_value(choice, false, "OpenPGP or SSH key");
            ui.selectable_value(choice, true, "Certificate");
        });
        if self.with_certificate {
            let all = self.certificates.show(ui, &shared.paths)?;
            let own: Vec<_> = all.iter().filter(|c| c.can_sign()).collect();
            self.certificate
                .show_choice(ui, "Certificate for git", &own, None);
            return self.certificate.chosen.clone().map(Signer::Certificate);
        }
        let keys = self.keys.show(ui, &shared.paths)?;
        if !self.key.show_choice(ui, "Key", &keys, None, true) {
            return None;
        }
        self.key.chosen.clone().map(Signer::Key)
    }

    fn setup(&mut self, ui: &mut Ui, shared: &mut Shared) {
        let Some(key) = self.choose(ui, shared) else {
            return;
        };
        if self.previewed.as_ref() != Some(&key) {
            self.previewed = Some(key.clone());
            self.preview = None;
        }
        let paths = &shared.paths;
        let task = self.preview.get_or_insert_with(|| {
            let (paths, key) = (paths.clone(), key.clone());
            Task::spawn(ui.ctx(), move || {
                preview(&paths, &key).map_err(|error| format!("{error:#}"))
            })
        });
        task.poll();
        let preview = match task {
            Task::Running(_) => {
                ui.spinner();
                return;
            }
            Task::Failed => {
                callout(ui, Tone::Error, "The changes could not be determined.");
                return;
            }
            Task::Done(Err(error)) => {
                callout(ui, Tone::Error, error);
                return;
            }
            Task::Done(Ok(preview)) => preview,
        };
        let plan = &preview.plan;
        if plan.is_empty() {
            callout(ui, Tone::Good, "Git uses this key already.");
            return;
        }
        if let Some(warning) = program_warning(plan) {
            callout(ui, Tone::Warning, &warning);
        }
        if let Some(file) = &preview.read_only {
            let text = format!(
                "Your global git configuration {} is read-only, so it cannot be changed here. Add \
                 these options to your home-manager configuration.",
                file.display()
            );
            callout(ui, Tone::Info, &text);
            output_box(
                ui,
                "Options for home-manager",
                &to_home_manager(plan),
                shared,
            );
            if let Some((file, line)) = &plan.signer {
                let label = format!("Line for {}", file.display());
                output_box(ui, &label, line, shared);
            }
            return;
        }
        item_title(ui, "Changes to your global git configuration");
        let text = RichText::new(plan.to_string()).monospace();
        ui.add(egui::Label::new(text).wrap());
        ui.horizontal(|ui| {
            if primary_button(ui, "Save to global configuration", self.work.is_none()) {
                let plan = plan.clone();
                let paths = shared.paths.clone();
                self.work = Some(Task::action(ui.ctx(), move || {
                    crate::signing_setup::apply(&paths, &Scope::Global, &plan)
                        .inspect(|()| record(&paths, "Set up signing in git", "all repositories"))
                        .map(|()| "Git now signs all commits and tags.".to_owned())
                        .map_err(|e| e.to_string())
                }));
            }
            // The agent holds no certificates.
            if !self.with_certificate && ui.button("Add the key to the agent").clicked() {
                shared.requested = Some(Page::Agent);
            }
        });
        let note = if self.with_certificate {
            "With a passphrase on the key, git asks for it each time."
        } else {
            "With a passphrase on the key, git asks for it each time unless an agent holds the key."
        };
        description(ui, note);
    }
}
