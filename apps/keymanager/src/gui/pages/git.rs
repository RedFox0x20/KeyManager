//! Signed commits and tags.

use super::parts::{KeyList, SignerField, SigningKey, output_box};
use super::smime::{CertificateField, CertificateList};
use super::{Page, Shared};
use crate::activity::record;
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    callout, card, columns, delete_buttons, description, item_title, loaded, page_header,
    primary_button, section_gap, sentence, text_field, working,
};
use crate::gui::worker::{Latest, Task};
use crate::messages::{allowed_signers_file, printable};
use crate::signing_setup::{
    apply, describe_scope, git, plan_certificate, plan_pgp, plan_ssh, program_warning,
};
use egui::{Grid, Key, RichText, Ui};
use egui_phosphor::regular as icon;
use km_agent::git::{Current, Plan, Scope, to_home_manager};
use km_platform::paths::Paths;
use std::path::PathBuf;

/// The changes for a key, and whether they can be written.
struct Preview {
    plan: Plan,
    read_only: Option<PathBuf>,
}

/// How git signs now.
struct State {
    current: Current,
    /// The list of people whose SSH signatures git accepts, or why it is not known.
    signers: String,
}

fn load(paths: &Paths, scope: &Scope) -> anyhow::Result<State> {
    let git = git(paths);
    let signers = match git.signers(scope, &allowed_signers_file(paths)) {
        Ok(list) if list.change.is_none() => list.file.display().to_string(),
        Ok(_) => "Not set".to_owned(),
        Err(error) => sentence(&error.to_string()),
    };
    Ok(State {
        current: git.current(scope)?,
        signers,
    })
}

/// Asks before the settings are removed.
struct Undo {
    scope: Scope,
    preview: Task<Result<Preview, String>>,
}

impl Undo {
    fn new(ui: &Ui, scope: &Scope, paths: &Paths) -> Self {
        let (git, place) = (git(paths), scope.clone());
        Self {
            scope: scope.clone(),
            preview: Task::spawn(ui.ctx(), move || {
                let plan = git.undo(&place).map_err(|error| error.to_string())?;
                let read_only = git.read_only(&place).map_err(|error| error.to_string())?;
                Ok(Preview { plan, read_only })
            }),
        }
    }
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
    /// Whether to set up only one repository.
    is_single: bool,
    /// The folder of the repository, as the user types it.
    folder: String,
    /// The folder that is shown.
    repository: Option<PathBuf>,
    current: Latest<Result<State, String>>,
    keys: KeyList,
    key: SignerField,
    with_certificate: bool,
    certificates: CertificateList,
    certificate: CertificateField,
    /// The key and the place that the preview is for.
    previewed: Option<(Signer, Scope)>,
    preview: Option<Task<Result<Preview, String>>>,
    dialogs: Dialogs<Undo>,
}

fn preview(paths: &Paths, scope: &Scope, key: &Signer) -> anyhow::Result<Preview> {
    let plan = match key {
        Signer::Key(SigningKey::Ssh(name)) => plan_ssh(paths, scope, name)?,
        Signer::Key(SigningKey::Pgp(id)) => plan_pgp(paths, scope, id)?,
        Signer::Certificate(name) => plan_certificate(paths, scope, name)?,
    };
    let read_only = git(paths).read_only(scope)?;
    Ok(Preview { plan, read_only })
}

impl GitSigning {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.current.refresh();
        self.keys.refresh();
        self.certificates.refresh();
        self.preview = None;
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if self.dialogs.collect(&mut shared.notices) {
            self.current.refresh();
            self.preview = None;
        }
    }

    /// What the page shows and changes, once that is known.
    fn scope(&self) -> Option<Scope> {
        if self.is_single {
            self.repository.clone().map(Scope::Repository)
        } else {
            Some(Scope::Global)
        }
    }

    /// Lets the user choose between all repositories and a single one.
    fn choose_scope(&mut self, ui: &mut Ui) {
        let before = self.scope();
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.is_single, false, "All repositories");
            ui.selectable_value(&mut self.is_single, true, "One repository");
        });
        if self.is_single {
            let label = "Folder of the repository";
            let field = text_field(ui, label, &mut self.folder, "/path/to/repository");
            let entered = field.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
            let folder = self.folder.trim();
            let button = egui::Button::new("Show this repository");
            let clicked = ui.add_enabled(!folder.is_empty(), button).clicked();
            if clicked || entered && !folder.is_empty() {
                self.repository = Some(PathBuf::from(folder));
                self.current = Latest::default();
                self.preview = None;
            }
        }
        if before != self.scope() {
            self.current = Latest::default();
        }
        section_gap(ui);
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Git signing",
            "Lets git sign your commits and tags, everywhere or in one repository.",
        );
        self.choose_scope(ui);
        let Some(scope) = self.scope() else { return };
        columns(ui, 2, 380.0, |ui, part| {
            if part == 0 {
                card(ui, "How git signs now", |ui| {
                    self.current(ui, &scope, shared);
                });
            } else {
                card(ui, "Sign with another key", |ui| {
                    self.setup(ui, &scope, shared);
                });
            }
        });
        self.dialog(ui, shared);
    }

    fn current(&mut self, ui: &mut Ui, scope: &Scope, shared: &Shared) {
        let paths = &shared.paths;
        let (task, _) = self.current.get(|| {
            let (paths, scope) = (paths.clone(), scope.clone());
            Task::spawn(ui.ctx(), move || {
                load(&paths, &scope).map_err(|error| format!("{error:#}"))
            })
        });
        let Some(State { current, signers }) = loaded(ui, task, "Git could not be asked.") else {
            return;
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
            ("Accepted signers", signers.clone()),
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
        let idle = !self.dialogs.is_working();
        let can_undo = idle && (current.signs_commits || current.key.is_some());
        let ready = idle && current.key.is_some() && shared.may_open_windows;
        ui.horizontal_wrapped(|ui| {
            let button = egui::Button::new(format!("{}  Make a test signature", icon::SEAL_CHECK));
            let hint = "Signs a commit that is not kept, and lets git check it";
            if ui.add_enabled(ready, button).on_hover_text(hint).clicked() {
                let (git, scope) = (git(paths), scope.clone());
                self.dialogs.run(Task::action(ui.ctx(), move || {
                    git.test(&scope, false)
                        .map(|_| "Git signed a test commit and accepts the signature.".to_owned())
                        .map_err(|e| e.to_string())
                }));
            }
            let button = egui::Button::new(format!("{}  Stop signing", icon::X));
            let hint = "Shows first which settings are removed";
            if ui
                .add_enabled(can_undo, button)
                .on_hover_text(hint)
                .clicked()
            {
                self.dialogs.open(Undo::new(ui, scope, paths));
            }
            if !idle {
                working(ui, "Working");
            }
        });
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

    fn setup(&mut self, ui: &mut Ui, scope: &Scope, shared: &mut Shared) {
        let Some(key) = self.choose(ui, shared) else {
            return;
        };
        let wanted = (key, scope.clone());
        if self.previewed.as_ref() != Some(&wanted) {
            self.previewed = Some(wanted.clone());
            self.preview = None;
        }
        let paths = &shared.paths;
        let task = self.preview.get_or_insert_with(|| {
            let paths = paths.clone();
            Task::spawn(ui.ctx(), move || {
                let (key, scope) = wanted;
                preview(&paths, &scope, &key).map_err(|error| format!("{error:#}"))
            })
        });
        let Some(preview) = loaded(ui, task, "The changes could not be determined.") else {
            return;
        };
        let plan = &preview.plan;
        if plan.is_empty() {
            callout(ui, Tone::Good, "Git uses this key already.");
            return;
        }
        if let Some(warning) = program_warning(plan) {
            callout(ui, Tone::Warning, &warning);
        }
        let is_global = *scope == Scope::Global;
        if let Some(file) = &preview.read_only {
            if !is_global {
                let file = file.display();
                let text = format!("{file} is read-only, so it cannot be changed here.");
                callout(ui, Tone::Warning, &text);
                return;
            }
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
        let (title, button) = if is_global {
            (
                "Changes to your global git configuration",
                "Save to global configuration",
            )
        } else {
            (
                "Changes to the configuration of this repository",
                "Save to this repository",
            )
        };
        item_title(ui, title);
        let text = RichText::new(plan.to_string()).monospace();
        ui.add(egui::Label::new(text).wrap());
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, button, !self.dialogs.is_working()) {
                let (plan, scope) = (plan.clone(), scope.clone());
                let paths = shared.paths.clone();
                self.dialogs.run(Task::action(ui.ctx(), move || {
                    let place = describe_scope(&scope);
                    apply(&paths, &scope, &plan)
                        .inspect(|()| record(&paths, "Set up signing in git", &place))
                        .map(|()| match scope {
                            Scope::Global => "Git now signs all commits and tags.".to_owned(),
                            Scope::Repository(_) => {
                                "Git now signs all commits and tags in this repository.".to_owned()
                            }
                        })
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

    /// Asks before the settings are removed with which git signs.
    fn dialog(&mut self, ui: &Ui, shared: &Shared) {
        self.dialogs.show(ui.ctx(), "stop-signing", 480.0, |ui, undo| {
            ui.heading("Stop signing in git?");
            ui.label(format!("For {}.", describe_scope(&undo.scope)));
            let preview = loaded(ui, &mut undo.preview, "Git could not be asked.");
            let mut plan = None;
            if let Some(preview) = preview {
                if preview.plan.is_empty() {
                    ui.label("There is nothing to remove in this configuration.");
                } else {
                    item_title(ui, "Settings to remove");
                    let text = RichText::new(preview.plan.to_string()).monospace();
                    ui.add(egui::Label::new(text).wrap());
                    if let Some(file) = &preview.read_only {
                        let text = format!(
                            "{} is read-only, so it cannot be changed here. Remove the settings \
                             where that file is made.",
                            file.display()
                        );
                        callout(ui, Tone::Warning, &text);
                    } else {
                        plan = Some(&preview.plan);
                    }
                }
            }
            match (delete_buttons(ui, "Remove settings", plan.is_some()), plan) {
                ((true, _), _) => Action::Close,
                ((_, true), Some(plan)) => {
                    let (plan, scope) = (plan.clone(), undo.scope.clone());
                    let paths = shared.paths.clone();
                    Action::Run(Task::action(ui.ctx(), move || {
                        apply(&paths, &scope, &plan).map_err(|error| format!("{error:#}"))?;
                        record(&paths, "Ended signing in git", &describe_scope(&scope));
                        Ok("Git no longer signs by itself. The list of accepted signers stays."
                            .to_owned())
                    }))
                }
                _ => Action::None,
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::Pages;
    use crate::gui::pages::testing::{open, wait};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use km_testkit::{Sandbox, have_tools};

    fn shows(harness: &Harness<'_, Pages>, text: &str) -> bool {
        harness.query_all_by_label_contains(text).next().is_some()
    }

    #[test]
    fn signing_is_set_up_and_ended_in_one_repository() {
        if !have_tools(&["git"]) {
            return;
        }
        let sandbox = Sandbox::new();
        let paths = Paths::below(sandbox.path());
        let words = ["ssh", "generate", "id_git", "--algorithm", "ed25519"];
        let words = [&words[..], &["--no-passphrase"]].concat();
        crate::cli::run_for_test(&paths, &words).unwrap();
        sandbox.run_ok("git", &["init", "-q", "repo"], b"");
        let address = ["-C", "repo", "config", "user.email", "me@example.org"];
        sandbox.run_ok("git", &address, b"");
        let repository = sandbox.path().join("repo");
        let config = || std::fs::read_to_string(repository.join(".git/config")).unwrap();

        let mut harness = open(Page::Git, paths.clone());
        harness.run_steps(3);
        harness.get_by_label("One repository").click();
        harness.run_steps(3);
        // Until a repository is chosen, there is nothing to show or change.
        assert!(!shows(&harness, "How git signs now"));
        let field = "Folder of the repository";
        harness.get_by_label(field).focus();
        harness.run_steps(2);
        let folder = repository.display().to_string();
        harness.get_by_label(field).type_text(&folder);
        harness.run_steps(2);
        harness.get_by_label("Show this repository").click();
        harness.run_steps(2);
        wait(&mut harness, |h| shows(h, "Save to this repository"));
        harness.get_by_label("Save to this repository").click();
        wait(&mut harness, |h| {
            shows(h, "Git now signs all commits and tags in this repository.")
        });
        assert!(config().contains("gpgsign = true"), "{}", config());
        assert!(!paths.git_config().is_some_and(|file| file.exists()));

        wait(&mut harness, |h| shows(h, "ssh"));
        harness.get_by_label_contains("  Stop signing").click();
        wait(&mut harness, |h| shows(h, "Settings to remove"));
        assert!(config().contains("gpgsign = true"));
        harness.get_by_label("Remove settings").click();
        wait(&mut harness, |h| shows(h, "Git no longer signs by itself."));
        assert!(!config().contains("gpgsign"), "{}", config());
    }
}
