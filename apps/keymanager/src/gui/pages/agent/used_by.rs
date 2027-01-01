//! The programs that use our agent, and the agents that it works with.

#[cfg(unix)]
use super::Dialog;
use super::{Agent, Change, InUse, ask, fingerprint, row, was_clicked};
use crate::activity::record;
#[cfg(unix)]
use crate::gnupg_setup;
#[cfg(unix)]
use crate::gui::dialogs::Action;
use crate::gui::pages::Shared;
use crate::gui::theme::Tone;
#[cfg(unix)]
use crate::gui::widgets::callout;
use crate::gui::widgets::{
    badge, card, description, item_title, loaded, name_for_screen_readers, section_gap,
};
use crate::gui::worker::Task;
use crate::messages::printable;
use crate::signing_setup::describe_other;
use egui::{TextEdit, Ui};
use egui_phosphor::regular as icon;
use km_agent::client::Status;
use km_ssh::agent_client;
use std::path::Path;

#[cfg(not(windows))]
const FOR_SHELL: &str = "eval \"$(keymanager agent start)\"";
#[cfg(windows)]
const FOR_SHELL: &str = "keymanager agent start | Out-Null\n\
                         keymanager agent env | Invoke-Expression";

/// Name of a program, and in a few words how it stands with our agent.
fn state(ui: &mut Ui, name: &str, tone: Tone, text: &str) {
    ui.horizontal_wrapped(|ui| {
        item_title(ui, name);
        badge(ui, tone, text);
    });
}

/// Commands that can be selected and copied.
fn commands(ui: &mut Ui, name: &str, text: &str, shared: &mut Shared) {
    let mut shown = text;
    let field = TextEdit::multiline(&mut shown)
        .id_salt(name)
        .code_editor()
        .desired_width(f32::INFINITY)
        .desired_rows(1);
    name_for_screen_readers(&ui.add(field), name);
    if ui.button(format!("{}  Copy", icon::COPY)).clicked() {
        ui.ctx().copy_text(text.to_owned());
        shared.notices.success("Copied.");
    }
}

/// Says what the user still has to do after GnuPG was left to its own agent.
#[cfg(unix)]
pub(super) fn left_gnupg(ui: &mut Ui) -> Action {
    ui.heading("GnuPG gets its own agent back");
    let steps = gnupg_setup::undo_steps();
    ui.add(egui::Label::new(&steps).wrap().selectable(true));
    ui.add_space(8.0);
    let close = ui.horizontal_wrapped(|ui| {
        if ui.button(format!("{}  Copy", icon::COPY)).clicked() {
            ui.ctx().copy_text(steps);
        }
        ui.button("Close").clicked()
    });
    if close.inner {
        Action::Close
    } else {
        Action::None
    }
}

impl Agent {
    /// `open` is there while the agent runs and is not locked. Only then can it be
    /// changed.
    pub(super) fn used_by(
        &mut self,
        ui: &mut Ui,
        shared: &mut Shared,
        open: Option<&Status>,
        in_use: &InUse,
    ) {
        card(ui, "Used by", |ui| {
            self.ssh(ui, shared, in_use);
            if let Some(status) = open {
                #[cfg(unix)]
                {
                    section_gap(ui);
                    self.gnupg(ui, shared, status);
                }
                section_gap(ui);
                self.others(ui, shared, status, in_use);
            }
        });
    }

    fn ssh(&mut self, ui: &mut Ui, shared: &mut Shared, in_use: &InUse) {
        let button = if self.shows_command {
            "Hide command"
        } else {
            "Show command"
        };
        let button = row(ui, Some((button, true)), |ui| match in_use {
            InUse::Ours => state(ui, "SSH", Tone::Good, "Uses this agent"),
            InUse::Other(_) => state(ui, "SSH", Tone::Info, "Uses another agent"),
            InUse::Nothing => state(ui, "SSH", Tone::Neutral, "Not set up"),
        });
        if was_clicked(button, "Lets SSH programs use this agent") {
            self.shows_command = !self.shows_command;
        }
        if self.shows_command {
            description(
                ui,
                "Add this to the start file of your shell. It also starts the agent if \
                 necessary. Git needs it only for SSH keys, and finds OpenPGP keys by itself.",
            );
            commands(ui, "Use this agent for SSH", FOR_SHELL, shared);
        }
    }

    /// Whether ours stands in for the agent of GnuPG.
    #[cfg(unix)]
    fn gnupg(&mut self, ui: &mut Ui, shared: &mut Shared, status: &Status) {
        let idle = self.is_idle();
        let is_set = shared.settings.agent.gnupg;
        let works = status.gnupg.as_ref().is_some_and(|g| g.problem.is_none());
        let (button, hint) = if is_set {
            (
                "Copy new keys",
                "Gives GnuPG the public keys that it does not have yet",
            )
        } else {
            ("Set up", "Lets GnuPG use this agent")
        };
        let button = row(ui, Some((button, idle)), |ui| {
            match (is_set, works) {
                (_, true) => state(ui, "GnuPG", Tone::Good, "Uses this agent"),
                (true, false) => state(ui, "GnuPG", Tone::Warning, "Not ready"),
                (false, false) => state(ui, "GnuPG", Tone::Neutral, "Not set up"),
            }
            description(
                ui,
                if works && !is_set {
                    "Until this agent starts the next time."
                } else {
                    "For pass and some mail programs. The keys that GnuPG has itself keep working."
                },
            );
        });
        if was_clicked(button, hint) {
            self.set_up_gnupg(ui, shared);
        }
        if let Some(gnupg) = &status.gnupg {
            let text = gnupg_setup::describe(gnupg);
            if gnupg.problem.is_some() || gnupg.extra_problem.is_some() {
                callout(ui, Tone::Warning, &text);
            } else {
                description(ui, text);
            }
        }
        if !is_set {
            return;
        }
        if !works {
            ui.label("Turn the agent of GnuPG off, and then start this one again:");
            let text = format!("{}\n{}", gnupg_setup::TURN_OFF, gnupg_setup::RESTART);
            egui::CollapsingHeader::new("Commands for systemd").show(ui, |ui| {
                commands(ui, "Commands for systemd", &text, shared);
            });
        }
        let button = egui::Button::new("Leave GnuPG to its own agent");
        if ui.add_enabled(idle, button).clicked() {
            shared.settings.agent.gnupg = false;
            record(&shared.paths, "Left GnuPG to its own agent", "");
            self.dialogs.open(Dialog::LeftGnupg);
        }
    }

    #[cfg(unix)]
    fn set_up_gnupg(&mut self, ui: &Ui, shared: &Shared) {
        let paths = shared.paths.clone();
        let work = Task::action(ui.ctx(), move || {
            let copy = || {
                let plan = gnupg_setup::plan(&paths)?;
                gnupg_setup::apply(&paths, &plan)?;
                let done = "GnuPG has your public keys.";
                Ok(match plan.unconfirmed_note() {
                    Some(note) => format!("{done} {note}"),
                    None => done.to_owned(),
                })
            };
            copy().map_err(|error: anyhow::Error| format!("{error:#}"))
        });
        self.change = Some((work, Change::Gnupg));
    }

    /// Other agents whose keys ours offers as well.
    fn others(&mut self, ui: &mut Ui, shared: &mut Shared, status: &Status, in_use: &InUse) {
        let idle = self.is_idle();
        let is_joined = |socket: &Path| status.others.iter().any(|other| other.socket == socket);
        let current = match in_use {
            InUse::Other(socket) if !is_joined(socket) => Some(socket),
            _ => None,
        };
        let button = current.map(|_| ("Add agent in use", idle));
        let button = row(ui, button, |ui| {
            match status.others.len() {
                0 => state(ui, "Other agents", Tone::Neutral, "None added"),
                count => state(ui, "Other agents", Tone::Good, &format!("{count} added")),
            }
            description(
                ui,
                "Programs find the keys of other agents through this one. Those agents still \
                 decide about the use.",
            );
        });
        if let Some(socket) = current
            && was_clicked(button, &socket.display().to_string())
        {
            let done = "The agent offers the keys of the other agent too.";
            let (joined, paths) = (socket.clone(), shared.paths.clone());
            let work = ask(ui, shared, done, move |client| {
                client.join(&joined)?;
                let joined = joined.display().to_string();
                record(&paths, "Joined another SSH agent", &joined);
                Ok(())
            });
            self.change = Some((work, Change::Join(socket.clone())));
        }
        for other in &status.others {
            // The others were named when the agent was started.
            let can_leave = shared.settings.agent.join.contains(&other.socket);
            let button = can_leave.then_some(("Leave out", idle));
            let button = row(ui, button, |ui| {
                let text = printable(&describe_other(other));
                ui.add(egui::Label::new(text).wrap());
            });
            if was_clicked(button, "This agent no longer offers its keys") {
                let done = "The agent no longer offers these keys.";
                let (left, paths) = (other.socket.clone(), shared.paths.clone());
                let work = ask(ui, shared, done, move |client| {
                    client.leave(&left)?;
                    record(
                        &paths,
                        "Left another SSH agent",
                        &left.display().to_string(),
                    );
                    Ok(())
                });
                self.change = Some((work, Change::Leave(other.socket.clone())));
            }
        }
    }

    /// The keys of the agent that `SSH_AUTH_SOCK` points to, if it is not ours.
    pub(super) fn other_agent(&mut self, ui: &mut Ui, shared: &Shared, socket: &Path) {
        card(ui, "SSH agent in use", |ui| {
            let refresh = format!("{}  Refresh", icon::ARROWS_CLOCKWISE);
            let button = row(ui, Some((refresh.as_str(), true)), |ui| {
                description(ui, "SSH programs started from here use this one, at");
                let socket = printable(&socket.display().to_string());
                ui.add(egui::Label::new(socket).wrap());
            });
            if was_clicked(button, "Reads the keys again") {
                self.list = None;
            }
            let is_idle = self.is_idle();
            let list = self.list.get_or_insert_with(|| {
                Task::spawn(ui.ctx(), || {
                    agent_client::list().map_err(|error| format!("Cannot use the agent: {error}"))
                })
            });
            let Some(keys) = loaded(ui, list, "The agent could not be asked.") else {
                return;
            };
            if keys.is_empty() {
                description(ui, "The agent holds no keys.");
            }
            let mut removed = None;
            for key in keys {
                ui.separator();
                let title = if key.comment.is_empty() {
                    &key.algorithm
                } else {
                    &key.comment
                };
                let remove = format!("{}  Remove from agent", icon::X);
                let button = Some((remove.as_str(), is_idle));
                let button = row(ui, button, |ui| {
                    ui.add(
                        egui::Label::new(crate::gui::widgets::item_text(printable(title))).wrap(),
                    );
                    description(ui, &key.algorithm);
                });
                fingerprint(ui, &key.fingerprint);
                if was_clicked(button, "The file of the key stays") {
                    removed = Some((key.public_key.clone(), key.fingerprint.clone()));
                }
            }
            if let Some((public_key, id)) = removed {
                let paths = shared.paths.clone();
                self.dialogs.run(Task::action(ui.ctx(), move || {
                    agent_client::remove(&public_key)
                        .inspect(|()| record(&paths, "Removed a key from the SSH agent", &id))
                        .map(|()| "Removed the key from the agent.".to_owned())
                        .map_err(|e| e.to_string())
                }));
            }
        });
    }
}
