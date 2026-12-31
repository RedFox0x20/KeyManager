//! The dialog that gives the agent a key.

use super::{choice, describe_lifetime};
use crate::activity::record;
use crate::agent_keys;
use crate::gui::pages::Shared;
use crate::gui::pages::parts::{KeyList, SignerField, SigningKey};
use crate::gui::worker::{Task, Work};
use crate::prompt::Subject;
use anyhow::Result;
use egui::Ui;
use km_agent::client::Client;
use km_agent::policy::{Approval, Policy};
use km_platform::paths::Paths;
use secrecy::SecretString;
use std::time::Duration;

const fn minutes(number: u64) -> Duration {
    Duration::from_secs(number * 60)
}

const APPROVALS: [(Approval, &str); 5] = [
    (Approval::FIRST, "Ask at the first use"),
    (Approval::Ask, "Ask each time"),
    (
        Approval::Remember(minutes(15)),
        "Ask, then allow for 15 minutes",
    ),
    (
        Approval::Remember(minutes(8 * 60)),
        "Ask, then allow for 8 hours",
    ),
    (Approval::Always, "Allow without asking"),
];

/// How long the agent keeps a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keep {
    /// As the settings say when the key is added.
    Usual,
    For(Option<Duration>),
}

/// The form for a new key.
pub(super) struct NewKey {
    keys: KeyList,
    key: SignerField,
    approval: Approval,
    keep: Keep,
    only_git: bool,
}

impl Default for NewKey {
    fn default() -> Self {
        Self {
            keys: KeyList::default(),
            key: SignerField::default(),
            approval: Approval::FIRST,
            keep: Keep::Usual,
            only_git: false,
        }
    }
}

fn add(
    paths: &Paths,
    key: &SigningKey,
    passphrase: Option<&SecretString>,
    policy: Policy,
) -> Result<String> {
    let mut client = Client::connect(&paths.agent_socket())?;
    let name = match key {
        SigningKey::Ssh(name) => {
            agent_keys::add_ssh(&mut client, paths, name, passphrase, policy)?;
            name
        }
        SigningKey::Pgp(id) => {
            client.add_pgp(id, passphrase, policy)?;
            id
        }
    };
    record(paths, "Added a key to the agent", name);
    Ok("The agent now holds the key.".to_owned())
}

impl NewKey {
    /// Reads the keys again when they are needed next.
    pub(super) fn refresh(&mut self) {
        self.keys.refresh();
    }

    pub(super) fn forget_passphrase(&mut self) {
        self.key.take_passphrase();
    }

    fn is_ssh(&self) -> bool {
        matches!(self.key.chosen, Some(SigningKey::Ssh(_)))
    }

    /// Returns whether nothing is missing.
    pub(super) fn show(&mut self, ui: &mut Ui, shared: &Shared) -> bool {
        ui.heading("Add a key to the agent");
        let Some(keys) = self.keys.show(ui, &shared.paths) else {
            return false;
        };
        if !self.key.show_choice(ui, "Key", &keys, None, true) {
            return false;
        }
        let label = match &self.key.chosen {
            Some(SigningKey::Ssh(name)) => Subject::Ssh.passphrase_label(name),
            _ => "Passphrase of the OpenPGP key".to_owned(),
        };
        let ready = self.key.show_passphrase(ui, &label);
        choice(ui, "When a program uses it", &mut self.approval, &APPROVALS);
        let usual = describe_lifetime(shared.settings.agent.lifetime()).to_lowercase();
        let usual = format!("As usual ({usual})");
        let lifetimes = [
            (Keep::Usual, usual.as_str()),
            (Keep::For(Some(minutes(60))), "1 hour"),
            (Keep::For(Some(minutes(8 * 60))), "8 hours"),
            (Keep::For(Some(minutes(24 * 60))), "24 hours"),
            (Keep::For(None), "Until the agent stops"),
        ];
        choice(ui, "Keep it", &mut self.keep, &lifetimes);
        if self.is_ssh() {
            ui.checkbox(&mut self.only_git, "Only for signing in git");
        }
        ready
    }

    /// Gives the chosen key to the agent in the background.
    pub(super) fn add(&mut self, ui: &Ui, shared: &Shared) -> Option<Work> {
        let key = self.key.chosen.clone()?;
        let policy = Policy {
            approval: self.approval,
            lifetime: match self.keep {
                Keep::Usual => shared.settings.agent.lifetime(),
                Keep::For(time) => time,
            },
            only: if self.is_ssh() && self.only_git {
                vec!["git".to_owned()]
            } else {
                Vec::new()
            },
            ..Policy::default()
        };
        let passphrase = self.key.take_passphrase();
        let paths = shared.paths.clone();
        Some(Task::action(ui.ctx(), move || {
            add(&paths, &key, passphrase.as_ref(), policy).map_err(|error| format!("{error:#}"))
        }))
    }
}
