//! The pages of the main window.

mod agent;
mod algorithms;
mod dashboard;
mod encryption;
mod git;
mod hosts;
mod openpgp;
mod parts;
mod settings;
mod signing;
mod ssh_config;
mod ssh_keys;

use super::notice::Notices;
use super::worker::{Task, Work};
use egui::Ui;
use egui_phosphor::regular as icon;
use km_core::settings::Settings;
use km_platform::paths::Paths;
use km_platform::tools::Tool;
use serde::{Deserialize, Serialize};

/// Identifies a page. The name of the last one is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Page {
    Dashboard,
    SshKeys,
    Hosts,
    SshConfig,
    Agent,
    Git,
    OpenPgp,
    Signing,
    Encryption,
    Algorithms,
    Settings,
}

impl Page {
    /// All pages in the order of the sidebar.
    pub const ALL: &[Self] = &[
        Self::Dashboard,
        Self::SshKeys,
        Self::Hosts,
        Self::SshConfig,
        Self::Agent,
        Self::Git,
        Self::OpenPgp,
        Self::Signing,
        Self::Encryption,
        Self::Algorithms,
        Self::Settings,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::SshKeys => "SSH keys",
            Self::Hosts => "Hosts",
            Self::SshConfig => "SSH config",
            Self::Agent => "Agent",
            Self::Git => "Git signing",
            Self::OpenPgp => "OpenPGP keys",
            Self::Signing => "Sign & verify",
            Self::Encryption => "Encrypt & decrypt",
            Self::Algorithms => "Algorithms",
            Self::Settings => "Settings",
        }
    }

    pub const fn icon(self) -> &'static str {
        match self {
            Self::Dashboard => icon::SQUARES_FOUR,
            Self::SshKeys => icon::KEY,
            Self::Hosts => icon::DESKTOP_TOWER,
            Self::SshConfig => icon::FILE_TEXT,
            Self::Agent => icon::USER_CIRCLE,
            Self::Git => icon::GIT_COMMIT,
            Self::OpenPgp => icon::IDENTIFICATION_CARD,
            Self::Signing => icon::SIGNATURE,
            Self::Encryption => icon::LOCK_KEY,
            Self::Algorithms => icon::FUNCTION,
            Self::Settings => icon::GEAR,
        }
    }
}

/// What all pages can use.
pub struct Shared {
    pub paths: Paths,
    pub settings: Settings,
    pub notices: Notices,
    /// Page to show after this frame.
    pub requested: Option<Page>,
    /// SSH key that the user wants to install on a host.
    pub key_for_host: Option<String>,
    /// Whether buttons may open windows of other programs, such as a terminal.
    pub may_open_windows: bool,
}

/// Reports the result of background work. Returns whether there was one.
fn finish_work(work: &mut Option<Work>, shared: &mut Shared) -> bool {
    let Some(running) = work else { return false };
    running.poll();
    let result = match running {
        Task::Running(_) => return false,
        Task::Done(result) => std::mem::replace(result, Ok(String::new())),
        Task::Failed => Err("The operation failed unexpectedly.".to_owned()),
    };
    shared.notices.result(result);
    *work = None;
    true
}

/// State of the pages, and the way each one is drawn.
pub struct Pages {
    pub shared: Shared,
    pub ssh_config: ssh_config::SshConfig,
    tools: Option<Task<Vec<Tool>>>,
    ssh_keys: ssh_keys::SshKeys,
    hosts: hosts::Hosts,
    agent: agent::Agent,
    git: git::GitSigning,
    openpgp: openpgp::OpenPgp,
    signing: signing::Signing,
    encryption: encryption::Encryption,
}

impl Pages {
    pub fn new(paths: Paths, settings: Settings) -> Self {
        Self {
            shared: Shared {
                paths,
                settings,
                notices: Notices::default(),
                requested: None,
                key_for_host: None,
                may_open_windows: true,
            },
            ssh_config: ssh_config::SshConfig::default(),
            tools: None,
            ssh_keys: ssh_keys::SshKeys::default(),
            hosts: hosts::Hosts::default(),
            agent: agent::Agent::default(),
            git: git::GitSigning::default(),
            openpgp: openpgp::OpenPgp::default(),
            signing: signing::Signing::default(),
            encryption: encryption::Encryption::default(),
        }
    }

    /// Called when the user switches to a page.
    pub fn opened(&mut self, page: Page) {
        match page {
            Page::Agent => self.agent.refresh(),
            Page::Git => self.git.refresh(),
            Page::Signing => self.signing.refresh(),
            Page::Encryption => self.encryption.refresh(),
            _ => {}
        }
    }

    /// Whether a page has changes that are not saved yet.
    pub fn has_unsaved_changes(&self, page: Page) -> bool {
        page == Page::SshConfig && self.ssh_config.has_changes()
    }

    /// Draws a page.
    pub fn show(&mut self, ui: &mut Ui, page: Page) {
        let shared = &mut self.shared;
        match page {
            Page::Dashboard => self.dashboard(ui),
            Page::SshKeys => self.ssh_keys.show(ui, shared),
            Page::Hosts => self.hosts.show(ui, shared, &mut self.ssh_keys),
            Page::SshConfig => self.ssh_config.show(ui, shared),
            Page::Agent => self.agent.show(ui, shared),
            Page::Git => self.git.show(ui, shared),
            Page::OpenPgp => self.openpgp.show(ui, shared),
            Page::Signing => self.signing.show(ui, shared),
            Page::Encryption => self.encryption.show(ui, shared),
            Page::Algorithms => algorithms::show(ui, &shared.settings.defaults),
            Page::Settings => settings::show(ui, &mut shared.settings),
        }
    }
}
