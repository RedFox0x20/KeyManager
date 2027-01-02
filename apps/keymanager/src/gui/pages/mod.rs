//! The pages of the main window.

mod activity;
mod advisories;
mod agent;
mod algorithms;
mod backup;
mod certificates;
mod contacts;
pub mod dashboard;
mod encryption;
mod file_keys;
mod files;
mod git;
mod hardware;
mod health;
mod hosts;
mod openpgp;
pub mod parts;
pub mod settings;
mod signing;
mod slow;
mod smime;
mod ssh_ca;
mod ssh_config;
mod ssh_keys;
#[cfg(test)]
mod testing;
mod tls;

use super::commands::{Intent, Request};
use super::notice::Notices;
use super::worker::{Task, Work};
use egui::Ui;
use egui_phosphor::regular as icon;
use km_core::settings::{Settings, Sidebar};
use km_platform::paths::Paths;
use km_platform::tools::Tool;
use km_ssh::tailscale::Tailscale;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Sections of the sidebar that belong together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    Overview,
    Devices,
    Ssh,
    OpenPgp,
    Certificates,
    Files,
    Care,
    System,
}

impl Group {
    pub const ALL: &[Self] = &[
        Self::Overview,
        Self::Devices,
        Self::Ssh,
        Self::OpenPgp,
        Self::Certificates,
        Self::Files,
        Self::Care,
        Self::System,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Devices => "Devices",
            Self::Ssh => "SSH",
            Self::OpenPgp => "OpenPGP",
            Self::Certificates => "Certificates",
            Self::Files => "Files",
            Self::Care => "Care",
            Self::System => "System",
        }
    }

    /// Identifies the group in the settings file.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Devices => "devices",
            Self::Ssh => "ssh",
            Self::OpenPgp => "openpgp",
            Self::Certificates => "certificates",
            Self::Files => "files",
            Self::Care => "care",
            Self::System => "system",
        }
    }

    pub fn is_collapsed(self, sidebar: &Sidebar) -> bool {
        sidebar.collapsed.contains(self.id())
    }

    /// The sections of this group in the order that the user chose.
    pub fn pages(self, sidebar: &Sidebar) -> Vec<Page> {
        let mut pages: Vec<_> = Page::ALL
            .iter()
            .copied()
            .filter(|page| page.group() == self)
            .collect();
        // Sections that the settings do not know, such as new ones, come last.
        let place = |page: &Page| sidebar.order.iter().position(|id| id == page.id());
        pages.sort_by_key(|page| place(page).unwrap_or(usize::MAX));
        pages
    }
}

/// Moves a section to a place among the visible ones of its group, from 0 for
/// the first.
pub fn move_page(sidebar: &mut Sidebar, page: Page, place: usize) {
    let mut order = Vec::new();
    for &group in Group::ALL {
        let mut pages = group.pages(sidebar);
        if group == page.group() {
            pages.retain(|other| *other != page);
            let mut visible = (0..pages.len()).filter(|&at| pages[at].is_visible(sidebar));
            let at = visible.nth(place).unwrap_or(pages.len());
            pages.insert(at, page);
        }
        order.extend(pages.into_iter().map(|page| page.id().to_owned()));
    }
    sidebar.order = order;
}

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
    Certificates,
    Smime,
    Tls,
    Files,
    SshCa,
    Health,
    Contacts,
    Backup,
    Hardware,
    Activity,
    Advisories,
    Algorithms,
    Settings,
}

impl Page {
    /// All pages in the usual order of the sidebar: by name in each group.
    pub const ALL: &[Self] = &[
        Self::Dashboard,
        Self::Agent,
        Self::Hardware,
        Self::Hosts,
        Self::Git,
        Self::SshCa,
        Self::SshConfig,
        Self::SshKeys,
        Self::Contacts,
        Self::OpenPgp,
        Self::Certificates,
        Self::Smime,
        Self::Tls,
        Self::Encryption,
        Self::Signing,
        Self::Files,
        Self::Activity,
        Self::Advisories,
        Self::Backup,
        Self::Health,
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
            Self::Certificates => "Certificates",
            Self::Smime => "S/MIME",
            Self::Tls => "TLS check",
            Self::Files => "Signed releases",
            Self::SshCa => "SSH certificates",
            Self::Health => "Key health",
            Self::Contacts => "Contacts",
            Self::Backup => "Backup",
            Self::Hardware => "Hardware keys",
            Self::Activity => "Activity",
            Self::Advisories => "Advisories",
            Self::Algorithms => "Algorithms",
            Self::Settings => "Settings",
        }
    }

    /// Identifies the page in the settings file.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Dashboard => "dashboard",
            Self::SshKeys => "ssh-keys",
            Self::Hosts => "hosts",
            Self::SshConfig => "ssh-config",
            Self::SshCa => "ssh-certificates",
            Self::Agent => "agent",
            Self::Git => "git-signing",
            Self::OpenPgp => "openpgp-keys",
            Self::Contacts => "contacts",
            Self::Certificates => "certificates",
            Self::Smime => "smime",
            Self::Tls => "tls-check",
            Self::Signing => "sign-verify",
            Self::Encryption => "encrypt-decrypt",
            Self::Files => "files",
            Self::Health => "key-health",
            Self::Backup => "backup",
            Self::Hardware => "hardware-keys",
            Self::Activity => "activity",
            Self::Advisories => "advisories",
            Self::Algorithms => "algorithms",
            Self::Settings => "settings",
        }
    }

    pub const fn group(self) -> Group {
        match self {
            Self::Dashboard => Group::Overview,
            Self::Agent | Self::Hardware | Self::Hosts => Group::Devices,
            Self::Git | Self::SshCa | Self::SshConfig | Self::SshKeys => Group::Ssh,
            Self::OpenPgp | Self::Contacts => Group::OpenPgp,
            Self::Certificates | Self::Smime | Self::Tls => Group::Certificates,
            Self::Signing | Self::Encryption | Self::Files => Group::Files,
            Self::Activity | Self::Advisories | Self::Backup | Self::Health => Group::Care,
            Self::Algorithms | Self::Settings => Group::System,
        }
    }

    /// Whether the sidebar shows it in its group. The settings always are, so
    /// that nobody has to look for them.
    pub fn is_visible(self, sidebar: &Sidebar) -> bool {
        self == Self::Settings || !sidebar.hidden.contains(self.id())
    }

    /// Whether the page fills the window and scrolls its parts by itself.
    pub const fn scrolls_itself(self) -> bool {
        matches!(
            self,
            Self::SshKeys
                | Self::Hosts
                | Self::OpenPgp
                | Self::Contacts
                | Self::Certificates
                | Self::SshCa
        )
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
            Self::Certificates => icon::CERTIFICATE,
            Self::Smime => icon::ENVELOPE_SIMPLE,
            Self::Tls => icon::GLOBE,
            Self::Files => icon::PACKAGE,
            Self::SshCa => icon::STAMP,
            Self::Health => icon::HEARTBEAT,
            Self::Contacts => icon::USERS,
            Self::Backup => icon::ARCHIVE,
            Self::Hardware => icon::USB,
            Self::Activity => icon::CLOCK_COUNTER_CLOCKWISE,
            Self::Advisories => icon::MEGAPHONE,
            Self::Algorithms => icon::FUNCTION,
            Self::Settings => icon::GEAR,
        }
    }
}

/// What all pages can use.
pub struct Shared {
    pub paths: Paths,
    pub settings: Settings,
    /// What the buttons that restore settings go back to.
    pub usual_settings: Settings,
    pub notices: Notices,
    /// Page to show after this frame.
    pub requested: Option<Page>,
    /// SSH key that the user wants to install on a host.
    pub key_for_host: Option<String>,
    /// Action to carry out on the page that is about to open.
    pub request: Option<Request>,
    /// Tailscale, if it is installed.
    pub tailscale: Option<Tailscale>,
    /// Whether another page than the editor changed the SSH configuration.
    pub ssh_config_changed: bool,
    /// Whether buttons may open windows of other programs, such as a terminal.
    pub may_open_windows: bool,
}

impl Shared {
    /// Opens the page of an action, and lets it carry out the action.
    pub fn start(&mut self, intent: Intent, file: Option<PathBuf>) {
        self.requested = Some(intent.page());
        self.request = Some(Request { intent, file });
    }

    /// Hands over the action that the user started for this page, once. Pages
    /// call this at the beginning of `show`.
    pub fn take_request(&mut self, page: Page) -> Option<Request> {
        self.request
            .take_if(|request| request.intent.page() == page)
    }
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
    pub settings: settings::SettingsPage,
    tools: Option<Task<Vec<Tool>>>,
    progress: Option<Task<dashboard::Progress>>,
    ssh_keys: ssh_keys::SshKeys,
    hosts: hosts::Hosts,
    agent: agent::Agent,
    git: git::GitSigning,
    openpgp: openpgp::OpenPgp,
    signing: signing::Signing,
    encryption: encryption::Encryption,
    certificates: certificates::Certificates,
    smime: smime::Smime,
    tls: tls::Tls,
    files: files::Files,
    ssh_ca: ssh_ca::SshCa,
    health: health::Health,
    contacts: contacts::Contacts,
    backup: backup::Backup,
    hardware: hardware::Hardware,
    activity: activity::Activity,
}

impl Pages {
    pub fn new(paths: Paths, settings: Settings) -> Self {
        Self {
            backup: backup::Backup::new(&paths),
            shared: Shared {
                // The user hears of a mistake in the files when they are loaded.
                usual_settings: Settings::usual(&paths).unwrap_or_default(),
                paths,
                settings,
                notices: Notices::default(),
                requested: None,
                key_for_host: None,
                request: None,
                tailscale: Tailscale::find(),
                ssh_config_changed: false,
                may_open_windows: true,
            },
            ssh_config: ssh_config::SshConfig::default(),
            settings: settings::SettingsPage::default(),
            tools: None,
            progress: None,
            ssh_keys: ssh_keys::SshKeys::default(),
            hosts: hosts::Hosts::default(),
            agent: agent::Agent::default(),
            git: git::GitSigning::default(),
            openpgp: openpgp::OpenPgp::default(),
            signing: signing::Signing::default(),
            encryption: encryption::Encryption::default(),
            certificates: certificates::Certificates::default(),
            smime: smime::Smime::default(),
            tls: tls::Tls::default(),
            files: files::Files::default(),
            ssh_ca: ssh_ca::SshCa::default(),
            health: health::Health::default(),
            contacts: contacts::Contacts::default(),
            hardware: hardware::Hardware::default(),
            activity: activity::Activity::default(),
        }
    }

    /// Called when the user switches to a page.
    pub fn opened(&mut self, page: Page) {
        match page {
            Page::Dashboard => {
                self.progress = None;
                self.hosts.reread();
            }
            Page::SshKeys => self.ssh_keys.refresh(),
            Page::Hosts => {
                self.hosts.refresh();
                // They can be installed there.
                self.ssh_keys.refresh();
            }
            Page::SshConfig => self.ssh_config.refresh(),
            Page::Agent => self.agent.refresh(),
            Page::Git => self.git.refresh(),
            Page::OpenPgp => self.openpgp.refresh(),
            Page::Signing => self.signing.refresh(),
            Page::Encryption => self.encryption.refresh(),
            Page::Certificates => self.certificates.refresh(),
            Page::Smime => self.smime.refresh(),
            Page::Tls => self.tls.refresh(),
            Page::Files => self.files.refresh(),
            Page::SshCa => self.ssh_ca.refresh(),
            Page::Health => self.health.refresh(),
            Page::Contacts => self.contacts.refresh(),
            Page::Backup => self.backup.refresh(),
            Page::Hardware => self.hardware.refresh(),
            Page::Activity => self.activity.refresh(),
            _ => {}
        }
    }

    /// Takes the results of work that has ended, for all pages. Called in every frame, so
    /// that the user hears of them while another page is open.
    pub fn collect(&mut self) {
        let shared = &mut self.shared;
        self.ssh_keys.collect(shared);
        self.hosts.collect(shared);
        self.ssh_config.collect(shared);
        self.agent.collect(shared);
        self.git.collect(shared);
        self.openpgp.collect(shared);
        self.signing.collect(shared);
        self.encryption.collect(shared);
        self.certificates.collect(shared);
        self.backup.collect(shared);
        self.tls.collect(shared);
        self.smime.collect(shared);
        self.files.collect(shared);
        self.ssh_ca.collect(shared);
        self.health.collect(shared);
        self.contacts.collect(shared);
        self.hardware.collect(shared);
        self.activity.collect(shared);
        self.settings.collect(shared);
    }

    /// Whether the page for backups has secrets that are not stored anywhere.
    pub fn has_new_secrets(&mut self) -> bool {
        self.backup.has_new_secrets()
    }

    #[cfg(test)]
    pub fn show_new_secrets(&mut self, secrets: &str) {
        self.backup.show_made(secrets);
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
            Page::Certificates => self.certificates.show(ui, shared),
            Page::Smime => self.smime.show(ui, shared),
            Page::Tls => self.tls.show(ui, shared),
            Page::Files => self.files.show(ui, shared),
            Page::SshCa => self.ssh_ca.show(ui, shared),
            Page::Health => self.health.show(ui, shared),
            Page::Contacts => self.contacts.show(ui, shared),
            Page::Backup => self.backup.show(ui, shared),
            Page::Hardware => self.hardware.show(ui, shared),
            Page::Activity => self.activity.show(ui, shared),
            Page::Advisories => advisories::show(ui, shared),
            Page::Algorithms => algorithms::show(ui, &shared.settings.defaults),
            Page::Settings => self.settings.show(ui, shared),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moved_sections_keep_their_new_place() {
        let mut order = Sidebar::default();
        let before = Group::Ssh.pages(&order);
        move_page(&mut order, before[0], 1);
        let after = Group::Ssh.pages(&order);
        assert_eq!((after[0], after[1]), (before[1], before[0]));
        assert_eq!(after[2..], before[2..]);
        move_page(&mut order, before[0], 0);
        assert_eq!(Group::Ssh.pages(&order), before);
    }

    #[test]
    fn sections_are_sorted_by_name_in_each_group() {
        for group in Group::ALL {
            let pages = group.pages(&Sidebar::default());
            let names: Vec<_> = pages.iter().map(|page| page.title()).collect();
            assert!(!names.is_empty() && names.is_sorted(), "{names:?}");
        }
        let pages = Group::ALL.iter().flat_map(|g| g.pages(&Sidebar::default()));
        assert_eq!(pages.collect::<Vec<_>>(), Page::ALL);
    }

    #[test]
    fn hidden_sections_do_not_count_as_places() {
        let mut order = Sidebar::default();
        order.hidden.insert(Page::SshCa.id().to_owned());
        move_page(&mut order, Page::Git, 1);
        let pages = Group::Ssh.pages(&order);
        assert_eq!(pages[..3], [Page::SshCa, Page::SshConfig, Page::Git]);
    }

    #[test]
    fn unknown_sections_in_the_settings_are_ignored() {
        let order = Sidebar {
            order: vec!["from-the-future".to_owned(), "backup".to_owned()],
            ..Sidebar::default()
        };
        let pages = Group::Care.pages(&order);
        assert_eq!(pages[0], Page::Backup);
        assert_eq!(pages.len(), 4);
    }
}
