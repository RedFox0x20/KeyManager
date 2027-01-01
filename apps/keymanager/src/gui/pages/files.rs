//! Signed releases: minisign, and signed lists of files.

mod minisign;
mod releases;

use super::{Page, Shared};
use crate::gui::commands::Intent;
use crate::gui::widgets::{card, columns, description, page_header, scroll_to_card, tabs};
use egui::Ui;
use std::path::Path;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Tab {
    #[default]
    Minisign,
    Lists,
}

#[derive(Default)]
pub struct Files {
    tab: Tab,
    minisign: minisign::Minisign,
    releases: releases::Releases,
}

impl Files {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.minisign.refresh();
        self.releases.refresh();
    }

    /// Opens the tab for what was started elsewhere, or by dropping a file.
    /// Returns the title of its card, unless a dialog opens.
    fn start(&mut self, intent: Intent, file: Option<&Path>) -> Option<&'static str> {
        let (tab, title) = match intent {
            Intent::ImportMinisignKey => {
                self.minisign.import_key(file);
                (Tab::Minisign, None)
            }
            Intent::VerifyMinisign => {
                file.inspect(|file| self.minisign.check(file));
                (Tab::Minisign, Some("Check a file"))
            }
            Intent::SignRelease => {
                file.inspect(|file| self.releases.sign(file));
                (Tab::Lists, Some("Sign a release"))
            }
            Intent::VerifyRelease => {
                file.inspect(|file| self.releases.check(file));
                (Tab::Lists, Some("Check a release"))
            }
            _ => {
                file.inspect(|file| self.minisign.sign(file));
                (Tab::Minisign, Some("Sign a file"))
            }
        };
        self.tab = tab;
        title
    }

    /// Takes the results of work that has ended, also in the other tab.
    pub fn collect(&mut self, shared: &mut Shared) {
        if self.minisign.collect(shared) {
            // It offers the same keys.
            self.releases.refresh_keys();
        }
        self.releases.collect(shared);
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Signed releases",
            "Sign files that you publish, and check those of others.",
        );
        if let Some(request) = shared.take_request(Page::Files) {
            let title = self.start(request.intent, request.file.as_deref());
            title.inspect(|title| scroll_to_card(ui, title));
        }
        let names = [(Tab::Minisign, "minisign"), (Tab::Lists, "Signed lists")];
        tabs(ui, &mut self.tab, &names);
        match self.tab {
            Tab::Minisign => {
                let about =
                    "For single files. SLH-DSA keys are post-quantum, Ed25519 keys are not.";
                description(ui, about);
                self.minisign.show(ui, shared);
            }
            Tab::Lists => {
                let about = "One signed list with the hashes of all files, which sha256sum can \
                             check too.";
                description(ui, about);
                self.releases.show(ui, shared);
            }
        }
    }
}

/// Two cards, beside each other if there is space.
fn two_cards(ui: &mut Ui, titles: [&str; 2], mut contents: impl FnMut(&mut Ui, usize)) {
    columns(ui, 2, 380.0, |ui, index| {
        card(ui, titles[index], |ui| contents(ui, index));
    });
}
