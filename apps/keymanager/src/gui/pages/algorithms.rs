//! Reference of all algorithms, to help the user choose.

use crate::gui::theme;
use crate::gui::widgets::{card, page_header, strength_badge};
use crate::new_keys;
use egui::{RichText, Ui};
use km_core::algorithm::{CertAlgorithm, PgpProfile, SshAlgorithm, Strength};
use km_core::settings::Defaults;

pub fn show(ui: &mut Ui, defaults: &Defaults) {
    page_header(
        ui,
        "Algorithms",
        "New keys are post-quantum if your other programs support that. Choose a classical \
             algorithm when the other side does not.",
    );
    macro_rules! section {
        ($title:literal, $catalogue:ident, $default:expr) => {
            card(ui, $title, |ui| {
                for a in $catalogue::ALL {
                    row(ui, a.label(), a.strength(), a.note(), *a == $default);
                }
            });
            ui.add_space(4.0);
        };
    }
    section!("SSH keys", SshAlgorithm, new_keys::ssh(defaults).algorithm);
    section!(
        "OpenPGP keys",
        PgpProfile,
        new_keys::pgp(defaults).algorithm
    );
    section!("Certificates", CertAlgorithm, defaults.certificate);
}

fn row(ui: &mut Ui, name: &str, strength: Strength, note: &str, default: bool) {
    ui.horizontal_wrapped(|ui| {
        ui.label(name);
        strength_badge(ui, strength);
        if default {
            ui.label(
                RichText::new("Default")
                    .small()
                    .text_style(theme::item_style()),
            );
        }
    });
    ui.label(RichText::new(note).weak());
}
