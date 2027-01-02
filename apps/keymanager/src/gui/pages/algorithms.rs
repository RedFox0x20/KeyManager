//! Reference of all algorithms, to help the user choose.

use crate::gui::advisory::{self, Before};
use crate::gui::theme::{self, Tone};
use crate::gui::widgets::{
    badge, card, columns, description, item_title, page_header, strength_badge,
};
use crate::new_keys;
use egui::{Frame, Margin, Ui};
use km_core::algorithm::{CertAlgorithm, Family, PgpProfile, SshAlgorithm, Strength};
use km_core::settings::Defaults;

pub fn show(ui: &mut Ui, defaults: &Defaults) {
    page_header(
        ui,
        "Algorithms",
        "New keys are post-quantum if your other programs support that. Choose a classical \
         algorithm when the other side does not.",
    );
    macro_rules! section {
        ($ui:ident, $title:literal, $catalogue:ident, $default:expr) => {
            card($ui, $title, |ui| {
                let default = $default;
                for a in $catalogue::ALL {
                    let rating = (a.strength(), a.family());
                    row(ui, a.label(), rating, a.note(), *a == default);
                }
            })
        };
    }
    columns(ui, 3, 380.0, |ui, index| match index {
        0 => section!(
            ui,
            "SSH keys",
            SshAlgorithm,
            new_keys::ssh(defaults).algorithm
        ),
        1 => section!(ui, "Certificates", CertAlgorithm, defaults.certificate),
        _ => section!(
            ui,
            "OpenPGP keys",
            PgpProfile,
            new_keys::pgp(defaults).algorithm
        ),
    });
}

/// One algorithm. The one for new keys has a background of its own.
fn row(
    ui: &mut Ui,
    name: &str,
    (strength, family): (Strength, Option<Family>),
    note: &str,
    is_default: bool,
) {
    let mut frame = Frame::new()
        .inner_margin(Margin::symmetric(12, 8))
        .corner_radius(ui.visuals().widgets.inactive.corner_radius);
    if is_default {
        frame = frame.fill(theme::selected_fill(ui.visuals()));
    }
    frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 6.0;
        item_title(ui, name);
        // Only the badges decide how high their line is.
        ui.scope(|ui| {
            ui.spacing_mut().interact_size.y = 0.0;
            ui.horizontal_wrapped(|ui| {
                strength_badge(ui, strength);
                advisory::badge(ui, family, Before::Nothing);
                if is_default {
                    badge(ui, Tone::Neutral, "Default").on_hover_text("For new keys");
                }
            });
        });
        description(ui, note);
    });
}
