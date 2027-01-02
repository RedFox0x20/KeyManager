//! Which version this is, where it comes from, and under which licence.

use super::widgets::{description, description_text};
use egui::{Frame, Hyperlink, Margin, TextWrapMode, Ui};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const COPYRIGHT: &str = "Copyright © 2026 RedFox0x20";
const PROJECT: &str = env!("CARGO_PKG_REPOSITORY");
const LICENSE: &str = concat!(env!("CARGO_PKG_REPOSITORY"), "/blob/master/LICENSE");

/// Why we say that hardware keys are not post-quantum.
pub const HARDWARE_SOURCES: &str = concat!(
    env!("CARGO_PKG_REPOSITORY"),
    "/blob/master/docs/hardware.md#why-these-keys-are-not-post-quantum"
);

/// Title of the card with [`contents`].
pub const TITLE: &str = "About Key Manager";

/// The contents of a card.
pub fn contents(ui: &mut Ui) {
    ui.label(format!("Version {VERSION}"));
    description(ui, COPYRIGHT);
    ui.horizontal_wrapped(|ui| {
        ui.hyperlink_to("GitHub", PROJECT);
        ui.hyperlink_to("MIT License", LICENSE);
    });
}

/// The line at the bottom of the window.
pub fn line(ui: &mut Ui) {
    // In line with the page above.
    let frame = Frame::side_top_panel(ui.style()).inner_margin(Margin::symmetric(20, 4));
    egui::Panel::bottom("about").frame(frame).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            // Only whole parts go to the next line.
            ui.style_mut().wrap_mode = Some(TextWrapMode::Extend);
            // Nothing here is as high as a button.
            ui.spacing_mut().interact_size.y = 0.0;
            ui.spacing_mut().item_spacing.x = 14.0;
            description(ui, format!("Key Manager {VERSION}"));
            description(ui, COPYRIGHT);
            for (name, address) in [("MIT License", LICENSE), ("GitHub", PROJECT)] {
                ui.add(Hyperlink::from_label_and_url(
                    description_text(name),
                    address,
                ));
            }
        });
    });
}
