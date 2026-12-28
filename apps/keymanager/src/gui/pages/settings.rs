//! Appearance and default algorithms.

use crate::gui::widgets::{card, page_header, strength_badge, text_field};
use egui::{ComboBox, Grid, Slider, Ui};
use km_core::algorithm::{CertAlgorithm, PgpProfile, SshAlgorithm};
use km_core::settings::{Appearance, Defaults, Density, Settings, ThemeMode};

pub fn show(ui: &mut Ui, settings: &mut Settings) {
    page_header(
        ui,
        "Settings",
        "Changes take effect and are saved immediately.",
    );
    card(ui, "Appearance", |ui| {
        appearance(ui, &mut settings.appearance)
    });
    ui.add_space(4.0);
    card(ui, "Default algorithms", |ui| {
        defaults(ui, &mut settings.defaults)
    });
    ui.add_space(4.0);
    card(ui, "Terminal", |ui| terminal(ui, &mut settings.terminal));
}

fn terminal(ui: &mut Ui, terminal: &mut Option<String>) {
    let mut text = terminal.clone().unwrap_or_default();
    let label = "Command that opens a terminal and runs the program after it";
    if text_field(ui, label, &mut text, "Found automatically").changed() {
        *terminal = (!text.trim().is_empty()).then_some(text);
    }
    ui.label(egui::RichText::new("For example: kitty, foot, or alacritty -e").weak());
}

fn appearance(ui: &mut Ui, appearance: &mut Appearance) {
    Grid::new("appearance").num_columns(2).show(ui, |ui| {
        ui.label("Theme");
        ui.horizontal(|ui| {
            ui.selectable_value(&mut appearance.theme, ThemeMode::System, "System");
            ui.selectable_value(&mut appearance.theme, ThemeMode::Light, "Light");
            ui.selectable_value(&mut appearance.theme, ThemeMode::Dark, "Dark");
        });
        ui.end_row();

        ui.label("Accent colour");
        ui.color_edit_button_srgb(&mut appearance.accent);
        ui.end_row();

        ui.label("Spacing");
        ui.horizontal(|ui| {
            ui.selectable_value(&mut appearance.density, Density::Comfortable, "Comfortable");
            ui.selectable_value(&mut appearance.density, Density::Compact, "Compact");
        });
        ui.end_row();

        let caption = ui.label("Text size");
        text_size(ui, &mut appearance.font_size, caption.id);
        ui.end_row();

        ui.label("Rounded corners");
        ui.add(Slider::new(
            &mut appearance.corner_radius,
            0..=Appearance::MAX_CORNER_RADIUS,
        ));
        ui.end_row();
    });
    if ui.button("Restore default appearance").clicked() {
        *appearance = Appearance::default();
    }
}

/// Slider for the text size, which changes only when the user lets go.
///
/// A new size moves everything, including the slider. During a drag it would
/// slip away under the pointer.
fn text_size(ui: &mut Ui, size: &mut f32, caption: egui::Id) {
    let id = ui.scope_id().with("text-size-draft");
    let mut draft = ui.data(|data| data.get_temp(id)).unwrap_or(*size);
    ui.add(
        Slider::new(&mut draft, Appearance::FONT_SIZES)
            .step_by(0.5)
            .update_while_editing(false),
    )
    .labelled_by(caption);
    if ui.input(|input| input.pointer.any_down()) {
        ui.data_mut(|data| data.insert_temp(id, draft));
    } else {
        *size = draft;
        ui.data_mut(|data| data.remove_temp::<f32>(id));
    }
}

fn defaults(ui: &mut Ui, defaults: &mut Defaults) {
    macro_rules! choice {
        ($ui:ident, $label:literal, $catalogue:ident, $value:expr) => {
            $ui.label($label);
            ComboBox::from_id_salt($label)
                .selected_text($value.label())
                .width(320.0)
                .show_ui($ui, |ui| {
                    for a in $catalogue::ALL {
                        ui.selectable_value(&mut $value, *a, a.label())
                            .on_hover_text(a.note());
                    }
                });
            strength_badge($ui, $value.strength());
            $ui.end_row();
        };
    }
    Grid::new("default-algorithms")
        .num_columns(3)
        .show(ui, |ui| {
            choice!(ui, "SSH keys", SshAlgorithm, defaults.ssh);
            choice!(ui, "OpenPGP keys", PgpProfile, defaults.pgp);
            choice!(ui, "Certificates", CertAlgorithm, defaults.certificate);
        });
}
