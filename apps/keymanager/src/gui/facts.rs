//! Names and their values beside each other. The names get the space that they need, and
//! values wrap in the rest. If that is too narrow, each value is below its name.

use super::widgets::description_text;
use egui::{Align, TextStyle, Ui, WidgetText};

/// Least width for values beside their names, for the usual size of text.
const VALUE: f32 = 9.0;
/// Names never get more than this part of the width.
const LARGEST_SHARE: f32 = 0.45;

/// Width of the widest name.
fn names_width<'a>(ui: &Ui, names: impl Iterator<Item = &'a str>) -> f32 {
    let widths = names.map(|name| {
        let text = WidgetText::from(description_text(name));
        let galley = text.into_galley(ui, None, f32::INFINITY, TextStyle::Body);
        galley.size().x
    });
    // One point more, so that rounding cannot break a name.
    widths.fold(0.0, f32::max).ceil() + 1.0
}

/// Draws a name, and its value beside or below it. `names` is the width of all names.
fn row(ui: &mut Ui, names: f32, align: Align, name: &str, value: impl FnOnce(&mut Ui, egui::Id)) {
    let gap = ui.spacing().item_spacing.x.max(12.0);
    let space = ui.available_width();
    let text = TextStyle::Body.resolve(ui.style()).size;
    let fits = names <= space * LARGEST_SHARE && space - names - gap >= text * VALUE;
    if !fits {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            let name = ui.label(description_text(name));
            value(ui, name.id);
        });
        return;
    }
    let contents = |ui: &mut Ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        let start = ui.cursor().left();
        let name = ui.label(description_text(name));
        ui.add_space(start + names + gap - ui.cursor().left());
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.x = gap.min(10.0);
            ui.set_max_width(space - names - gap);
            value(ui, name.id);
        });
    };
    // Not `with_layout`, which would take the whole height.
    if align == Align::Center {
        ui.horizontal(contents);
    } else {
        ui.horizontal_top(contents);
    }
}

/// Names with texts, which the user can select.
pub fn facts<'a, T: Into<WidgetText>>(ui: &mut Ui, lines: impl IntoIterator<Item = (&'a str, T)>) {
    let lines: Vec<_> = lines.into_iter().collect();
    let names = names_width(ui, lines.iter().map(|(name, _)| *name));
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        // Nothing here is clicked, so the lines can be as high as their text.
        ui.spacing_mut().interact_size.y = 0.0;
        for (name, value) in lines {
            row(ui, names, Align::Min, name, |ui, _| {
                ui.add(egui::Label::new(value).wrap());
            });
        }
    });
}

/// Names with anything else. `value` gets the place of the name in the list, and the
/// identifier of its label.
pub fn named(ui: &mut Ui, names: &[&str], mut value: impl FnMut(&mut Ui, usize, egui::Id)) {
    let width = names_width(ui, names.iter().copied());
    for (index, name) in names.iter().enumerate() {
        row(ui, width, Align::Center, name, |ui, id| {
            value(ui, index, id);
        });
    }
}
