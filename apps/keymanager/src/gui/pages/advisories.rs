//! The list of advisories about algorithms.

use super::{Page, Shared};
use crate::gui::advisory::{ADVISORIES, Advisory};
use crate::gui::widgets::{badge, card, description, item_title, page_header, section_gap};
use egui::Ui;

pub fn show(ui: &mut Ui, shared: &mut Shared) {
    page_header(
        ui,
        "Advisories",
        "Which algorithms authorities consider unsafe, or expect to be soon. New entries come with \
         new versions of Key Manager.",
    );
    for (index, advisory) in ADVISORIES.iter().enumerate() {
        if index > 0 {
            section_gap(ui);
        }
        card(ui, advisory.title, |ui| contents(ui, advisory, shared));
    }
}

fn contents(ui: &mut Ui, advisory: &Advisory, shared: &mut Shared) {
    let published = advisory.published.strftime("%-d %B %Y");
    description(ui, format!("{published} · {}", advisory.publisher));
    ui.label(advisory.summary);
    section_gap(ui);
    for affected in advisory.affected {
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            // Nothing here is as high as a button.
            ui.spacing_mut().interact_size.y = 0.0;
            ui.horizontal_wrapped(|ui| {
                badge(ui, affected.urgency.tone(), affected.urgency.label());
                item_title(ui, affected.name);
            });
            description(ui, affected.details);
        });
    }
    sentences(ui, "What they recommend", advisory.advice);
    sentences(ui, "What this means for your keys", advisory.for_your_keys);
    section_gap(ui);
    ui.horizontal_wrapped(|ui| {
        if ui.button("Check my keys").clicked() {
            shared.requested = Some(Page::Health);
        }
        ui.hyperlink_to("Read the original", advisory.source);
    });
}

/// A part of a card with one line for each sentence.
fn sentences(ui: &mut Ui, title: &str, lines: &[&str]) {
    section_gap(ui);
    item_title(ui, title);
    for line in lines {
        ui.label(*line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::testing::open;
    use egui_kittest::kittest::Queryable as _;
    use km_platform::paths::Paths;

    #[test]
    fn entry_has_its_date_and_leads_to_key_health() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::Advisories, Paths::below(dir.path()));
        harness.run_steps(2);
        harness.get_by_label_contains("30 December 2026 · ODNI");
        assert_eq!(harness.query_all_by_label("Replace now").count(), 4);
        assert_eq!(harness.query_all_by_label("Replace soon").count(), 2);
        let mut buttons = harness.query_all_by_label("Check my keys");
        buttons.next().unwrap().click();
        drop(buttons);
        harness.run_steps(2);
        assert_eq!(harness.state().shared.requested, Some(Page::Health));
    }
}
