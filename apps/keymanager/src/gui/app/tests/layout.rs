//! Draws all pages in windows of several sizes, and looks for cards that cover each other
//! or do not fit.

use super::walk::{fill, settle};
use super::*;
use crate::gui::widgets::{card_problems, drawn_cards};
use egui::Rect;
use km_core::settings::ListView;

/// The controls that need more space than there is.
fn too_wide(harness: &Harness<'static, App>) -> Vec<String> {
    let cards = drawn_cards(&harness.ctx);
    let nodes = harness.root().children_recursive();
    let found = nodes.filter_map(|node| {
        let access = node.accesskit_node();
        access.raw_bounds()?;
        let area = node.rect();
        // The smallest card around its start.
        let card = cards.iter().filter(|card| card.contains(area.min));
        let right = card.map(Rect::right).fold(f32::INFINITY, f32::min);
        let name = access.label().or_else(|| access.value())?;
        let is_leaf = node.children().next().is_none();
        (is_leaf && area.right() > right.min(harness.ctx.content_rect().right()) + 0.5)
            .then(|| format!("{:?} {name:.40?} {area:?}", access.role()))
    });
    found.collect()
}

#[test]
fn cards_of_all_pages_have_their_own_space() {
    let dir = tempfile::tempdir().unwrap();
    fill(&dir);
    let mut found = Vec::new();
    let mut harness = harness(&dir);
    for text in [14.0, 20.0] {
        harness
            .state_mut()
            .content
            .shared
            .settings
            .appearance
            .font_size = text;
        // Below the smallest window that we ask for, but some desktops do not care.
        let narrowest = if text > 14.0 { 640.0 } else { 480.0 };
        for width in [narrowest, 700.0, 820.0, 1180.0, 1594.0, 1900.0] {
            harness.set_size(egui::vec2(width, 1400.0));
            for &page in Page::ALL {
                let views: &[ListView] = if page.scrolls_itself() {
                    &[ListView::List, ListView::Grid]
                } else {
                    &[ListView::List]
                };
                for &view in views {
                    harness.state_mut().content.shared.settings.lists.view = view;
                    open(&mut harness, page);
                    settle(&mut harness);
                    let mut wrong = card_problems(&harness.ctx, width);
                    if !wrong.is_empty() {
                        wrong.truncate(1);
                        wrong.extend(too_wide(&harness));
                    }
                    for problem in wrong {
                        found.push(format!(
                            "{page:?}, {view:?}, {width}, text {text}: {problem}"
                        ));
                    }
                }
            }
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}
