//! What screen readers hear.

use egui::accesskit::{Live, Node, Role};
use egui::{Context, Response};

/// Lets screen readers say a text when it appears, wherever the focus is. An urgent one
/// interrupts what they are saying.
///
/// ```ignore
/// announce(&ui.label("Saved."), false);
/// ```
pub fn announce(text: &Response, is_urgent: bool) {
    let live = if is_urgent {
        Live::Assertive
    } else {
        Live::Polite
    };
    text.ctx
        .accesskit_node_builder(text.id, |node| node.set_live(live));
}

/// The icon font uses characters without a meaning of their own.
const fn is_icon(character: char) -> bool {
    matches!(character, '\u{e000}'..='\u{f8ff}')
}

/// A text without its icons and the spaces around them.
fn without_icons(text: &str) -> String {
    let parts = text.split(is_icon).map(|part| part.trim_matches(' '));
    let parts: Vec<_> = parts.filter(|part| !part.is_empty()).collect();
    parts.join(" ")
}

fn has_icon(text: Option<&str>) -> bool {
    text.is_some_and(|text| text.contains(is_icon))
}

/// Whether the text belongs to the program, and not to the user.
fn is_ours(node: &Node) -> bool {
    !matches!(
        node.role(),
        Role::TextInput | Role::MultilineTextInput | Role::PasswordInput | Role::TextRun
    )
}

/// Takes the icons out of the names of everything that was drawn. A label that is only an
/// icon is hidden. Called at the end of a frame, so that nobody has to think of it when
/// writing a label.
pub fn hide_icons(ctx: &Context) {
    let with_icons: Vec<_> = ctx.viewport(|viewport| {
        let nodes = viewport.this_pass.accesskit_state.iter();
        nodes
            .flat_map(|state| &state.nodes)
            .filter(|(_, node)| is_ours(node) && (has_icon(node.label()) || has_icon(node.value())))
            .map(|(id, _)| *id)
            .collect()
    });
    for id in with_icons {
        ctx.accesskit_node_builder(id, |node| {
            if let Some(name) = node.label().map(without_icons) {
                node.set_label(name);
            }
            if let Some(text) = node.value().map(without_icons) {
                if text.is_empty() && node.label().is_none() {
                    node.set_hidden();
                }
                node.set_value(text);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use egui_phosphor::regular as icon;

    #[test]
    fn names_are_read_without_icons() {
        let mut typed = format!("my {} text", icon::KEY);
        let mut harness = Harness::builder()
            .with_context_setup(crate::gui::theme::install_fonts)
            .build_ui(move |ui| {
                _ = ui.button(format!("{}  Delete", icon::TRASH));
                ui.label(icon::WARNING);
                ui.label(format!("old  {}  new", icon::ARROW_RIGHT));
                ui.text_edit_singleline(&mut typed).accessible_name("Text");
                hide_icons(ui.ctx());
            });
        harness.run();
        assert!(harness.query_by_label("Delete").is_some());
        assert!(harness.query_by_label("old new").is_some());
        let icons = harness.query_all_by(|node| {
            !node.is_hidden() && node.value().is_some_and(|text| text == icon::WARNING)
        });
        assert_eq!(icons.count(), 0);
        let field = harness.get_by_role(Role::TextInput);
        let text = field.accesskit_node().value().unwrap_or_default();
        assert!(text.contains(icon::KEY));
    }
}
