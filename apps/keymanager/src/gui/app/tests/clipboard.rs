//! Copying and pasting, as far as it can be tested without the clipboard of the user.

use super::*;
use egui::OutputCommand;

/// Without this feature, the toolkit has a clipboard of its own, which no other program sees.
#[test]
fn window_uses_the_clipboard_of_the_desktop() {
    let manifest = include_str!("../../../../../../Cargo.toml");
    let toolkit = manifest.lines().find(|line| line.starts_with("eframe = "));
    assert!(toolkit.unwrap().contains("\"clipboard\""));
}

fn fields(password: &mut crate::gui::widgets::SecretInput, name: &mut String, ui: &mut Ui) {
    password.show(ui, "Password");
    crate::gui::widgets::text_field(ui, "Name", name, "");
    ui.label("A fingerprint");
}

fn value(harness: &Harness<'_>, label: &str) -> String {
    let node = harness.get_by_label(label).accesskit_node();
    node.value().unwrap_or_default()
}

fn copied(harness: &Harness<'_>) -> Vec<String> {
    let commands = &harness.output().platform_output.commands;
    let texts = commands.iter().filter_map(|command| match command {
        OutputCommand::CopyText(text) => Some(text.clone()),
        _ => None,
    });
    texts.collect()
}

#[test]
fn every_field_takes_text_but_only_passwords_keep_it() {
    let mut password = crate::gui::widgets::SecretInput::default();
    let mut name = String::new();
    let mut harness = Harness::new_ui(|ui| fields(&mut password, &mut name, ui));
    for label in ["Password", "Name"] {
        harness.get_by_label(label).focus();
        harness.run_steps(2);
        harness.event(Event::Paste("from elsewhere".to_owned()));
        harness.run_steps(2);
        assert_eq!(value(&harness, label).chars().count(), 14, "{label}");
        for event in [Event::Copy, Event::Cut] {
            harness.key_press_modifiers(egui::Modifiers::COMMAND, Key::A);
            harness.step();
            harness.event(event);
            harness.step();
            let expected: &[&str] = if label == "Name" {
                &["from elsewhere"]
            } else {
                &[]
            };
            assert_eq!(copied(&harness), expected, "{label}");
            assert!(crate::gui::clipboard::take_copied(&harness.ctx).is_none());
        }
    }
}
