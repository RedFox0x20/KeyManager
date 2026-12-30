//! Moving and hiding sections, with the pointer and the keyboard.

use super::*;
use crate::gui::pages::Group;
use egui::{Modifiers, PointerButton, Pos2, Role};
use egui_kittest::kittest::NodeT;

fn stored(dir: &tempfile::TempDir) -> Sidebar {
    Settings::load(&Paths::below(dir.path())).unwrap().sidebar
}

fn area(harness: &Harness<'static, App>, page: Page) -> egui::Rect {
    let label = section_label(page);
    harness.get_by_role_and_label(Role::Button, &label).rect()
}

fn is_shown(harness: &Harness<'static, App>, page: Page) -> bool {
    harness.query_by_label(&section_label(page)).is_some()
}

fn drag(harness: &mut Harness<'static, App>, page: Page, to: Pos2) {
    harness.drag_at(area(harness, page).center());
    harness.run_steps(2);
    harness.hover_at(to);
    harness.run_steps(2);
}

fn drag_and_drop(harness: &mut Harness<'static, App>, page: Page, to: Pos2) {
    drag(harness, page, to);
    harness.drop_at(to);
    harness.run_steps(3);
}

fn open_menu(harness: &mut Harness<'static, App>, page: Page) {
    let label = section_label(page);
    let entry = harness.get_by_role_and_label(Role::Button, &label);
    entry.click_button(PointerButton::Secondary);
    harness.run_steps(4);
}

fn choose(harness: &mut Harness<'static, App>, page: Page, label: &str) {
    open_menu(harness, page);
    press(harness, label);
    harness.run_steps(4);
}

#[test]
fn section_is_dragged_to_a_new_place() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    let target = area(&harness, Page::SshConfig).center_bottom();
    drag_and_drop(&mut harness, Page::SshKeys, target);
    let expected = [Page::Hosts, Page::SshConfig, Page::SshKeys];
    assert_eq!(Group::Ssh.pages(&stored(&dir))[..3], expected);
    assert!(area(&harness, Page::SshKeys).top() > area(&harness, Page::SshConfig).top());
    // It was moved, not opened.
    assert_eq!(harness.state().page, Page::Dashboard);
    let target = area(&harness, Page::Hosts).center_top();
    drag_and_drop(&mut harness, Page::SshKeys, target);
    assert_eq!(Group::Ssh.pages(&stored(&dir))[0], Page::SshKeys);
}

#[test]
fn dragged_section_stays_in_its_group() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    let target = area(&harness, Page::Backup).center();
    drag_and_drop(&mut harness, Page::SshKeys, target);
    let sidebar = stored(&dir);
    assert_eq!(Group::Ssh.pages(&sidebar).last(), Some(&Page::SshKeys));
    let usual = Sidebar::default();
    for &group in Group::ALL.iter().filter(|group| **group != Group::Ssh) {
        assert_eq!(group.pages(&sidebar), group.pages(&usual));
    }
}

#[test]
fn escape_ends_dragging_without_a_change() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    let target = area(&harness, Page::Agent).center();
    drag(&mut harness, Page::SshKeys, target);
    press_key(&mut harness, Modifiers::NONE, Key::Escape);
    harness.drop_at(target);
    harness.run_steps(3);
    assert_eq!(stored(&dir), Sidebar::default());
}

#[test]
fn menu_moves_a_section_and_restores_the_usual_order() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    choose(&mut harness, Page::Hosts, "Move up");
    assert_eq!(Group::Ssh.pages(&stored(&dir))[0], Page::Hosts);
    choose(&mut harness, Page::Hosts, "Move down");
    choose(&mut harness, Page::Hosts, "Move down");
    let expected = [Page::SshKeys, Page::SshConfig, Page::Hosts];
    assert_eq!(Group::Ssh.pages(&stored(&dir))[..3], expected);
    choose(&mut harness, Page::Hosts, "Restore usual sidebar");
    assert_eq!(stored(&dir), Sidebar::default());
    assert_eq!(harness.state().page, Page::Dashboard);
}

#[test]
fn section_at_the_end_of_its_group_cannot_move_further() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    open_menu(&mut harness, Page::SshKeys);
    let is_disabled = |label: &str| {
        let entry = harness.get_by_role_and_label(Role::Button, label);
        entry.accesskit_node().is_disabled()
    };
    assert!(is_disabled("Move up"));
    assert!(!is_disabled("Move down"));
}

#[test]
fn hidden_section_opens_and_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    choose(&mut harness, Page::Hosts, "Hide");
    assert!(!is_shown(&harness, Page::Hosts));
    assert!(stored(&dir).hidden.contains(Page::Hosts.id()));
    harness.get_by_label("Hidden (1)").click();
    harness.run_steps(30);
    click_at(&mut harness, &section_label(Page::Hosts));
    assert_eq!(harness.state().page, Page::Hosts);
    choose(&mut harness, Page::Hosts, "Show");
    assert_eq!(stored(&dir), Sidebar::default());
    assert!(harness.query_by_label_contains("Hidden (").is_none());
    assert!(area(&harness, Page::Hosts).top() < area(&harness, Page::Agent).top());
}

#[test]
fn settings_cannot_be_hidden() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::below(dir.path());
    let mut settings = Settings::default();
    settings.sidebar.hidden.insert(Page::Settings.id().into());
    let mut harness = window(App::new(paths, settings, None, None));
    assert!(is_shown(&harness, Page::Settings));
    assert!(harness.query_by_label_contains("Hidden (").is_none());
    open_menu(&mut harness, Page::Settings);
    let hide = harness.get_by_role_and_label(Role::Button, "Hide");
    assert!(hide.accesskit_node().is_disabled());
}

#[test]
fn menu_works_with_the_keyboard_alone() {
    for (modifiers, key) in [(Modifiers::SHIFT, Key::F10), (Modifiers::NONE, Key::Menu)] {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        let focused = |harness: &Harness<'static, App>, label: &str| {
            let entry = harness.get_by_role_and_label(Role::Button, label);
            entry.is_focused()
        };
        let hosts = section_label(Page::Hosts);
        harness.get_by_label(&hosts).focus();
        harness.run_steps(2);
        press_key(&mut harness, modifiers, key);
        assert!(focused(&harness, "Move up"));
        press_key(&mut harness, Modifiers::NONE, Key::Escape);
        assert!(harness.query_by_label("Move up").is_none());
        assert!(focused(&harness, &hosts));
        // The focus follows the section.
        press_key(&mut harness, modifiers, key);
        press_key(&mut harness, Modifiers::NONE, Key::Enter);
        assert_eq!(Group::Ssh.pages(&stored(&dir))[0], Page::Hosts);
        assert!(focused(&harness, &hosts));
        // Moving up is not possible any more, so the next entry is the first.
        press_key(&mut harness, modifiers, key);
        assert!(focused(&harness, "Move down"));
        press_key(&mut harness, Modifiers::NONE, Key::ArrowDown);
        press_key(&mut harness, Modifiers::NONE, Key::Enter);
        assert!(stored(&dir).hidden.contains(Page::Hosts.id()));
        assert!(focused(&harness, &section_label(Page::SshKeys)));
        assert_eq!(harness.state().page, Page::Dashboard);
    }
}
