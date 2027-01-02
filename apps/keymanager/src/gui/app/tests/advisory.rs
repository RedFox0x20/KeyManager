//! The badge that leads from an algorithm to its advisory.

use super::*;
use egui::accesskit::Role;

fn click_badge(harness: &mut Harness<'static, App>) {
    let mut badges = harness.query_all_by_role_and_label(Role::Button, "Advisory");
    badges.next().unwrap().click();
    drop(badges);
    harness.run_steps(3);
}

fn has_badge(harness: &Harness<'static, App>) -> bool {
    let mut badges = harness.query_all_by_role_and_label(Role::Button, "Advisory");
    badges.next().is_some()
}

/// Opens the form for a new SSH key, with a name.
fn new_key(harness: &mut Harness<'static, App>, algorithm: SshAlgorithm) {
    let defaults = &mut harness.state_mut().content.shared.settings.defaults;
    defaults.ssh = Some(algorithm);
    open(harness, Page::SshKeys);
    press_key(harness, egui::Modifiers::COMMAND, Key::N);
    wait_for(harness, |h| h.query_by_label("Create key").is_some());
    type_into(harness, "Comment", "mine");
}

#[test]
fn form_closes_for_an_advisory_only_after_a_question() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    new_key(&mut harness, SshAlgorithm::Ed25519);
    click_badge(&mut harness);
    harness.get_by_label("Leave this form?");
    harness.get_by_label("Stay").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page, Page::SshKeys);
    assert!(harness.query_by_label("Leave this form?").is_none());
    assert_eq!(harness.get_by_label("Comment").value().unwrap(), "mine");

    click_badge(&mut harness);
    harness.get_by_label("Read the advisory").click();
    harness.run_steps(4);
    assert_eq!(harness.state().page, Page::Advisories);
    open(&mut harness, Page::SshKeys);
    harness.run_steps(3);
    assert!(harness.query_by_label("Create key").is_none());
    // Later forms stay open.
    press_key(&mut harness, egui::Modifiers::COMMAND, Key::N);
    wait_for(&mut harness, |h| h.query_by_label("Create key").is_some());
}

#[test]
fn escape_answers_the_question_and_keeps_the_form() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    new_key(&mut harness, SshAlgorithm::Ed25519);
    click_badge(&mut harness);
    press_key(&mut harness, egui::Modifiers::NONE, Key::Escape);
    harness.run_steps(3);
    assert!(harness.query_by_label("Leave this form?").is_none());
    assert_eq!(harness.get_by_label("Comment").value().unwrap(), "mine");
}

#[test]
fn hybrid_algorithm_has_no_advisory() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    new_key(&mut harness, SshAlgorithm::MlDsa44Ed25519);
    assert!(!has_badge(&harness));
}

#[test]
fn algorithms_lead_to_their_advisory_without_a_question() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    for page in [Page::Algorithms, Page::Settings] {
        let defaults = &mut harness.state_mut().content.shared.settings.defaults;
        defaults.ssh = Some(SshAlgorithm::Ed25519);
        open(&mut harness, page);
        click_badge(&mut harness);
        assert_eq!(harness.state().page, Page::Advisories, "{page:?}");
    }
}

#[test]
fn order_of_a_certificate_is_cancelled_for_an_advisory() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    open(&mut harness, Page::Certificates);
    wait_for(&mut harness, |h| {
        h.query_by_role_and_label(Role::Button, "Order").is_some()
    });
    press(&mut harness, "Order");
    wait_for(&mut harness, |h| {
        h.query_by_label("Name in this list").is_some()
    });
    click_badge(&mut harness);
    harness.get_by_label("Read the advisory").click();
    harness.run_steps(4);
    assert_eq!(harness.state().page, Page::Advisories);
    open(&mut harness, Page::Certificates);
    harness.run_steps(3);
    assert!(harness.query_by_label("Name in this list").is_none());
}
