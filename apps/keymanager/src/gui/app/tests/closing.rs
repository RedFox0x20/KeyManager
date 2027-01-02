//! What the window asks before it closes.

use super::*;
use egui::{ViewportCommand, ViewportEvent};
use std::sync::mpsc::channel;

/// Presses the button of the window that closes it. Returns whether it closes.
fn close(harness: &mut Harness<'static, App>) -> bool {
    let viewports = &mut harness.input_mut().viewports;
    let window = viewports.entry(egui::ViewportId::ROOT).or_default();
    window.events.push(ViewportEvent::Close);
    harness.step();
    let viewports = &harness.input_mut().viewports;
    assert!(viewports.values().all(|window| window.events.is_empty()));
    !commands(harness).contains(&ViewportCommand::CancelClose)
}

fn commands(harness: &Harness<'static, App>) -> Vec<ViewportCommand> {
    let output = harness.output().viewport_output.values();
    output.flat_map(|window| window.commands.clone()).collect()
}

fn asks(harness: &Harness<'static, App>) -> bool {
    harness.query_by_label("Close the window?").is_some()
}

#[test]
fn window_closes_at_once_if_nothing_is_lost() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    assert!(close(&mut harness));
    assert!(!asks(&harness));
}

#[test]
fn secrets_of_a_new_backup_keep_the_window_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    harness.state_mut().content.show_new_secrets("secret");
    // Also when the user tries again.
    for _ in 0..2 {
        assert!(!close(&mut harness));
        harness.run_steps(2);
        assert!(asks(&harness));
    }
    harness.get_by_label("Back").click();
    harness.run_steps(3);
    assert!(!asks(&harness));
    assert_eq!(harness.state().page, Page::Backup);

    assert!(!close(&mut harness));
    harness.run_steps(2);
    harness.get_by_label("Close anyway").click();
    harness.run_steps(2);
    assert_eq!(harness.state().closing, Closing::Agreed);
    assert!(close(&mut harness));
}

#[test]
fn question_about_running_work_goes_away_with_the_work() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    let (sender, answer) = channel();
    let ctx = harness.ctx.clone();
    let mut work = worker::Task::action(&ctx, move || answer.recv().is_ok());
    assert!(!close(&mut harness));
    harness.run_steps(2);
    assert!(asks(&harness));
    sender.send(()).unwrap();
    for _ in 0..1000 {
        work.poll();
        if matches!(work, worker::Task::Done(true)) && !worker::is_acting(&ctx) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    harness.run_steps(3);
    assert!(!asks(&harness));
    assert!(close(&mut harness));
}

#[test]
fn reading_does_not_keep_the_window_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    let (sender, answer) = channel::<()>();
    let ctx = harness.ctx.clone();
    let _reading = worker::Task::spawn(&ctx, move || answer.recv().is_ok());
    assert!(close(&mut harness));
    drop(sender);
}

#[test]
fn unsaved_configuration_keeps_the_window_open() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _) = edit_config(&dir);
    open(&mut harness, Page::Hosts);
    assert!(!close(&mut harness));
    harness.run_steps(2);
    assert!(harness.query_by_label("Close without saving?").is_some());
    harness.get_by_label("Back to the editor").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page, Page::SshConfig);
}
