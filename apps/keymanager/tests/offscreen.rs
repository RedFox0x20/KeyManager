//! Drawing the interface into a file must work without a display and must not
//! be able to reach the user's desktop, keys or agent.
#![cfg(feature = "offscreen")]
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed step should fail the test")]

use assert_cmd::Command;
use std::path::Path;

/// The program, unable to reach the desktop or the keys of the user.
fn isolated(home: &Path) -> Command {
    let mut command = Command::cargo_bin("keymanager").unwrap();
    for name in [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "WAYLAND_SOCKET",
        "SSH_AUTH_SOCK",
    ] {
        command.env_remove(name);
    }
    command
        .env("KEYMANAGER_HOME", home)
        .env("KEYMANAGER_NO_WINDOW", "1");
    command
}

fn render(home: &Path, steps: &[&str]) -> Command {
    let mut command = isolated(home);
    command.args(["gui", "--size", "400x300", "--render"]);
    command.arg(home.join("window.png"));
    for step in steps {
        command.args(["--step", step]);
    }
    command
}

#[test]
fn window_is_drawn_without_a_display() {
    let home = tempfile::tempdir().unwrap();
    render(home.path(), &["click:Settings"]).assert().success();
    let picture = std::fs::read(home.path().join("window.png")).unwrap();
    assert!(picture.starts_with(b"\x89PNG"));
}

#[test]
fn steps_are_done_without_a_picture() {
    let home = tempfile::tempdir().unwrap();
    let run = |label: &str| {
        let mut command = isolated(home.path());
        command.args(["gui", "--only-steps", "--step", label]);
        command.assert()
    };
    run("click:Settings").success();
    run("click:Nothing").failure();
    assert!(!home.path().join("window.png").exists());
}

#[test]
fn step_scrolls_to_what_is_out_of_sight() {
    let home = tempfile::tempdir().unwrap();
    // The section is far down in the sidebar, and the label only on its page.
    let steps = ["click:Settings", "click:Restore default appearance"];
    render(home.path(), &steps).assert().success();
}

#[test]
fn click_on_something_covered_is_an_error() {
    let home = tempfile::tempdir().unwrap();
    let steps = ["key:Ctrl+K", "click:Settings"];
    let output = render(home.path(), &steps).assert().failure();
    let errors = String::from_utf8_lossy(&output.get_output().stderr).into_owned();
    assert!(errors.contains("covers it"), "{errors}");
}

#[test]
fn unknown_label_is_an_error() {
    let home = tempfile::tempdir().unwrap();
    render(home.path(), &["click:Nothing"]).assert().failure();
}

#[test]
fn drawing_is_refused_when_a_desktop_could_be_reached() {
    let home = tempfile::tempdir().unwrap();
    for (name, value) in [
        ("DISPLAY", ":99999"),
        ("WAYLAND_DISPLAY", "no-such-display"),
        ("SSH_AUTH_SOCK", "/no/such/agent"),
    ] {
        render(home.path(), &[]).env(name, value).assert().failure();
        let mut command = isolated(home.path());
        command.args(["gui", "--only-steps"]).env(name, value);
        command.assert().failure();
        assert!(!home.path().join("window.png").exists(), "{name}");
    }
}

#[test]
fn drawing_is_refused_for_the_users_own_files() {
    let home = tempfile::tempdir().unwrap();
    let mut command = render(home.path(), &[]);
    command.env_remove("KEYMANAGER_HOME").assert().failure();
    assert!(!home.path().join("window.png").exists());
}

#[test]
fn shortcuts_and_dropped_files_can_be_tried() {
    let home = tempfile::tempdir().unwrap();
    let drop = format!("drop:{}", home.path().display());
    let steps = ["key:Ctrl+K", "key:Escape", drop.as_str(), "click:Cancel"];
    render(home.path(), &steps).assert().success();
}

#[test]
fn prompt_is_drawn_in_its_own_size() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join("prompt.png");
    let mut command = isolated(home.path());
    command.args(["agent", "ask", "--render"]).arg(&file);
    command.write_stdin(
        r#"{"Passphrase":{"subject":"OpenPgp","name":"somebody","fingerprint":"AB","purpose":"open-pgp"}}"#,
    );
    command.assert().success();
    let picture = std::fs::read(file).unwrap();
    // The width comes first in the header, after 16 bytes.
    assert_eq!(picture[16..20], 540_u32.to_be_bytes());
}

#[test]
fn person_with_a_different_key_is_changed_only_after_a_confirmation() {
    let home = tempfile::tempdir().unwrap();
    let add = |recipient: &str, more: &[&str]| {
        let mut command = isolated(home.path());
        command.args(["gui", "--size", "1000x800", "--render"]);
        command.arg(home.path().join("window.png"));
        let recipient = format!("type:{recipient}");
        let steps = [
            "click:Contacts",
            "click:Add person",
            "click:Name",
            "type:Ben",
            "click:Recipient for age (optional)",
            &recipient,
            "click:Save person",
        ];
        for step in steps.iter().chain(more) {
            command.args(["--step", step]);
        }
        command.assert().success();
        std::fs::read_to_string(home.path().join("data/contacts.json")).unwrap()
    };
    assert!(add("age1pq1old", &[]).contains("age1pq1old"));
    assert!(!add("age1pq1new", &[]).contains("age1pq1new"));
    let agree = [
        "click:I know why this key is different, and want to add it",
        "click:Add to contacts",
    ];
    let book = add("age1pq1new", &agree);
    assert!(
        book.contains("age1pq1old") && book.contains("age1pq1new"),
        "{book}"
    );
}
