//! Runs the real program the way a script would.
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
use serde_json::Value;

/// The program without a display or terminal, with its files in `home`.
fn keymanager(home: &tempfile::TempDir) -> Command {
    let mut command = Command::cargo_bin("keymanager").unwrap();
    command
        .env("KEYMANAGER_HOME", home.path())
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET");
    command
}

fn json(home: &tempfile::TempDir, arguments: &[&str]) -> Value {
    let output = keymanager(home)
        .arg("--json")
        .args(arguments)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn json_output_states_its_format_version() {
    let home = tempfile::tempdir().unwrap();
    assert_eq!(json(&home, &["algorithms"])["version"], 1);
}

#[test]
fn every_default_algorithm_is_quantum_safe() {
    let home = tempfile::tempdir().unwrap();
    let document = json(&home, &["algorithms"]);
    let rows = document["data"].as_array().unwrap();
    let defaults: Vec<_> = rows.iter().filter(|row| row["default"] == true).collect();
    assert_eq!(defaults.len(), 3);
    assert!(
        defaults.iter().all(|row| row["strength"] != "classical"),
        "{defaults:?}"
    );
}

#[test]
fn health_lists_openssh() {
    let home = tempfile::tempdir().unwrap();
    assert_eq!(json(&home, &["health"])["data"][0]["name"], "OpenSSH");
}

#[test]
fn unknown_command_ends_with_the_usage_exit_code() {
    let home = tempfile::tempdir().unwrap();
    keymanager(&home).arg("nonsense").assert().code(2);
}

#[test]
fn invalid_settings_are_reported_on_standard_error() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir(home.path().join("config")).unwrap();
    std::fs::write(home.path().join("config/settings.toml"), "defaults = 3").unwrap();
    let output = keymanager(&home).arg("algorithms").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert!(String::from_utf8_lossy(&output.stderr).contains("settings.toml"));
}

#[cfg(all(target_os = "linux", feature = "gui"))]
#[test]
fn gui_without_a_display_fails_with_an_explanation() {
    let home = tempfile::tempdir().unwrap();
    let output = keymanager(&home).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("no graphical display"));
}

#[test]
fn completions_are_available_for_bash() {
    let home = tempfile::tempdir().unwrap();
    let output = keymanager(&home)
        .args(["completions", "bash"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).contains("keymanager"));
}

#[test]
fn manual_pages_cover_every_command() {
    let dir = tempfile::tempdir().unwrap();
    let mut command = Command::cargo_bin("keymanager").unwrap();
    let command = command.args(["man", "--dir"]).arg(dir.path());
    command.assert().success();
    for name in ["keymanager", "keymanager-ssh-generate", "keymanager-sign"] {
        let page = std::fs::read_to_string(dir.path().join(format!("{name}.1"))).unwrap();
        assert!(page.contains(".SH NAME"), "{name}");
    }
    assert!(!dir.path().join("keymanager-man.1").exists());
}

#[test]
fn manual_pages_need_an_existing_directory() {
    let mut command = Command::cargo_bin("keymanager").unwrap();
    command
        .args(["man", "--dir", "/nonexistent/dir"])
        .assert()
        .code(1);
}
