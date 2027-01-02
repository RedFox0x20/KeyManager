//! Runs the real program the way a script would.
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
use km_testkit::isolated;
use serde_json::Value;

/// The program without a display or terminal, with its files in `home`.
fn keymanager(home: &tempfile::TempDir) -> Command {
    Command::from_std(isolated(env!("CARGO_BIN_EXE_keymanager"), home.path()))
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

/// Strength of the default algorithm for each kind of key, in the order of the list.
fn strengths_of_the_defaults(command: &mut Command) -> Vec<String> {
    let output = command.args(["--json", "algorithms"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let rows = document["data"].as_array().unwrap().iter();
    let defaults = rows.filter(|row| row["default"] == true);
    defaults
        .map(|row| row["strength"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn without_other_programs_every_default_algorithm_is_quantum_safe() {
    let home = tempfile::tempdir().unwrap();
    let mut command = keymanager(&home);
    let strengths = strengths_of_the_defaults(command.env("PATH", home.path()));
    assert_eq!(strengths.len(), 3);
    assert!(
        strengths.iter().all(|strength| strength != "classical"),
        "{strengths:?}"
    );
}

/// Defaults depend on the programs that are installed.
#[cfg(unix)]
mod defaults {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    const OLD_SSH: &str = "ssh-ed25519\nssh-rsa";
    const EXPERIMENTAL_SSH: &str = "ssh-ed25519\nssh-mldsa44-ed25519@openssh.com\nssh-rsa";
    const NEW_SSH: &str = "ssh-ed25519\nssh-mldsa44-ed25519";
    const OLD_GPG: &str = "cfg:pubkey:1;16;17;18;19;22";
    const NEW_GPG: &str = "cfg:pubkey:1;18;19;22;27;30;35";

    /// The program with an OpenSSH and a GnuPG that only list these algorithms.
    fn with_programs(home: &tempfile::TempDir, ssh: &str, gpg: &str) -> Command {
        let programs = home.path().join("programs");
        std::fs::create_dir_all(&programs).unwrap();
        for (name, output) in [("ssh", ssh), ("gpg", gpg)] {
            let path = programs.join(name);
            std::fs::write(&path, format!("#!/bin/sh\necho '{output}'\n")).unwrap();
            let executable = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&path, executable).unwrap();
        }
        let mut command = keymanager(home);
        command.env("PATH", programs);
        command
    }

    /// Creates an SSH key, and returns the messages.
    fn new_ssh_key(command: &mut Command) -> String {
        let output = command
            .args(["ssh", "generate", "id_new", "--no-passphrase"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    }

    #[test]
    fn programs_that_are_new_enough_give_post_quantum_keys() {
        let home = tempfile::tempdir().unwrap();
        let strengths = strengths_of_the_defaults(&mut with_programs(&home, NEW_SSH, NEW_GPG));
        assert!(
            !strengths.contains(&"classical".to_owned()),
            "{strengths:?}"
        );
    }

    #[test]
    fn programs_that_are_too_old_give_classical_keys() {
        let home = tempfile::tempdir().unwrap();
        let strengths = strengths_of_the_defaults(&mut with_programs(&home, OLD_SSH, OLD_GPG));
        let classical = strengths.iter().filter(|strength| *strength == "classical");
        assert_eq!(classical.count(), 2, "{strengths:?}");
    }

    #[test]
    fn classical_key_for_an_old_openssh_is_explained() {
        let home = tempfile::tempdir().unwrap();
        let messages = new_ssh_key(&mut with_programs(&home, OLD_SSH, OLD_GPG));
        assert!(
            messages.contains("does not support post-quantum keys yet")
                && messages.contains("--algorithm mldsa44-ed25519"),
            "{messages}"
        );
        let key = std::fs::read_to_string(home.path().join("ssh/id_new.pub")).unwrap();
        assert!(key.starts_with("ssh-ed25519 "), "{key}");
    }

    #[test]
    fn post_quantum_key_names_the_choice_for_older_servers() {
        let home = tempfile::tempdir().unwrap();
        let messages = new_ssh_key(&mut with_programs(&home, NEW_SSH, OLD_GPG));
        assert!(messages.contains("--algorithm ed25519"), "{messages}");
        let key = std::fs::read_to_string(home.path().join("ssh/id_new.pub")).unwrap();
        assert!(key.starts_with("ssh-mldsa44-ed25519"), "{key}");
    }

    #[test]
    fn experiment_with_a_similar_name_is_no_support() {
        let home = tempfile::tempdir().unwrap();
        let programs = &mut with_programs(&home, EXPERIMENTAL_SSH, NEW_GPG);
        new_ssh_key(programs);
        let key = std::fs::read_to_string(home.path().join("ssh/id_new.pub")).unwrap();
        assert!(key.starts_with("ssh-ed25519 "), "{key}");
    }

    #[test]
    fn algorithm_that_other_programs_lack_is_created_with_a_warning() {
        let warns = |ssh: &str, gpg: &str, arguments: &[&str]| {
            let home = tempfile::tempdir().unwrap();
            let mut command = with_programs(&home, ssh, gpg);
            let output = command.args(arguments).output().unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("warning: Your ")
        };
        let ssh = |algorithm| {
            [
                "ssh",
                "generate",
                "id",
                "--no-passphrase",
                "--algorithm",
                algorithm,
            ]
        };
        assert!(warns(EXPERIMENTAL_SSH, NEW_GPG, &ssh("mldsa44-ed25519")));
        assert!(!warns(NEW_SSH, NEW_GPG, &ssh("mldsa44-ed25519")));
        assert!(!warns(OLD_SSH, NEW_GPG, &ssh("ed25519")));
        // Nobody knows whether this one can.
        assert!(!warns("", "", &ssh("mldsa44-ed25519")));

        let pgp = |algorithm| {
            [
                "pgp",
                "generate",
                "Me",
                "--no-passphrase",
                "--algorithm",
                algorithm,
            ]
        };
        assert!(warns(NEW_SSH, OLD_GPG, &pgp("mldsa65-mlkem768")));
        assert!(!warns(NEW_SSH, NEW_GPG, &pgp("mldsa65-mlkem768")));
        // Each kind needs other algorithms.
        assert!(warns(NEW_SSH, NEW_GPG, &pgp("mldsa87-mlkem1024")));
        assert!(!warns(NEW_SSH, OLD_GPG, &pgp("gnupg-compatible")));
    }

    #[test]
    fn algorithm_from_the_settings_needs_no_explanation() {
        let home = tempfile::tempdir().unwrap();
        let config = home.path().join("config");
        std::fs::create_dir(&config).unwrap();
        let settings = "[defaults]\nssh = \"mldsa44-ed25519\"\n";
        std::fs::write(config.join("settings.toml"), settings).unwrap();
        let messages = new_ssh_key(&mut with_programs(&home, OLD_SSH, OLD_GPG));
        assert!(!messages.contains("--algorithm"), "{messages}");
        assert!(
            messages.contains("warning: Your OpenSSH cannot use"),
            "{messages}"
        );
        let key = std::fs::read_to_string(home.path().join("ssh/id_new.pub")).unwrap();
        assert!(key.starts_with("ssh-mldsa44-ed25519"), "{key}");
    }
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

#[cfg(feature = "gui")]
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
    let mut command = keymanager(&dir);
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
    keymanager(&tempfile::tempdir().unwrap())
        .args(["man", "--dir", "/nonexistent/dir"])
        .assert()
        .code(1);
}

#[test]
fn a_closed_standard_error_does_not_stop_a_command() {
    let home = tempfile::tempdir().unwrap();
    let run = |arguments: &[&str]| {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let mut command = isolated(env!("CARGO_BIN_EXE_keymanager"), home.path());
        command.args(arguments).stderr(writer).output().unwrap()
    };
    let arguments = ["ssh", "generate", "id", "--algorithm", "ed25519"];
    let output = run(&[&arguments[..], &["--no-passphrase"]].concat());
    assert_eq!(output.status.code(), Some(0));
    assert!(home.path().join("ssh/id.pub").exists());
    // It says where the backup is, and fails if there is no key.
    let output = run(&["ssh", "delete", "id", "--yes"]);
    assert_eq!(output.status.code(), Some(0));
    let output = run(&["ssh", "delete", "id", "--yes"]);
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn a_missing_passphrase_names_the_option_that_helps() {
    let home = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| std::fs::write(home.path().join(name), text).unwrap();
    write("pw", "secret\n");
    write("empty", "\n");
    let run = |arguments: &str| {
        let output = keymanager(&home).args(arguments.split(' ')).output();
        let output = output.unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let made = run("cert authority generate ca --passphrase-file pw");
    assert_eq!(made.0, Some(0), "{}", made.1);
    let made = run("ssh generate id --no-passphrase");
    assert_eq!(made.0, Some(0), "{}", made.1);
    for (arguments, option) in [
        ("ssh generate two", "use --passphrase-file or"),
        ("ssh passwd id", "use --new-passphrase-file"),
        (
            "cert issue web --issuer ca --for a.example.org --no-passphrase",
            "use --issuer-passphrase-file",
        ),
        ("encrypt pw --password", "use --password-file"),
        (
            "ssh generate two --passphrase-file empty",
            "is empty; use --no-passphrase",
        ),
        (
            "ssh passwd id --new-passphrase-file empty",
            "is empty; use --no-passphrase",
        ),
        // There is no such option.
        ("backup create --passphrase-file empty", "is empty\n"),
    ] {
        let (code, text) = run(arguments);
        assert_eq!(code, Some(5), "{arguments}: {text}");
        assert!(text.contains(option), "{arguments}: {text}");
    }
}

#[test]
fn an_unreachable_server_or_agent_has_an_exit_code_of_its_own() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join("note"), "hello").unwrap();
    for arguments in [
        &["agent", "lock", "--passphrase-file", "/dev/null"][..],
        &["tls", "check", "127.0.0.1:1"],
        &["timestamp", "get", "note", "--server", "http://127.0.0.1:1"],
    ] {
        let output = keymanager(&home).args(arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(6), "{arguments:?}: {output:?}");
    }
}

/// The lines on standard error, with their versions.
fn messages(output: &std::process::Output) -> Vec<Value> {
    let text = std::str::from_utf8(&output.stderr).unwrap();
    text.lines()
        .map(|line| {
            let line: Value = serde_json::from_str(line).unwrap();
            assert_eq!(line["version"], 1);
            line
        })
        .collect()
}

#[test]
fn errors_and_messages_are_json_too() {
    let home = tempfile::tempdir().unwrap();
    let run = |arguments: &[&str]| keymanager(&home).args(arguments).output().unwrap();

    let output = run(&["--json", "ssh", "generate", "id"]);
    assert_eq!(output.status.code(), Some(5));
    let lines = messages(&output);
    let error = &lines.last().unwrap()["error"];
    assert_eq!(error["code"], 5);
    let message = error["message"].as_str().unwrap();
    assert!(message.contains("--passphrase-file"), "{message}");
    assert!(!message.starts_with("error"), "{message}");

    let arguments = ["ssh", "generate", "id", "--no-passphrase", "--json"];
    let old = ["--algorithm", "ed25519"];
    let output = run(&[&arguments[..], &old].concat());
    assert_eq!(output.status.code(), Some(0));
    let output = run(&["ssh", "delete", "id", "--yes", "--json"]);
    let lines = messages(&output);
    assert_eq!(lines[0]["message"], "Deleted id.");

    // Also for arguments that cannot be understood.
    let output = run(&["ssh", "nothing", "--json"]);
    assert_eq!(output.status.code(), Some(2));
    let error = &messages(&output)[0]["error"];
    assert_eq!(error["code"], 2);
    let output = run(&["ssh", "nothing"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.starts_with(b"error: "), "{output:?}");
    assert_eq!(run(&["--help"]).status.code(), Some(0));
}

#[test]
fn settings_are_read_and_changed_one_by_one() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join("config/settings.toml");
    std::fs::create_dir(home.path().join("config")).unwrap();
    let old = "# mine\nlater = 1 # stays\n\n[appearance]\n# large\nfont_size = 18\n";
    std::fs::write(&file, old).unwrap();
    let run = |arguments: &str| {
        let mut command = keymanager(&home);
        let output = command
            .args(["--json", "settings"])
            .args(arguments.split(' '))
            .output();
        let output = output.unwrap();
        let text = String::from_utf8(output.stderr).unwrap();
        let data = serde_json::from_slice::<Value>(&output.stdout);
        (
            output.status.code(),
            data.unwrap_or_default()["data"].take(),
            text,
        )
    };
    let (_, list, _) = run("list");
    let rows = list.as_array().unwrap();
    assert!(
        rows.iter()
            .all(|row| !row["description"].as_str().unwrap().is_empty())
    );
    let own: Vec<_> = rows.iter().filter(|row| row["own"] == true).collect();
    assert_eq!(own.len(), 1);
    assert_eq!(
        (&own[0]["name"], &own[0]["value"]),
        (&"appearance.font_size".into(), &18.0.into())
    );

    let (_, row, _) = run("set appearance.theme dark");
    assert_eq!((&row["value"], &row["own"]), (&"dark".into(), &true.into()));
    let new = std::fs::read_to_string(&file).unwrap();
    assert!(
        new.contains("# mine\nlater = 1 # stays") && new.contains("# large"),
        "{new}"
    );
    assert_eq!(run("get appearance.theme").1["value"], "dark");
    let (_, row, _) = run("unset appearance.theme");
    assert_eq!(
        (&row["value"], &row["own"]),
        (&row["default"], &false.into())
    );

    // Nothing is written for a mistake, and the right words are named.
    let kept = std::fs::read(&file).unwrap();
    for (arguments, hint) in [
        ("set appearance.font 3", "appearance.font_size"),
        ("get nothing", "appearance.font_size"),
        ("set appearance.theme purple", "dark"),
        ("set appearance.font_size large", "font_size"),
    ] {
        let (code, _, text) = run(arguments);
        assert_eq!(code, Some(1), "{arguments}: {text}");
        assert!(text.contains(hint), "{arguments}: {text}");
    }
    assert_eq!(std::fs::read(&file).unwrap(), kept);
    for broken in ["defaults = 3", "[appearance"] {
        std::fs::write(&file, broken).unwrap();
        assert_eq!(run("set appearance.theme dark").0, Some(1), "{broken}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), broken);
    }
}
