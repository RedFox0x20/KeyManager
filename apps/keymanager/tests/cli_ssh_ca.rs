//! Issues, inspects and withdraws SSH certificates from scripts.
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
use km_testkit::isolated;
use std::path::PathBuf;
use std::process::Output;

struct Home(tempfile::TempDir);

impl Home {
    /// A home with a key `id` and an authority `work` that has a passphrase.
    fn new() -> Self {
        let home = Self(tempfile::tempdir().unwrap());
        std::fs::write(home.file("pass"), "correct horse\n").unwrap();
        std::fs::write(home.file("wrong"), "wrong\n").unwrap();
        home.ok("ssh generate id --no-passphrase");
        home.ok("ssh-ca generate work --passphrase-file PASS");
        home
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    /// `PASS` stands for the file with the passphrase, `HOME` for our folder.
    fn command(&self, arguments: &str) -> Command {
        let dir = self.0.path().display().to_string();
        let mut command =
            Command::from_std(isolated(env!("CARGO_BIN_EXE_keymanager"), self.0.path()));
        command.args(arguments.split_whitespace().map(|word| {
            word.replace("PASS", &format!("{dir}/pass"))
                .replace("HOME", &dir)
        }));
        command
    }

    fn run(&self, arguments: &str) -> Output {
        self.command(arguments).output().unwrap()
    }

    fn ok(&self, arguments: &str) -> String {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn code(&self, arguments: &str) -> i32 {
        self.run(arguments).status.code().unwrap()
    }
}

const ISSUE: &str = "ssh-ca user work --key id --principal alice --passphrase-file PASS";

#[test]
fn certificate_is_saved_next_to_the_key_and_can_be_withdrawn() {
    if !km_testkit::have_tools(&["ssh-keygen"]) {
        return;
    }
    let home = Home::new();
    home.ok(ISSUE);
    let text = home.ok("ssh-ca inspect HOME/ssh/id-cert.pub");
    assert!(text.contains("alice") && text.contains("work"), "{text}");
    assert_eq!(home.ok("ssh-ca issued work").lines().count(), 1);

    // Another certificate must not replace the first one by accident.
    assert_eq!(home.code(ISSUE), 1);
    home.ok(&format!("{ISSUE} --force"));

    let shown = home.ok("ssh-ca inspect HOME/ssh/id-cert.pub --json");
    let shown: serde_json::Value = serde_json::from_str(&shown).unwrap();
    let serial = shown["data"]["serial"].to_string();
    assert_eq!(home.code(&format!("ssh-ca revoke work {serial}")), 1);
    home.ok(&format!("ssh-ca revoke work {serial} --yes"));
    assert_eq!(home.code("ssh-ca inspect HOME/ssh/id-cert.pub"), 3);
    assert!(home.ok("ssh-ca issued work").contains("revoked"));
    assert_eq!(home.code("ssh-ca revoke work 99 --yes"), 1);
    let list = home.ok("ssh-ca revocation-list work");
    assert!(std::path::Path::new(list.trim()).is_file(), "{list}");
}

/// Whether OpenSSH finds the certificate in the list for the servers. Reads the
/// file as it is, like a server does.
fn is_listed(home: &Home) -> bool {
    let output = std::process::Command::new("ssh-keygen")
        .args(["-Q", "-f"])
        .arg(home.file("data/ssh-ca/work/revoked.krl"))
        .arg(home.file("ssh/id-cert.pub"))
        .output()
        .unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .contains("REVOKED")
}

#[test]
fn restored_backup_does_not_allow_revoked_certificates_again() {
    if !km_testkit::have_tools(&["ssh-keygen"]) {
        return;
    }
    let home = Home::new();
    home.ok(ISSUE);
    home.ok("ssh-ca revocation-list work");
    home.ok("backup create -o HOME/b.pgp --passphrase-file PASS");
    home.ok("ssh-ca revoke work --certificate HOME/ssh/id-cert.pub --yes");
    assert!(is_listed(&home));
    home.ok(
        "backup restore HOME/b.pgp --passphrase-file PASS --in-place --item data/ssh-ca --force",
    );
    assert!(is_listed(&home));
    assert_eq!(home.code("ssh-ca inspect HOME/ssh/id-cert.pub"), 3);
}

#[test]
fn certificates_from_another_computer_can_be_revoked() {
    if !km_testkit::have_tools(&["ssh-keygen"]) {
        return;
    }
    for what in ["--certificate HOME/ssh/id-cert.pub", "--key id"] {
        let home = Home::new();
        home.ok(ISSUE);
        // As if only the other computer had the record.
        std::fs::remove_dir_all(home.file("data/ssh-ca/work/issued")).unwrap();
        assert_eq!(home.code("ssh-ca inspect HOME/ssh/id-cert.pub"), 0);
        home.ok(&format!("ssh-ca revoke work {what} --yes"));
        assert!(is_listed(&home), "{what}");
        assert_eq!(home.code("ssh-ca inspect HOME/ssh/id-cert.pub"), 3);
    }
    let home = Home::new();
    assert_eq!(home.code("ssh-ca revoke work --yes"), 2);
    assert_eq!(home.code("ssh-ca revoke work 1 --key id --yes"), 2);
}

#[test]
fn wrong_or_missing_passphrase_issues_nothing() {
    let home = Home::new();
    let command = "ssh-ca user work --key id --principal alice";
    assert_eq!(home.code(command), 5);
    let wrong = format!("{command} --passphrase-file HOME/wrong");
    assert_eq!(home.code(&wrong), 5);
    assert!(!home.file("ssh/id-cert.pub").exists());
}

#[test]
fn accounts_and_a_sensible_lifetime_are_required() {
    let home = Home::new();
    assert_eq!(home.code("ssh-ca user work --key id"), 2);
    assert_eq!(home.code(&format!("{ISSUE} --expires soon")), 2);
    assert_eq!(home.code(&format!("{ISSUE} --expires 0h")), 2);
}

#[test]
fn certificates_of_others_and_changed_ones_are_told_apart() {
    let home = Home::new();
    let certificate = home.ok(&format!("{ISSUE} -o -"));
    let other = Home::new();
    let inspect = |home: &Home, text: String| {
        let mut command = home.command("ssh-ca inspect - --require-trusted");
        let output = command.write_stdin(text).output().unwrap();
        output.status.code().unwrap()
    };
    assert_eq!(inspect(&home, certificate.clone()), 0);
    assert_eq!(inspect(&other, certificate.clone()), 4);
    let mut lenient = other.command("ssh-ca inspect -");
    lenient.write_stdin(certificate.clone()).assert().code(0);
    assert_eq!(inspect(&home, "nonsense".to_owned()), 1);

    // `alice` in base64, at any of the three positions.
    let mut changed = certificate.clone();
    for (old, new) in [
        ("YWxpY2", "Ym9iYm"),
        ("FsaWNl", "FsaWNm"),
        ("hbGljZ", "hbGljb"),
    ] {
        changed = changed.replace(old, new);
    }
    assert_ne!(changed, certificate);
    assert_eq!(inspect(&home, changed), 3);
}

#[test]
fn setup_names_the_files_that_servers_and_users_need() {
    if !km_testkit::have_tools(&["ssh-keygen"]) {
        return;
    }
    let home = Home::new();
    let text = home.ok("ssh-ca setup work --hosts *.example.org");
    for part in [
        "TrustedUserCAKeys",
        "RevokedKeys",
        "HostCertificate",
        "@cert-authority *.example.org",
    ] {
        assert!(text.contains(part), "{text}");
    }
}

#[test]
fn passphrase_of_an_authority_can_be_changed() {
    let home = Home::new();
    home.ok("ssh-ca passwd work --passphrase-file PASS --new-passphrase-file HOME/wrong");
    assert_eq!(home.code(ISSUE), 5);
    home.ok(&ISSUE.replace("PASS", "HOME/wrong"));
}

#[test]
fn revocation_is_noted_even_if_the_list_cannot_be_made() {
    let home = Home::new();
    home.ok(ISSUE);
    let output = home
        .command("ssh-ca revoke work --certificate HOME/ssh/id-cert.pub --yes")
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("it is revoked, but"), "{messages}");
    assert!(home.ok("ssh-ca issued work").contains("revoked"));
    let log = home.ok("log show");
    assert!(log.contains("Revoked an SSH certificate"), "{log}");
}

#[test]
fn damaged_certificate_is_named_and_the_others_are_listed() {
    let home = Home::new();
    home.ok(ISSUE);
    std::fs::write(home.file("data/ssh-ca/work/issued/00000007.pub"), "x").unwrap();
    let output = home.run("ssh-ca issued work");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stdout).unwrap().contains("alice"));
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("00000007.pub"), "{messages}");
}

#[test]
fn certificate_is_deleted_with_its_key() {
    let home = Home::new();
    home.ok(ISSUE);
    let output = home.run("ssh delete id");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("and its certificate"), "{messages}");
    home.ok("ssh delete id --yes");
    assert!(!home.file("ssh/id-cert.pub").exists());
}

#[test]
fn certificates_end_after_a_time_or_on_a_day() {
    let home = Home::new();
    let ends = |when: &str| {
        let text = home.ok(&format!("--json {ISSUE} --force --expires {when}"));
        let row: serde_json::Value = serde_json::from_str(&text).unwrap();
        let time = |name: &str| row["data"][name].as_u64().unwrap();
        (time("starts"), time("expires"))
    };
    // It starts a few minutes early, for clocks that are late.
    for (when, hours) in [("8h", 8), ("2d", 48), ("1w", 168)] {
        let (start, end) = ends(when);
        assert_eq!((end - start) / 3600, hours, "{when}");
    }
    // The whole day counts. No time zone is off by less than a quarter of an hour.
    if ends("1d").1 < 1_890_000_000 {
        assert_eq!(ends("2030-01-31").1 % (15 * 60), 0);
    }
    assert_eq!(
        home.code(&format!("{ISSUE} --force --expires 2001-01-01")),
        2
    );
    assert_eq!(home.code(&format!("{ISSUE} --force --expires 90y")), 2);
}
