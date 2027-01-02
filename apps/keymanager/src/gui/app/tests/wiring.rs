//! Every action must reach its form, with the file that was chosen.

use super::super::super::commands::Intent;
use super::*;

/// The intent, and the title or label that shows that its form is open.
const FORMS: &[(Intent, &str)] = &[
    (Intent::NewSshKey, "Create key"),
    (Intent::ImportSshKey, "Private key file"),
    (Intent::AddHost, "Address"),
    (Intent::TestHost, "Host or user@host"),
    (Intent::IssueSshCertificate, "Create authority"),
    (Intent::InspectSshCertificate, "Inspect certificate"),
    (Intent::NewSshAuthority, "Create authority"),
    (Intent::ReplaceSshKey, "Check again"),
    (Intent::NewHardwareKey, "New SSH key on a security key"),
    (Intent::NewPgpKey, "Create key"),
    (Intent::ImportPgpKey, "Import OpenPGP keys"),
    (Intent::Sign, "Text or file to sign"),
    (Intent::Verify, "Signed text or signature file"),
    (Intent::Encrypt, "Text or file to encrypt"),
    (Intent::Decrypt, "Encrypted text or file"),
    (Intent::NewCertificate, "Create certificate"),
    (Intent::NewAuthority, "Create authority"),
    (Intent::OrderCertificate, "Email address for the account"),
    (Intent::InspectCertificate, "Certificate to inspect"),
    (Intent::ImportCertificate, "Import certificate"),
    (Intent::OpenPkcs12, "PKCS#12 file"),
    (Intent::SmimeCreate, "Text or file to protect"),
    (Intent::SmimeOpen, "Message or signature to open"),
    (Intent::Timestamp, "File to prove"),
    (Intent::CheckServer, "Host name"),
    (Intent::EncryptForAge, "Text, file or folder to encrypt"),
    (Intent::DecryptAge, "Encrypted text or file"),
    (Intent::ImportAgeKey, "Import age key"),
    (Intent::AgeKeys, "Keys for age"),
    (Intent::SignMinisign, "File to sign"),
    (Intent::VerifyMinisign, "Signature file"),
    (Intent::ImportMinisignKey, "Import minisign key"),
    (Intent::SignRelease, "Files to release"),
    (Intent::VerifyRelease, "Release to check"),
    (Intent::CheckKeys, "Check again"),
    (Intent::FindKey, "Find keys"),
    (Intent::AddContact, "Mail address (optional)"),
    (Intent::ImportContactKey, "Key file"),
    (Intent::BackUp, "Backup file"),
    (Intent::Restore, "Backup to open"),
    (Intent::PrintKey, "Print one key"),
    (Intent::TypeInKey, "Type in a key from paper"),
];

fn start(harness: &mut Harness<'static, App>, intent: Intent) {
    harness.state_mut().run(Command::Start(intent));
}

fn shows(harness: &Harness<'static, App>, text: &str) -> bool {
    harness.query_all_by_label_contains(text).next().is_some()
}

#[test]
fn every_action_opens_its_form() {
    assert_eq!(FORMS.len(), Intent::ALL.len());
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    let mut problems = Vec::new();
    for &(intent, form) in FORMS {
        start(&mut harness, intent);
        let is_open = |h: &Harness<'static, App>| h.state().page == intent.page() && shows(h, form);
        // Some forms wait until the keys are read, which takes long on a busy computer.
        for round in 0..3000 {
            harness.run_steps(1);
            if round >= 20 && is_open(&harness) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        if !is_open(&harness) {
            problems.push(format!("{intent:?} does not show {form:?}"));
        }
        assert_eq!(harness.state().content.shared.request, None, "{intent:?}");
        press_key(&mut harness, egui::Modifiers::NONE, Key::Escape);
        if intent == Intent::OrderCertificate {
            // It fills the page and may hold a lot of input, so it stays.
            start(&mut harness, Intent::InspectCertificate);
            wait_for(&mut harness, |h| shows(h, "Finish or cancel the order"));
            press(&mut harness, "Cancel");
            harness.run_steps(3);
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn chosen_file_is_filled_in() {
    let mut problems = Vec::new();
    for (intent, field) in [
        (Intent::ImportSshKey, "Private key file"),
        (Intent::InspectSshCertificate, "Certificate"),
        (Intent::ImportPgpKey, "File"),
        (Intent::Sign, "Text or file to sign"),
        (Intent::Verify, "Signed text or signature file"),
        (Intent::Encrypt, "Text or file to encrypt"),
        (Intent::Decrypt, "Encrypted text or file"),
        (Intent::InspectCertificate, "Certificate to inspect"),
        (Intent::ImportCertificate, "Certificate"),
        (Intent::OpenPkcs12, "PKCS#12 file"),
        (Intent::SmimeCreate, "Text or file to protect"),
        (Intent::SmimeOpen, "Message or signature to open"),
        (Intent::EncryptForAge, "Text, file or folder to encrypt"),
        (Intent::DecryptAge, "Encrypted text or file"),
        (Intent::ImportAgeKey, "File with a public or private key"),
        (Intent::SignMinisign, "File to sign"),
        (Intent::VerifyMinisign, "Signature file"),
        (
            Intent::ImportMinisignKey,
            "File with a public or private key",
        ),
        (Intent::SignRelease, "Files to release"),
        (Intent::VerifyRelease, "Release to check"),
        (Intent::ImportContactKey, "Key file"),
        (Intent::Restore, "Backup to open"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = harness(&dir);
        let file = dir.path().join("chosen.file");
        std::fs::write(&file, "test").unwrap();
        let shared = &mut harness.state_mut().content.shared;
        shared.start(intent, Some(file.clone()));
        // A release is a whole folder.
        let path = if intent == Intent::SignRelease {
            dir.path()
        } else {
            &file
        };
        let path = path.display().to_string();
        let filled = |h: &Harness<'static, App>| {
            h.query_all_by_label(field)
                .any(|node| node.value().as_ref() == Some(&path))
        };
        for _ in 0..100 {
            harness.run_steps(1);
            if filled(&harness) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        if !filled(&harness) {
            problems.push(format!("{intent:?} did not fill in {field:?}"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Drops a file and chooses what to do with it, if the program asks.
fn drop_and_choose(kind: &str, name: &str, contents: &str, intent: Intent, field: &str) {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    let file = dir.path().join(name);
    std::fs::write(&file, contents).unwrap();
    drop_file(&mut harness, &file);
    let question = format!("This is {kind}.");
    wait_for(&mut harness, |h| h.query_by_label(&question).is_some());
    press(&mut harness, intent.title());
    let path = file.display().to_string();
    wait_for(&mut harness, |h| {
        h.query_all_by_label(field)
            .any(|node| node.value().as_ref() == Some(&path))
    });
    assert_eq!(harness.state().page, intent.page());
}

#[test]
fn dropped_files_reach_the_forms_of_the_new_pages() {
    for (kind, name, contents, intent, field) in [
        (
            "a list of revoked certificates",
            "a.crl",
            "-----BEGIN X509 CRL-----\n",
            Intent::InspectCertificate,
            "Certificate to inspect",
        ),
        (
            "a file encrypted with age",
            "a.age",
            "age-encryption.org/v1\n",
            Intent::DecryptAge,
            "Encrypted text or file",
        ),
        (
            "a minisign signature",
            "a.minisig",
            "untrusted comment: a\nAAAA\ntrusted comment: b\nAAAA\n",
            Intent::VerifyMinisign,
            "Signature file",
        ),
        (
            "an encrypted backup of keys",
            "a.tar.pgp",
            "-----BEGIN PGP MESSAGE-----\n",
            Intent::Restore,
            "Backup to open",
        ),
        (
            "an SSH public key",
            "a.pub",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA a\n",
            Intent::ImportContactKey,
            "Key file",
        ),
        (
            "a release with a list of its files",
            "SHA256SUMS",
            "00  a\n",
            Intent::VerifyRelease,
            "Release to check",
        ),
    ] {
        drop_and_choose(kind, name, contents, intent, field);
    }
}

#[test]
fn replacing_a_key_opens_its_form_once_the_keys_are_read() {
    let dir = tempfile::tempdir().unwrap();
    let words = ["ssh", "generate", "id_old", "--algorithm", "ed25519"];
    let words = [&words[..], &["--no-passphrase"]].concat();
    crate::cli::run_for_test(&Paths::below(dir.path()), &words).unwrap();
    let mut harness = harness(&dir);
    start(&mut harness, Intent::ReplaceSshKey);
    wait_for(&mut harness, |h| {
        h.query_by_label("Replace it by").is_some()
    });
    let old = harness.get_by_label("Old key");
    assert_eq!(old.value().as_deref(), Some("id_old"));
}

#[test]
fn dialog_opened_while_a_dropped_file_is_read_stays() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    let file = dir.path().join("note.txt");
    std::fs::write(&file, "test").unwrap();
    harness.state_mut().help = true;
    harness.run_steps(3);
    harness.state_mut().dropped = Dropped::found(&file);
    harness.run_steps(3);
    assert!(shows(&harness, "Close the dialog first"));
    assert!(harness.query_by_label("Keyboard shortcuts").is_some());
    assert!(harness.query_by_label("What do you want to do?").is_none());
}

#[test]
fn long_dialog_fits_into_a_low_window() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    harness.set_size(egui::vec2(900.0, 420.0));
    start(&mut harness, Intent::NewHardwareKey);
    // It opens when the list of keys was read.
    wait_for(&mut harness, |h| shows(h, "New SSH key on a security key"));
    harness.run_steps(10);
    let title = harness.get_by_label("New SSH key on a security key").rect();
    assert!(title.top() >= 0.0, "{title:?}");
    harness.get_by_label("Cancel").scroll_to_me();
    harness.run_steps(30);
    let cancel = harness.get_by_label("Cancel").rect();
    assert!(cancel.bottom() <= 420.0, "{cancel:?}");
}

#[test]
fn file_dropped_on_a_dialog_does_not_replace_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    start(&mut harness, Intent::AddContact);
    // It opens when the list of contacts was read.
    wait_for(&mut harness, |h| shows(h, "Mail address (optional)"));
    harness.run_steps(3);
    let file = dir.path().join("note.txt");
    std::fs::write(&file, "test").unwrap();
    drop_file(&mut harness, &file);
    wait_for(&mut harness, |h| {
        h.query_by_label_contains("Close the dialog first")
            .is_some()
    });
    assert!(harness.query_by_label("Mail address (optional)").is_some());
    assert!(harness.query_by_label("What do you want to do?").is_none());
}

#[test]
fn first_steps_show_what_the_activity_log_remembers() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::below(dir.path());
    let done = |h: &Harness<'static, App>| h.query_all_by_label("Done").count();
    let mut window = harness(&dir);
    window.run_steps(20);
    assert_eq!(done(&window), 0);
    crate::activity::record(&paths, crate::activity::BACKED_UP, "all.tar.pgp");
    crate::activity::record(&paths, crate::activity::INSTALLED_SSH_KEY, "id on server");
    open(&mut window, Page::Algorithms);
    open(&mut window, Page::Dashboard);
    wait_for(&mut window, |h| done(h) == 2);
}

#[test]
fn every_page_tells_the_version_and_the_licence() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    for page in [Page::Encryption, Page::Hosts] {
        open(&mut harness, page);
        let version = format!("Key Manager {}", env!("CARGO_PKG_VERSION"));
        harness.get_by_label(&version);
        harness.get_by_label("Copyright © 2026 RedFox0x20");
        for name in ["MIT License", "GitHub"] {
            let link = harness.get_by_label(name);
            assert_eq!(link.accesskit_node().role(), egui::Role::Link);
        }
    }
}
