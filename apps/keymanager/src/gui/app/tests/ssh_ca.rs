//! The page for SSH certificates.

use super::*;
use km_ssh::authority::Authorities;

#[test]
fn revocation_list_is_made_only_when_it_is_shown() {
    if !km_testkit::have_tools(&["ssh-keygen"]) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let folder = Paths::below(dir.path()).ssh_authorities();
    Authorities::new(folder.clone())
        .create("work", SshAlgorithm::Ed25519, None)
        .unwrap();
    let list = folder.join("work/revoked.krl");
    let mut harness = harness(&dir);
    open(&mut harness, Page::SshCa);
    let shows = |harness: &Harness<'static, App>, text: &str| {
        harness.query_all_by_label_contains(text).next().is_some()
    };
    // The first entry is selected by itself, which must not make the list either.
    wait_for(&mut harness, |h| shows(h, "None yet."));
    harness.get_by_role_and_label(egui::Role::Button, "work");
    assert!(!list.exists());
    harness.get_by_label("Set up servers and users").click();
    wait_for(&mut harness, |h| shows(h, "revoked.krl"));
    assert!(list.exists());
}
