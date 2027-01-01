//! Devices of a Tailscale network, and other new hosts, on the page for hosts.

use super::*;
use egui_kittest::kittest::NodeT;
use km_ssh::tailscale::Tailscale;

const STATUS: &str = r#"{
    "BackendState": "Running", "TUN": true,
    "CurrentTailnet": {"MagicDNSEnabled": true},
    "Peer": {
        "1": {"HostName": "web", "DNSName": "web.example.ts.net.", "OS": "linux",
              "TailscaleIPs": ["100.64.0.1"], "Online": true},
        "2": {"HostName": "phone", "DNSName": "phone.example.ts.net.", "OS": "iOS",
              "TailscaleIPs": ["100.64.0.2"], "Online": true}
    }
}"#;

/// The page for hosts, with a script in place of Tailscale.
fn hosts(dir: &tempfile::TempDir, status: &str) -> Harness<'static, App> {
    let program = dir.path().join("bin/tailscale");
    km_testkit::write_fake_tool(&program, status);
    let mut harness = harness(dir);
    harness.state_mut().content.shared.tailscale = Tailscale::at(program);
    open(&mut harness, Page::Hosts);
    harness
}

fn shows(harness: &Harness<'static, App>, text: &str) -> bool {
    harness.query_all_by_label_contains(text).next().is_some()
}

/// What the form for a host has chosen as the key.
fn chosen_key(harness: &Harness<'static, App>) -> Option<String> {
    harness
        .query_by_role_and_label(egui::Role::ComboBox, "Key")
        .and_then(|node| node.value())
}

/// Adds the host only to the configuration.
fn leave_out_the_key(harness: &mut Harness<'static, App>) {
    harness
        .get_by_role_and_label(egui::Role::CheckBox, "Install the key there")
        .click();
    harness.run_steps(3);
}

#[test]
fn page_does_not_mention_tailscale_without_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness(&dir);
    open(&mut harness, Page::Hosts);
    assert!(!shows(&harness, "Tailscale"));
}

#[test]
fn reason_for_missing_devices_is_shown() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = hosts(&dir, r#"{"BackendState": "Stopped"}"#);
    wait_for(&mut harness, |h| shows(h, "Tailscale is turned off"));
}

#[test]
fn device_is_added_to_the_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::below(dir.path());
    km_ssh::store::KeyStore::new(paths.ssh())
        .generate("id", SshAlgorithm::Ed25519, "", None)
        .unwrap();
    let mut harness = hosts(&dir, STATUS);
    // The editor must notice the change later.
    open(&mut harness, Page::SshConfig);
    open(&mut harness, Page::Hosts);
    wait_for(&mut harness, |h| shows(h, "web.example.ts.net"));
    let phone = |h: &Harness<'static, App>| {
        h.query_by_role_and_label(egui::Role::Button, "phone")
            .is_some()
    };
    assert!(!phone(&harness));
    harness
        .get_by_role_and_label(egui::Role::CheckBox, "Show all devices")
        .click();
    harness.run_steps(3);
    assert!(phone(&harness));

    let set_up = "Set up";
    press(&mut harness, set_up);
    wait_for(&mut harness, |h| chosen_key(h).as_deref() == Some("id"));
    type_into(&mut harness, "User name there", "me");
    assert!(shows(&harness, "also let it log in to this computer"));
    assert_eq!(unnamed_controls(&harness), Vec::<String>::new());
    assert!(!paths.ssh_config().exists());
    leave_out_the_key(&mut harness);
    press(&mut harness, "Save");
    wait_for(&mut harness, |h| {
        shows(h, "In your SSH configuration as web")
    });
    let config = std::fs::read_to_string(paths.ssh_config()).unwrap();
    let start = "Host web\n  HostName web.example.ts.net\n  User me\n  IdentityFile ";
    assert!(config.starts_with(start), "{config}");

    open(&mut harness, Page::SshConfig);
    wait_for(&mut harness, |h| {
        output(h, "File contents").as_ref() == Some(&config)
    });
}

/// The form for a new host, in a home with a key.
fn add_host(dir: &tempfile::TempDir) -> Harness<'static, App> {
    let paths = Paths::below(dir.path());
    km_ssh::store::KeyStore::new(paths.ssh())
        .generate("id", SshAlgorithm::Ed25519, "", None)
        .unwrap();
    let mut harness = harness(dir);
    open(&mut harness, Page::Hosts);
    press(&mut harness, "Add host");
    wait_for(&mut harness, |h| chosen_key(h).as_deref() == Some("id"));
    harness
}

#[test]
fn unknown_host_is_added_to_the_list() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = add_host(&dir);
    assert_eq!(unnamed_controls(&harness), Vec::<String>::new());
    type_into(&mut harness, "Address", "new.example.org");
    type_into(&mut harness, "Port", "2222");
    leave_out_the_key(&mut harness);
    press(&mut harness, "Save");
    wait_for(&mut harness, |h| shows(h, "new.example.org:2222"));
    let config = std::fs::read_to_string(Paths::below(dir.path()).ssh_config()).unwrap();
    let start = "Host new.example.org\n  HostName new.example.org\n  Port 2222\n  IdentityFile ";
    assert!(config.starts_with(start), "{config}");
}

#[test]
fn host_can_be_set_up_without_the_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = add_host(&dir);
    type_into(&mut harness, "Address", "new.example.org");
    harness
        .get_by_role_and_label(egui::Role::CheckBox, "Add it to your SSH configuration")
        .click();
    harness.run_steps(3);
    assert!(shows(
        &harness,
        "Nothing is written to your SSH configuration"
    ));
    press(&mut harness, "Set up");
    // Reaching this point means that the terminal would have opened.
    wait_for(&mut harness, |h| {
        shows(h, "Opening a terminal is turned off")
    });
    assert!(!Paths::below(dir.path()).ssh_config().exists());
}

/// The form for a new host in a home without keys, filled in with a passphrase
/// for a new key.
fn add_host_with_new_key(dir: &tempfile::TempDir) -> Harness<'static, App> {
    let mut harness = harness(dir);
    open(&mut harness, Page::Hosts);
    press(&mut harness, "Add host");
    wait_for(&mut harness, |h| {
        chosen_key(h).as_deref() == Some("New key…")
    });
    assert_eq!(unnamed_controls(&harness), Vec::<String>::new());
    type_into(&mut harness, "Address", "new.example.org");
    assert!(shows(&harness, "Enter a passphrase"));
    type_into(&mut harness, "Passphrase", "correct horse");
    type_into(&mut harness, "Repeat the passphrase", "correct horse");
    harness
}

/// Uses this script in place of a terminal. It gets our command as its arguments, and
/// `$folder` is where the window waits for the result.
#[cfg(unix)]
fn pretend_terminal(harness: &mut Harness<'static, App>, dir: &tempfile::TempDir, script: &str) {
    let file = dir.path().join("terminal");
    let find =
        "echo \"$@\" >>\"$0.log\"\nwhile [ \"$1\" != --report ]; do shift; done\nfolder=$2\n";
    std::fs::write(&file, format!("{find}{script}\n")).unwrap();
    let shared = &mut harness.state_mut().content.shared;
    shared.settings.terminal = Some(format!("sh {}", file.display()));
    // Nothing else can open here.
    shared.may_open_windows = true;
}

#[cfg(unix)]
#[test]
fn host_is_added_only_after_the_key_is_installed() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::below(dir.path());
    let mut harness = add_host(&dir);
    type_into(&mut harness, "Address", "new.example.org");
    // No result yet, then a failure, a terminal that somebody closes, and success.
    pretend_terminal(&mut harness, &dir, "exit");
    press(&mut harness, "Set up");
    wait_for(&mut harness, |h| shows(h, "Opening a terminal"));
    assert!(crate::gui::worker::is_acting(&harness.ctx));
    press(&mut harness, "Cancel");
    wait_for(&mut harness, |h| chosen_key(h).is_none());
    assert!(!crate::gui::worker::is_acting(&harness.ctx));

    press(&mut harness, "Add host");
    wait_for(&mut harness, |h| chosen_key(h).as_deref() == Some("id"));
    type_into(&mut harness, "Address", "new.example.org");
    for (script, text) in [
        (
            "printf 'permission denied' >\"$folder/result\"",
            "Permission denied. The host was not",
        ),
        (": >\"$folder/started\"", "The terminal was closed"),
    ] {
        pretend_terminal(&mut harness, &dir, script);
        press(&mut harness, "Set up");
        wait_for(&mut harness, |h| shows(h, text));
        assert!(!paths.ssh_config().exists(), "{text}");
    }
    pretend_terminal(&mut harness, &dir, "printf done >\"$folder/result\"");
    press(&mut harness, "Set up");
    wait_for(&mut harness, |h| shows(h, "Added new.example.org"));
    let config = std::fs::read_to_string(paths.ssh_config()).unwrap();
    assert!(config.starts_with("Host new.example.org\n"), "{config}");
    assert!(chosen_key(&harness).is_none());
    let calls = std::fs::read_to_string(dir.path().join("terminal.log")).unwrap();
    assert_eq!(calls.matches("ssh host deploy-key --wait").count(), 4);
}

#[cfg(unix)]
#[test]
fn configuration_that_changes_during_the_installation_is_shown_again() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::below(dir.path());
    let mut harness = add_host(&dir);
    type_into(&mut harness, "Address", "new.example.org");
    let config = paths.ssh_config();
    let script = format!(
        "echo 'Host other' >'{}'; printf done >\"$folder/result\"",
        config.display()
    );
    pretend_terminal(&mut harness, &dir, &script);
    press(&mut harness, "Set up");
    wait_for(&mut harness, |h| shows(h, "changed in the meantime"));
    assert!(shows(&harness, "The key is installed there"));
    press(&mut harness, "Save");
    let read = || std::fs::read_to_string(&config).unwrap();
    wait_for(&mut harness, |_| read().contains("Host new.example.org"));
    assert!(read().starts_with("Host other\n"));
    // The key was installed once.
    let calls = std::fs::read_to_string(dir.path().join("terminal.log")).unwrap();
    assert_eq!(calls.lines().count(), 1);
}

#[test]
fn host_is_added_with_a_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::below(dir.path());
    let store = km_ssh::store::KeyStore::new(paths.ssh());
    let mut harness = add_host_with_new_key(&dir);
    let name = "id_mldsa44_ed25519";
    // The preview names the key, which does not exist yet.
    let file = paths.ssh().join(name).display().to_string();
    assert!(shows(&harness, &format!("IdentityFile {file}")));
    assert!(!paths.ssh_config().exists());
    assert!(store.get(name).is_err());

    press(&mut harness, "Set up");
    // The terminal does not open here, so the host is not added.
    wait_for(&mut harness, |h| {
        shows(h, "Opening a terminal is turned off")
    });
    assert!(!paths.ssh_config().exists());
    let key = store.get(name).unwrap();
    assert_eq!(key.private, km_ssh::store::PrivatePart::Encrypted);
    store.load(name, Some(&"correct horse".into())).unwrap();

    // Another attempt uses the same key.
    assert_eq!(chosen_key(&harness).as_deref(), Some(name));
    leave_out_the_key(&mut harness);
    press(&mut harness, "Save");
    wait_for(&mut harness, |_| paths.ssh_config().exists());
    let config = std::fs::read_to_string(paths.ssh_config()).unwrap();
    let section =
        format!("Host new.example.org\n  HostName new.example.org\n  IdentityFile {file}\n");
    assert_eq!(config, section);
    assert_eq!(store.list().unwrap().len(), 1);
}

#[test]
fn failed_save_does_not_lead_to_a_second_key() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::below(dir.path());
    let store = km_ssh::store::KeyStore::new(paths.ssh());
    let mut harness = add_host_with_new_key(&dir);
    // Another program is faster, so the preview is not valid any more.
    std::fs::create_dir_all(paths.ssh()).unwrap();
    std::fs::write(paths.ssh_config(), "Host other\n").unwrap();
    leave_out_the_key(&mut harness);
    press(&mut harness, "Save");
    wait_for(&mut harness, |h| shows(h, "changed in the meantime"));
    let name = "id_mldsa44_ed25519";
    assert!(shows(&harness, &format!("Created {name}.")));
    assert_eq!(chosen_key(&harness).as_deref(), Some(name));
    let config = || std::fs::read_to_string(paths.ssh_config()).unwrap();
    assert_eq!(config(), "Host other\n");

    // The form moves when the message appears.
    harness.run_steps(3);
    press(&mut harness, "Save");
    wait_for(&mut harness, |_| config().contains("Host new.example.org"));
    assert!(config().contains(name));
    assert_eq!(store.list().unwrap().len(), 1);
}

#[test]
fn configured_hosts_and_devices_are_in_two_groups() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("ssh")).unwrap();
    let config = "Host server\n  HostName 192.0.2.1\n";
    std::fs::write(dir.path().join("ssh/config"), config).unwrap();
    let mut harness = hosts(&dir, STATUS);
    wait_for(&mut harness, |h| shows(h, "Tailscale (1)"));
    assert!(shows(&harness, "Configured (1)"));
    harness.get_by_role_and_label(egui::Role::Button, "server");
    let device = harness.get_by_role_and_label(egui::Role::Button, "web");
    // Not only the colour tells whether it can be reached.
    let about = device.accesskit_node().description().unwrap();
    assert!(about.contains("web.example.ts.net"), "{about}");
    assert!(about.contains("Online, Linux"), "{about}");
}
