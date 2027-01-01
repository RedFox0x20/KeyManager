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

/// Lets every login fail at once, without the network.
const UNREACHABLE: &str = "ProxyCommand false\n";

/// The form for a new host, in a home with a key, from which no host can be reached.
fn add_host(dir: &tempfile::TempDir) -> Harness<'static, App> {
    let paths = Paths::below(dir.path());
    std::fs::create_dir_all(paths.ssh()).unwrap();
    std::fs::write(paths.ssh_config(), UNREACHABLE).unwrap();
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
    assert!(config.contains(start), "{config}");
}

#[test]
fn host_that_cannot_be_reached_is_not_added() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = add_host(&dir);
    type_into(&mut harness, "Address", "new.example.org");
    press(&mut harness, "Set up");
    wait_for(&mut harness, |h| shows(h, "The host was not added"));
    // The form is still there, for another attempt without the configuration.
    harness
        .get_by_role_and_label(egui::Role::CheckBox, "Add it to your SSH configuration")
        .click();
    harness.run_steps(3);
    assert!(shows(
        &harness,
        "Nothing is written to your SSH configuration"
    ));
    press(&mut harness, "Set up");
    wait_for(&mut harness, |h| {
        shows(h, "Try again.") && !shows(h, "The host was not added")
    });
    let config = std::fs::read_to_string(Paths::below(dir.path()).ssh_config()).unwrap();
    assert_eq!(config, UNREACHABLE);
}

#[test]
fn key_of_the_host_is_described_before_anything_starts() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = add_host(&dir);
    type_into(&mut harness, "Address", "new.example.org");
    harness
        .get_by_label_contains("also let it log in to this computer")
        .click();
    harness.run_steps(3);
    assert!(shows(
        &harness,
        "account on new.example.org will be able to log in to this computer"
    ));
    assert_eq!(unnamed_controls(&harness), Vec::<String>::new());
    let is_ready = |h: &Harness<'static, App>| {
        !h.get_by_role_and_label(egui::Role::Button, "Set up")
            .accesskit_node()
            .is_disabled()
    };
    assert!(!is_ready(&harness));
    let first = "Passphrase for the host's key";
    let second = "Repeat the passphrase for the host's key";
    type_into(&mut harness, first, "battery staple");
    type_into(&mut harness, second, "battery staple");
    assert!(is_ready(&harness));
    type_into(&mut harness, "File name of the host's own key", "../x");
    assert!(!is_ready(&harness));
}

/// The form for a new host in a home without keys, filled in with a passphrase
/// for a new key.
fn add_host_with_new_key(dir: &tempfile::TempDir) -> Harness<'static, App> {
    let paths = Paths::below(dir.path());
    std::fs::create_dir_all(paths.ssh()).unwrap();
    std::fs::write(paths.ssh_config(), UNREACHABLE).unwrap();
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
    assert!(store.get(name).is_err());

    press(&mut harness, "Set up");
    wait_for(&mut harness, |h| shows(h, "The host was not added"));
    let config = || std::fs::read_to_string(paths.ssh_config()).unwrap();
    assert_eq!(config(), UNREACHABLE);
    let key = store.get(name).unwrap();
    assert_eq!(key.private, km_ssh::store::PrivatePart::Encrypted);
    store.load(name, Some(&"correct horse".into())).unwrap();

    // Another attempt uses the same key.
    assert_eq!(chosen_key(&harness).as_deref(), Some(name));
    leave_out_the_key(&mut harness);
    press(&mut harness, "Save");
    wait_for(&mut harness, |_| config().contains("Host new.example.org"));
    let section =
        format!("Host new.example.org\n  HostName new.example.org\n  IdentityFile {file}\n");
    assert!(config().contains(&section), "{}", config());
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
