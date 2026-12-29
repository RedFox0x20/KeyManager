//! Devices of a Tailscale network, and other new hosts, on the page for hosts.

use super::*;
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
    wait_for(&mut harness, |h| shows(h, "Key to install"));
    assert!(!shows(&harness, "phone.example.ts.net"));

    let set_up = format!("{}  Set up", icon::PLUS);
    press(&mut harness, &set_up);
    harness.run_steps(3);
    type_into(&mut harness, "User name there", "me");
    assert!(shows(&harness, "also let it log in to this computer"));
    assert_eq!(unnamed_controls(&harness), Vec::<String>::new());
    assert!(!paths.ssh_config().exists());
    press(&mut harness, "Save");
    wait_for(&mut harness, |h| {
        shows(h, "In your SSH configuration as web")
    });
    let config = std::fs::read_to_string(paths.ssh_config()).unwrap();
    let start = "Host web\n  HostName web.example.ts.net\n  User me\n  IdentityFile ";
    assert!(config.starts_with(start), "{config}");

    open(&mut harness, Page::SshConfig);
    assert_eq!(output(&harness, "File contents"), Some(config));
}

/// The form for a new host, in a home with a key.
fn add_host(dir: &tempfile::TempDir) -> Harness<'static, App> {
    let paths = Paths::below(dir.path());
    km_ssh::store::KeyStore::new(paths.ssh())
        .generate("id", SshAlgorithm::Ed25519, "", None)
        .unwrap();
    let mut harness = harness(dir);
    open(&mut harness, Page::Hosts);
    wait_for(&mut harness, |h| shows(h, "Key to install"));
    press(&mut harness, &format!("{}  Add host", icon::PLUS));
    harness.run_steps(3);
    harness
}

#[test]
fn unknown_host_is_added_to_the_list() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = add_host(&dir);
    assert_eq!(unnamed_controls(&harness), Vec::<String>::new());
    type_into(&mut harness, "Address", "new.example.org");
    type_into(&mut harness, "Port", "2222");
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
