//! Devices of a Tailscale network on the page for hosts.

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
