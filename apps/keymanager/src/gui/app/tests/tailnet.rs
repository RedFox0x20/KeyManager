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

/// Chooses another key in the form.
fn choose_key(harness: &mut Harness<'static, App>, name: &str) {
    harness
        .get_by_role_and_label(egui::Role::ComboBox, "Key")
        .click();
    harness.run_steps(3);
    harness
        .get_by_role_and_label(egui::Role::Button, name)
        .click();
    harness.run_steps(3);
}

/// Chooses who may log in to whom: 0 stands for the host, 1 for both, and 2 for this computer.
fn choose_direction(harness: &mut Harness<'static, App>, index: usize) {
    if index == 1 {
        harness.get_by_label("Both").click();
    } else {
        let names = harness.query_all_by_label_contains(" to ");
        // Those of the keys have another end, and are no buttons.
        let is_direction =
            |name: String| !name.ends_with(" key") && !name.starts_with("Connect to ");
        let buttons: Vec<_> = names
            .filter(|node| node.accesskit_node().role() == egui::Role::Button)
            .filter(|node| node.accesskit_node().label().is_some_and(is_direction))
            .collect();
        buttons[index / 2].click();
    }
    harness.run_steps(3);
}

/// Adds the host only to the configuration.
fn leave_out_the_key(harness: &mut Harness<'static, App>) {
    choose_direction(harness, 0);
    choose_key(harness, "No key");
}

fn can_press(harness: &Harness<'static, App>, label: &str) -> bool {
    !harness
        .get_by_role_and_label(egui::Role::Button, label)
        .accesskit_node()
        .is_disabled()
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
    wait_for(&mut harness, |h| {
        chosen_key(h).as_deref() == Some("New key")
    });
    type_into(&mut harness, "User name there", "me");
    assert!(shows(&harness, "web to "));
    assert_eq!(unnamed_controls(&harness), Vec::<String>::new());
    assert!(!paths.ssh_hosts().exists());
    leave_out_the_key(&mut harness);
    press(&mut harness, "Save");
    wait_for(&mut harness, |h| {
        shows(h, "In your SSH configuration as web")
    });
    let config = std::fs::read_to_string(paths.ssh_hosts()).unwrap();
    let start = "Host web\n  HostName web.example.ts.net\n  User me\n";
    assert_eq!(config, start);
    // Only the first start adds the line to the main file.
    assert!(!paths.ssh_config().exists());

    open(&mut harness, Page::SshConfig);
    press(&mut harness, "Separate hosts file");
    assert!(shows(&harness, "Add this line at the top"));
    wait_for(&mut harness, |h| {
        output(h, "File contents").as_ref() == Some(&config)
    });
}

/// Lets every login fail at once, without the network.
const UNREACHABLE: &str = "ProxyCommand false\n";

/// The form for a new host with the key `id`, from which no host can be reached.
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
    wait_for(&mut harness, |h| {
        chosen_key(h).as_deref() == Some("New key")
    });
    choose_key(&mut harness, "id");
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
    let paths = Paths::below(dir.path());
    let config = std::fs::read_to_string(paths.ssh_hosts()).unwrap();
    let start = "Host new.example.org\n  HostName new.example.org\n  Port 2222\n";
    assert_eq!(config, start);
    assert_eq!(
        std::fs::read_to_string(paths.ssh_config()).unwrap(),
        UNREACHABLE
    );
}

#[test]
fn host_that_cannot_be_reached_is_not_added() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = add_host(&dir);
    type_into(&mut harness, "Address", "new.example.org");
    press(&mut harness, "Set up");
    wait_for(&mut harness, |h| shows(h, "The host was not added"));
    // The form is still there, for another attempt.
    assert!(can_press(&harness, "Set up"));
    assert!(!Paths::below(dir.path()).ssh_hosts().exists());
}

#[test]
fn both_keys_are_named_after_the_other_computer() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = add_host(&dir);
    choose_key(&mut harness, "New key");
    type_into(&mut harness, "Address", "Web.example.org");
    let name = |h: &Harness<'static, App>, label| h.get_by_label(label).value();
    assert_eq!(name(&harness, "File name").as_deref(), Some("id_web"));
    assert!(name(&harness, "File name there").unwrap().len() > 3);
    for text in [
        " to Web key",
        "Web to ",
        "Changes on this computer",
        "Changes on Web",
        "Direction",
        "+ the public key of id_web",
        "+ the public key of Web",
    ] {
        assert!(shows(&harness, text), "{text}");
    }
    assert_eq!(unnamed_controls(&harness), Vec::<String>::new());

    // Empty passwords mean none, but both have to be the same.
    assert!(can_press(&harness, "Set up"));
    for (first, second) in [
        ("Password", "Repeat password"),
        ("Password there", "Repeat password there"),
    ] {
        type_into(&mut harness, first, "battery staple");
        assert!(!can_press(&harness, "Set up"));
        type_into(&mut harness, second, "battery staple");
        assert!(can_press(&harness, "Set up"));
    }

    // A name that the user typed stays.
    type_into(&mut harness, "File name", "_2");
    let typed = name(&harness, "File name");
    type_into(&mut harness, "Name in the configuration", "other");
    assert_eq!(name(&harness, "File name"), typed);
    type_into(&mut harness, "File name there", "/x");
    assert!(!can_press(&harness, "Set up"));
}

#[test]
fn narrow_window_has_a_tab_for_each_key() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = add_host(&dir);
    type_into(&mut harness, "Address", "web.example.org");
    harness.set_size(egui::vec2(760.0, 800.0));
    harness.run_steps(5);
    let has = |h: &Harness<'static, App>, label| h.query_by_label(label).is_some();
    assert!(has(&harness, "Address") && !has(&harness, "File name there"));
    assert!(!has(&harness, "Set up"));
    press(&mut harness, "Continue");
    harness.run_steps(5);
    assert!(has(&harness, "File name there") && !has(&harness, "Address"));
    assert!(can_press(&harness, "Set up"));
    press(&mut harness, "Back");
    harness.run_steps(5);
    assert!(has(&harness, "Address") && has(&harness, "Continue"));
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
        chosen_key(h).as_deref() == Some("New key")
    });
    assert_eq!(unnamed_controls(&harness), Vec::<String>::new());
    type_into(&mut harness, "Address", "new.example.org");
    type_into(&mut harness, "Password", "correct horse");
    type_into(&mut harness, "Repeat password", "correct horse");
    harness
}

#[test]
fn host_is_added_with_a_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::below(dir.path());
    let store = km_ssh::store::KeyStore::new(paths.ssh());
    let mut harness = add_host_with_new_key(&dir);
    let name = "id_new";
    // The preview names the key, which does not exist yet.
    let file = paths.ssh().join(name).display().to_string();
    assert!(shows(&harness, &format!("IdentityFile {file}")));
    assert!(store.get(name).is_err());

    press(&mut harness, "Set up");
    wait_for(&mut harness, |h| shows(h, "The host was not added"));
    assert!(!paths.ssh_hosts().exists());
    let key = store.get(name).unwrap();
    assert_eq!(key.private, km_ssh::store::PrivatePart::Encrypted);
    store.load(name, Some(&"correct horse".into())).unwrap();

    // Another attempt uses the same key.
    assert_eq!(chosen_key(&harness).as_deref(), Some(name));
    assert!(shows(&harness, &format!("IdentityFile {file}")));
    leave_out_the_key(&mut harness);
    press(&mut harness, "Save");
    let config = || std::fs::read_to_string(paths.ssh_hosts()).unwrap_or_default();
    wait_for(&mut harness, |_| config().contains("Host new.example.org"));
    assert!(!config().contains("IdentityFile"), "{}", config());
    assert_eq!(store.list().unwrap().len(), 1);
}

#[test]
fn change_by_another_program_is_shown_before_saving() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::below(dir.path());
    let mut harness = add_host_with_new_key(&dir);
    leave_out_the_key(&mut harness);
    // Another program is faster, so the preview is not valid any more.
    std::fs::write(paths.ssh_hosts(), "Host other\n").unwrap();
    press(&mut harness, "Save");
    wait_for(&mut harness, |h| shows(h, "changed in the meantime"));
    let config = || std::fs::read_to_string(paths.ssh_hosts()).unwrap();
    assert_eq!(config(), "Host other\n");

    press(&mut harness, "Save");
    wait_for(&mut harness, |_| config().contains("Host new.example.org"));
    // Without an installation, no key is created.
    let store = km_ssh::store::KeyStore::new(paths.ssh());
    assert_eq!(store.list().unwrap().len(), 0);
}

#[test]
fn first_start_includes_the_hosts_in_the_main_file() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::below(dir.path());
    let mut harness = add_host(&dir);
    type_into(&mut harness, "Address", "new.example.org");
    // Also a file that we may not change leads here.
    assert!(shows(&harness, "Add this line at the top"));
    harness.state_mut().include_hosts();
    harness.run_steps(3);
    assert!(shows(&harness, "Nothing else has changed there"));
    let config = std::fs::read_to_string(paths.ssh_config()).unwrap();
    let line = format!("Include {}\n\n", paths.ssh_hosts().display());
    assert_eq!(config, line + UNREACHABLE);
    type_into(&mut harness, "Port", "2222");
    assert!(!shows(&harness, "Add this line at the top"));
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

/// The place of a field in the form.
fn place(harness: &Harness<'static, App>, label: &str) -> egui::Rect {
    harness.get_by_label(label).rect()
}

#[test]
fn both_sides_have_the_same_fields_at_the_same_height() {
    use crate::new_keys::SAMPLE;
    use km_platform::tools::SshSupport;
    // The second one warns about the new key, which must not move the fields below.
    for keys in [
        "ssh-ed25519\nssh-mldsa44-ed25519",
        "ssh-ed25519\nssh-mldsa44-ed25519@openssh.com",
    ] {
        SAMPLE.set(Some(SshSupport::parse(keys, "")));
        fields_are_beside_each_other();
    }
    SAMPLE.set(None);
}

fn fields_are_beside_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = add_host(&dir);
    choose_key(&mut harness, "New key");
    harness.set_size(egui::vec2(1400.0, 1000.0));
    harness.run_steps(5);
    let mut distance = None;
    for (ours, theirs) in [
        ("Address", "Address of this computer"),
        ("User name there", "User name on this computer"),
        ("Port", "Port of this computer"),
        (
            "Name in the configuration",
            "Name of this computer in the configuration there",
        ),
        ("Key", "Key there"),
        ("File name", "File name there"),
        ("Algorithm", "Algorithm there"),
        ("Password", "Password there"),
        ("Repeat password", "Repeat password there"),
    ] {
        let (ours, theirs) = (place(&harness, ours), place(&harness, theirs));
        assert!((ours.top() - theirs.top()).abs() < 1.0, "{ours} {theirs}");
        let between = theirs.left() - ours.left();
        let expected = *distance.get_or_insert(between);
        assert!((between - expected).abs() < 1.0, "{ours} {theirs}");
    }
}

#[test]
fn each_direction_shows_only_the_key_that_it_needs() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = add_host(&dir);
    type_into(&mut harness, "Address", "web.example.org");
    let has = |h: &Harness<'static, App>, label| h.query_by_label(label).is_some();
    for (direction, ours, theirs) in [(0, true, false), (1, true, true), (2, false, true)] {
        choose_direction(&mut harness, direction);
        assert_eq!(has(&harness, "Key"), ours, "{direction}");
        assert_eq!(has(&harness, "Key there"), theirs, "{direction}");
        assert!(has(&harness, "Address") && can_press(&harness, "Set up"));
        assert_eq!(shows(&harness, "+ the public key of id"), ours);
        assert_eq!(shows(&harness, "+ the public key of web"), theirs);
    }
    assert!(!shows(&harness, "IdentityFile /"));
}

#[test]
fn known_host_stays_as_it_is_if_only_it_logs_in_here() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = add_host(&dir);
    let paths = Paths::below(dir.path());
    std::fs::write(
        paths.ssh_config(),
        format!("{UNREACHABLE}Host web\n  User me\n"),
    )
    .unwrap();
    type_into(&mut harness, "Address", "web");
    assert!(shows(&harness, "host named web already"));
    assert!(!can_press(&harness, "Set up"));
    choose_direction(&mut harness, 2);
    assert!(shows(&harness, "web stays as it is"));
    assert!(can_press(&harness, "Set up"));
}
