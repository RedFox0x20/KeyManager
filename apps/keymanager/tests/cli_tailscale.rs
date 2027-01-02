//! Lists and sets up the devices of a Tailscale network, which a script stands
//! in for.
#![cfg(unix)]
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
use km_testkit::isolated;
use std::process::Output;

const STATUS: &str = r#"{
    "BackendState": "Running", "TUN": true,
    "CurrentTailnet": {"MagicDNSEnabled": true},
    "Peer": {
        "1": {"HostName": "web", "DNSName": "web.example.ts.net.", "OS": "linux",
              "TailscaleIPs": ["100.64.0.1"], "Online": true},
        "2": {"HostName": "nas", "DNSName": "nas.example.ts.net.", "OS": "linux",
              "TailscaleIPs": ["100.64.0.2"], "Online": true, "sshHostKeys": ["ssh-ed25519 A"]},
        "3": {"HostName": "phone", "DNSName": "phone.example.ts.net.", "OS": "iOS",
              "TailscaleIPs": ["100.64.0.3"], "Online": true},
        "4": {"HostName": "web", "DNSName": "web.other.ts.net.", "OS": "linux",
              "TailscaleIPs": ["100.64.0.4"], "Online": false}
    }
}"#;

struct Home(tempfile::TempDir);

impl Home {
    fn new(config: &str) -> Self {
        let home = Self(tempfile::tempdir().unwrap());
        std::fs::create_dir(home.0.path().join("ssh")).unwrap();
        std::fs::write(home.0.path().join("ssh/config"), config).unwrap();
        km_testkit::write_fake_tool(&home.0.path().join("bin/tailscale"), STATUS);
        home
    }

    fn run(&self, arguments: &str) -> Output {
        let mut path = vec![self.0.path().join("bin")];
        path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
        Command::from_std(isolated(env!("CARGO_BIN_EXE_keymanager"), self.0.path()))
            .env("PATH", std::env::join_paths(path).unwrap())
            .args(arguments.split_whitespace())
            .output()
            .unwrap()
    }

    fn ok(&self, arguments: &str) -> String {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn error(&self, arguments: &str) -> String {
        let output = self.run(arguments);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.0.path().join("ssh/config")).unwrap()
    }
}

#[test]
fn list_shows_what_can_be_reached() {
    let home = Home::new("Host storage\n  HostName 100.64.0.2\n");
    let list = home.ok("ssh tailscale list");
    let lines: Vec<_> = list.lines().collect();
    assert_eq!(lines.len(), 2, "{list}");
    assert!(lines[0].ends_with("Tailscale SSH, configured as storage"));
    assert!(lines[1].contains("web.example.ts.net"), "{list}");
    assert_eq!(home.ok("ssh tailscale list --all").lines().count(), 4);
    let list = home.ok("--json ssh tailscale list --all");
    let list: serde_json::Value = serde_json::from_str(&list).unwrap();
    let fields = km_testkit::json_fields(&list["data"]);
    assert_eq!(fields, "[{address host name online os tailscale_ssh}]");
}

#[test]
fn add_writes_only_when_asked_to() {
    let home = Home::new("");
    home.ok("ssh generate id --no-passphrase");
    let add = "ssh tailscale add web.example.ts.net --user me --key id";
    let diff = home.ok(add);
    assert!(diff.contains("+  HostName web.example.ts.net"), "{diff}");
    assert_eq!(home.config(), "");
    home.ok(&format!("{add} --save"));
    let key = home.0.path().join("ssh/id");
    let expected = format!(
        "Host web\n  HostName web.example.ts.net\n  User me\n  IdentityFile {}\n",
        key.display()
    );
    let hosts = home.0.path().join("ssh/keymanager.conf");
    assert_eq!(std::fs::read_to_string(hosts).unwrap(), expected);
    assert!(home.config().starts_with("Include "));
    assert!(home.error(add).contains("as web already"));
}

#[test]
fn add_refuses_a_name_that_several_devices_have() {
    let home = Home::new("");
    let error = home.error("ssh tailscale add web --save");
    assert!(error.contains("web.other.ts.net"), "{error}");
    assert_eq!(home.config(), "");
}
