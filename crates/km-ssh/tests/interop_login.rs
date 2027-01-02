//! Logs in to a throwaway OpenSSH server, and uses a private SSH agent.
#![cfg(unix)]
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::SshAlgorithm;
use km_ssh::session::{Client, Outcome};
use km_ssh::store::KeyStore;
use km_testkit::{Sandbox, find_tool, have_recent_tools};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

struct Server {
    sandbox: Sandbox,
    process: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Server {
    /// Starts a server on the loopback interface that accepts one key.
    ///
    /// Sessions run as the developer's own account, so the server replaces
    /// every command with a harmless one.
    fn start(authorized: &str, command: &str) -> Self {
        let sandbox = Sandbox::new();
        let dir = sandbox.path().display().to_string();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        sandbox.run_ok(
            "ssh-keygen",
            &["-q", "-N", "", "-f", "host", "-t", "mldsa44-ed25519"],
            b"",
        );
        sandbox.write("authorized", format!("{authorized}\n"));
        let config = format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {dir}/host\nPidFile none\n\
             AuthorizedKeysFile {dir}/authorized\nStrictModes no\nUsePAM no\n\
             PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
             PermitUserRC no\nForceCommand {command}\n"
        );
        let config = sandbox.write("sshd_config", config);
        let program = find_tool("sshd").unwrap().canonicalize().unwrap();
        let process = std::process::Command::new(program)
            .args(["-D", "-e", "-f"])
            .arg(config)
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(Instant::now() < deadline, "sshd did not start");
            std::thread::sleep(Duration::from_millis(20));
        }

        let host_key = std::fs::read_to_string(sandbox.path().join("host.pub")).unwrap();
        sandbox.write("known", format!("[127.0.0.1]:{port} {host_key}"));
        sandbox.write(
            "config",
            format!(
                "Host test\n  HostName 127.0.0.1\n  Port {port}\n  IdentityFile {dir}/keys/id\n  \
                 IdentitiesOnly yes\n  IdentityAgent none\n  UserKnownHostsFile {dir}/known\n  \
                 GlobalKnownHostsFile /dev/null\n"
            ),
        );
        Self { sandbox, process }
    }

    fn client(&self) -> Client {
        Client::with_config(self.sandbox.path().join("config"))
    }
}

#[test]
fn our_default_key_logs_in_over_a_post_quantum_connection() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let source = Sandbox::new();
    let store = KeyStore::new(source.path());
    let key = store
        .generate("id", SshAlgorithm::default(), "", None)
        .unwrap();
    // The second server behaves like a Git host, which refuses commands.
    for command in ["true", "false"] {
        let server = Server::start(&key.public_key, command);
        KeyStore::new(server.sandbox.path().join("keys"))
            .import(&key.path, "id", None)
            .unwrap();
        let report = server.client().test("test").unwrap();
        assert_eq!(report.outcome, Outcome::Success, "{command}: {report:?}");
        assert_eq!(report.is_quantum_safe(), Some(true), "{report:?}");
    }
}

#[test]
fn a_locked_key_is_not_called_rejected() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let source = Sandbox::new();
    let key = KeyStore::new(source.path())
        .generate(
            "id",
            SshAlgorithm::default(),
            "",
            Some(&"correct horse".into()),
        )
        .unwrap();
    let server = Server::start(&key.public_key, "true");
    let keys = server.sandbox.path().join("keys");
    std::fs::create_dir(&keys).unwrap();
    std::fs::copy(&key.path, keys.join("id")).unwrap();
    std::fs::write(keys.join("id.pub"), &key.public_key).unwrap();
    let report = server.client().test("test").unwrap();
    assert_eq!(report.outcome, Outcome::NeedsAnswer, "{report:?}");
}

#[test]
fn a_key_the_server_does_not_know_is_rejected() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let other = Sandbox::new();
    let known = KeyStore::new(other.path());
    let known = known
        .generate("id", SshAlgorithm::default(), "", None)
        .unwrap();
    let server = Server::start(&known.public_key, "true");
    let store = KeyStore::new(server.sandbox.path().join("keys"));
    store
        .generate("id", SshAlgorithm::default(), "", None)
        .unwrap();

    let report = server.client().test("test").unwrap();
    assert_eq!(report.outcome, Outcome::AuthenticationFailed, "{report:?}");
}
