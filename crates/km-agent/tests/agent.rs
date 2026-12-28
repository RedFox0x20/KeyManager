//! Runs the agent with the programs of OpenSSH and git as its clients.
#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_agent::client::{Client, ClientError};
use km_agent::policy::{Approval, Approver, Policy, Purpose, Request};
use km_agent::server;
use km_core::algorithm::{PgpProfile, SshAlgorithm};
use km_ssh::key::generate;
use km_testkit::{Sandbox, have_tools};
use secrecy::SecretString;
use ssh_key::{HashAlg, LineEnding, PrivateKey};
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

/// Answers every question the same way and remembers the questions.
#[derive(Default)]
struct User {
    agrees: AtomicBool,
    asked: Mutex<Vec<Request>>,
}

impl Approver for User {
    fn approve(&self, request: &Request) -> bool {
        self.asked.lock().unwrap().push(request.clone());
        self.agrees.load(Ordering::SeqCst)
    }
}

struct Agent {
    sandbox: Sandbox,
    user: Arc<User>,
    thread: Option<JoinHandle<()>>,
}

impl Agent {
    fn start() -> Self {
        let sandbox = Sandbox::new();
        let user = Arc::new(User::default());
        let (sender, ready) = mpsc::channel();
        let socket = sandbox.path().join("run/agent.sock");
        let keys = sandbox.path().join("openpgp");
        let approver = Arc::clone(&user);
        let thread = std::thread::spawn(move || {
            server::run(&socket, keys, approver, || sender.send(()).unwrap()).unwrap();
        });
        ready.recv_timeout(Duration::from_secs(10)).unwrap();
        Self {
            sandbox,
            user,
            thread: Some(thread),
        }
    }

    fn socket(&self) -> PathBuf {
        self.sandbox.path().join("run/agent.sock")
    }

    fn client(&self) -> Client {
        Client::connect(&self.socket()).unwrap()
    }

    fn add(&self, algorithm: SshAlgorithm, policy: Policy) -> PrivateKey {
        let key = generate(algorithm, "laptop", None).unwrap();
        self.client().add_ssh("id", &key, policy).unwrap();
        self.sandbox
            .write("id.pub", key.public_key().to_openssh().unwrap());
        key
    }

    fn run(&self, tool: &str, arguments: &str, input: &[u8]) -> Output {
        let mut command = self.sandbox.command(tool);
        command
            .env("SSH_AUTH_SOCK", self.socket())
            .env("SSH_ASKPASS_REQUIRE", "never")
            .args(arguments.split_whitespace())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = command.spawn().unwrap();
        // A program that fails early does not read its input.
        let _ = std::io::Write::write_all(&mut child.stdin.take().unwrap(), input);
        child.wait_with_output().unwrap()
    }

    /// Lets `ssh-keygen` sign through the agent.
    fn signs(&self, namespace: &str) -> bool {
        let arguments = format!("-Y sign -n {namespace} -f id.pub");
        self.run("ssh-keygen", &arguments, b"hello")
            .status
            .success()
    }

    fn questions(&self) -> usize {
        self.user.asked.lock().unwrap().len()
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        if let Ok(mut client) = Client::connect(&self.socket()) {
            let _ = client.stop();
        }
        let _ = self.thread.take().map(JoinHandle::join);
    }
}

fn only(purpose: &str) -> Policy {
    Policy {
        only: vec![purpose.to_owned()],
        ..Policy::default()
    }
}

#[test]
fn openssh_verifies_signatures_of_the_agent() {
    if !have_tools(&["ssh-keygen", "ssh-add"]) {
        return;
    }
    let agent = Agent::start();
    for &algorithm in SshAlgorithm::ALL {
        let key = agent.add(algorithm, Policy::default());
        let output = agent.run("ssh-keygen", "-Y sign -n file -f id.pub", b"hello");
        assert!(output.status.success(), "{algorithm}: {output:?}");
        agent.sandbox.write("sig", &output.stdout);
        let check = |data| agent.run("ssh-keygen", "-Y check-novalidate -n file -s sig", data);
        assert!(check(b"hello").status.success(), "{algorithm}");
        assert!(!check(b"changed").status.success(), "{algorithm}");
        // Signs data itself, and so also covers the older flags of RSA.
        let tested = agent.run("ssh-add", "-T id.pub", b"");
        assert!(tested.status.success(), "{algorithm}: {tested:?}");
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        agent.client().remove(&fingerprint).unwrap();
        assert!(!agent.signs("file"), "{algorithm}");
    }
}

#[test]
fn ssh_add_manages_the_agent() {
    if !have_tools(&["ssh-add"]) {
        return;
    }
    let agent = Agent::start();
    for &algorithm in SshAlgorithm::ALL {
        let key = generate(algorithm, "laptop", None).unwrap();
        agent
            .sandbox
            .write("id", key.to_openssh(LineEnding::LF).unwrap().as_bytes());
        agent
            .sandbox
            .write("id.pub", key.public_key().to_openssh().unwrap());
        let added = agent.run("ssh-add", "-c -t 600 id", b"");
        assert!(added.status.success(), "{algorithm}: {added:?}");
        let held = agent.client().status().unwrap().keys;
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].policy.approval, Approval::Ask);
        let left = held[0].policy.lifetime.unwrap().as_secs();
        assert!((590..=600).contains(&left), "{left}");
        let listed = agent.run("ssh-add", "-l", b"");
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        assert!(String::from_utf8_lossy(&listed.stdout).contains(&fingerprint));
        assert!(agent.run("ssh-add", "-d id", b"").status.success());
        assert!(agent.client().status().unwrap().keys.is_empty());
    }
}

#[test]
fn key_for_git_makes_no_other_signature() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let agent = Agent::start();
    agent.add(SshAlgorithm::default(), only("git"));
    assert!(agent.signs("git"));
    assert!(!agent.signs("file"));
    assert_eq!(agent.questions(), 0);
}

#[test]
fn user_decides_about_each_use() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let agent = Agent::start();
    let policy = Policy {
        approval: Approval::Ask,
        ..Policy::default()
    };
    agent.add(SshAlgorithm::Ed25519, policy);
    assert!(!agent.signs("git"));
    agent.user.agrees.store(true, Ordering::SeqCst);
    assert!(agent.signs("git"));
    assert!(agent.signs("git"));
    assert_eq!(agent.questions(), 3);
    let asked = agent.user.asked.lock().unwrap();
    assert_eq!(asked[0].purpose, Purpose::Signature("git".to_owned()));
    assert_eq!(asked[0].key, "laptop");
    assert!(!asked[0].forwarded);
    #[cfg(target_os = "linux")]
    assert_eq!(asked[0].program.as_deref(), Some("ssh-keygen"));
}

#[test]
fn answer_holds_for_the_chosen_time() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let agent = Agent::start();
    let policy = |time| Policy {
        approval: Approval::Remember(time),
        ..Policy::default()
    };
    // A refusal is not remembered.
    agent.add(SshAlgorithm::Ed25519, policy(Duration::from_secs(600)));
    assert!(!agent.signs("git"));
    agent.user.agrees.store(true, Ordering::SeqCst);
    assert!(agent.signs("git"));
    assert!(agent.signs("git"));
    assert_eq!(agent.questions(), 2);
    agent.add(SshAlgorithm::Ed25519, policy(Duration::ZERO));
    assert!(agent.signs("git"));
    assert!(agent.signs("git"));
    assert_eq!(agent.questions(), 4);
}

#[test]
fn key_disappears_when_its_time_is_over() {
    let agent = Agent::start();
    let policy = Policy {
        lifetime: Some(Duration::from_secs(1)),
        ..Policy::default()
    };
    agent.add(SshAlgorithm::Ed25519, policy);
    assert_eq!(agent.client().status().unwrap().keys.len(), 1);
    std::thread::sleep(Duration::from_millis(1100));
    assert!(agent.client().status().unwrap().keys.is_empty());
}

#[test]
fn locked_agent_neither_signs_nor_tells_its_keys() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let agent = Agent::start();
    agent.add(SshAlgorithm::Ed25519, Policy::default());
    let (right, wrong) = (SecretString::from("secret"), SecretString::from("guess"));
    let mut client = agent.client();
    client.lock(&right).unwrap();
    let status = client.status().unwrap();
    assert!(status.locked && status.keys.is_empty());
    assert!(!agent.signs("git"));
    let key = generate(SshAlgorithm::Ed25519, "", None).unwrap();
    assert!(client.add_ssh("id", &key, Policy::default()).is_err());
    assert!(client.unlock(&wrong).is_err());
    assert!(!agent.signs("git"));
    client.unlock(&right).unwrap();
    assert!(agent.signs("git"));
}

#[test]
fn openpgp_key_signs_without_handing_out_its_passphrase() {
    let agent = Agent::start();
    let store = km_pgp::store::KeyStore::new(agent.sandbox.path().join("openpgp"));
    let (right, wrong) = (SecretString::from("secret"), SecretString::from("guess"));
    let id = store
        .generate(PgpProfile::default(), "Me", None, Some(&right))
        .unwrap()
        .info
        .fingerprint;
    let mut client = agent.client();
    let refused = client.add_pgp(&id, Some(&wrong), Policy::default());
    assert!(matches!(refused, Err(ClientError::Refused(_))));
    assert!(client.add_pgp(&id, Some(&right), only("git")).is_err());
    client
        .add_pgp(&id, Some(&right), Policy::default())
        .unwrap();
    let signature = client.sign_pgp(&id, b"hello").unwrap();
    let keys = [store.public_key(&id).unwrap()];
    let check = |data: &'static [u8]| {
        let checked = km_pgp::message::verify(signature.as_bytes(), || Ok(data), &keys);
        checked.unwrap()[0].verdict.clone()
    };
    assert_eq!(check(b"hello"), km_pgp::message::Verdict::Valid);
    assert_eq!(check(b"changed"), km_pgp::message::Verdict::Invalid);
}

#[test]
fn second_agent_does_not_replace_the_first() {
    let agent = Agent::start();
    let user = Arc::new(User::default());
    let error = server::run(&agent.socket(), PathBuf::new(), user, || {}).unwrap_err();
    assert!(matches!(error, server::ServeError::AlreadyRunning));
    agent.client().status().unwrap();
}

#[test]
fn agent_refuses_a_directory_that_others_can_open() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let user = Arc::new(User::default());
    let error = server::run(&dir.path().join("sock"), PathBuf::new(), user, || {}).unwrap_err();
    assert!(matches!(error, server::ServeError::Exposed(_)), "{error}");
}

#[test]
fn stopped_agent_removes_its_socket() {
    let mut agent = Agent::start();
    agent.client().stop().unwrap();
    agent.thread.take().unwrap().join().unwrap();
    assert!(!agent.socket().exists());
    let error = Client::connect(&agent.socket()).unwrap_err();
    assert!(matches!(error, ClientError::NotRunning));
}

/// Logs in to a throwaway server on the loopback interface, which runs only
/// this command. Returns what the command printed.
fn log_in(agent: &Agent, options: &str, command: &str) -> Output {
    let dir = agent.sandbox.path().display().to_string();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let host = generate(SshAlgorithm::Ed25519, "", None).unwrap();
    agent
        .sandbox
        .write("host", host.to_openssh(LineEnding::LF).unwrap().as_bytes());
    let public = host.public_key().to_openssh().unwrap();
    agent
        .sandbox
        .write("known", format!("[127.0.0.1]:{port} {public}\n"));
    let config = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {dir}/host\nPidFile none\n\
         AuthorizedKeysFile {dir}/id.pub\nStrictModes no\nUsePAM no\n\
         PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
         PermitUserRC no\nForceCommand {command}\n"
    );
    agent.sandbox.write("sshd_config", config);
    let program = km_testkit::find_tool("sshd").unwrap();
    let mut server = std::process::Command::new(program.canonicalize().unwrap())
        .args(["-D", "-e", "-f", &format!("{dir}/sshd_config")])
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(std::time::Instant::now() < deadline, "sshd did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    let arguments = format!(
        "-F none {options} -p {port} -o BatchMode=yes -o UserKnownHostsFile={dir}/known \
         -o GlobalKnownHostsFile=/dev/null 127.0.0.1"
    );
    let output = agent.run("ssh", &arguments, b"");
    server.kill().unwrap();
    server.wait().unwrap();
    output
}

#[test]
fn key_logs_in_only_when_that_is_its_purpose() {
    if !have_tools(&["ssh", "sshd"]) {
        return;
    }
    let agent = Agent::start();
    let mut policy = only("login");
    policy.approval = Approval::Ask;
    agent.user.agrees.store(true, Ordering::SeqCst);
    agent.add(SshAlgorithm::default(), policy);
    let output = log_in(&agent, "", "echo welcome");
    assert_eq!(output.stdout, b"welcome\n", "{output:?}");
    let asked = agent.user.asked.lock().unwrap().clone();
    assert!(matches!(asked[0].purpose, Purpose::Login(_)), "{asked:?}");
    assert!(!asked[0].forwarded);
    agent.client().remove(&asked[0].fingerprint).unwrap();
    agent.add(SshAlgorithm::default(), only("git"));
    assert!(!log_in(&agent, "", "echo welcome").status.success());
}

#[test]
fn other_computer_may_sign_through_us_but_not_change_the_agent() {
    if !have_tools(&["ssh", "sshd", "ssh-add", "ssh-keygen"]) {
        return;
    }
    let agent = Agent::start();
    agent.user.agrees.store(true, Ordering::SeqCst);
    let policy = Policy {
        approval: Approval::Ask,
        ..Policy::default()
    };
    agent.add(SshAlgorithm::default(), policy);
    let tool = |name| km_testkit::find_tool(name).unwrap().display().to_string();
    let command = format!(
        "{add} -D; echo hello | {keygen} -Y sign -n file -f {dir}/id.pub",
        add = tool("ssh-add"),
        keygen = tool("ssh-keygen"),
        dir = agent.sandbox.path().display(),
    );
    let output = log_in(&agent, "-A", &command);
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("BEGIN SSH SIGNATURE"), "{output:?}");
    let asked = agent.user.asked.lock().unwrap().clone();
    let forwarded: Vec<_> = asked.iter().map(|request| request.forwarded).collect();
    assert_eq!(forwarded, [false, true], "{asked:?}");
    assert_eq!(agent.client().status().unwrap().keys.len(), 1);
}
