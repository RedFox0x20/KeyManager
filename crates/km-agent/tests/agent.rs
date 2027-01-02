//! Runs the agent with the programs of OpenSSH and git as its clients.
#![cfg(unix)]
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_agent::cards::ReadCards;
use km_agent::client::{Client, ClientError};
use km_agent::devices;
use km_agent::policy::{Approval, Approver, CannotAsk, Policy, Purpose, Request};
use km_agent::server::{self, Offer, Preferences, ReadOffers, Setup};
use km_core::algorithm::{PgpProfile, SshAlgorithm};
use km_hardware::card::{
    self, CardAlgorithm, CardError, CardSource, NewCardKey, OpenCard, Pin, PinKind,
};
use km_hardware::simulation::SimulatedCards;
use km_pgp::store::KeyStore;
use km_ssh::key::generate;
use km_testkit::{Sandbox, have_recent_tools, have_tools, skip};
use secrecy::SecretString;
use ssh_key::{HashAlg, LineEnding, PrivateKey};
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

/// Answers every question the same way and remembers the questions.
#[derive(Default)]
struct User {
    agrees: AtomicBool,
    asked: Mutex<Vec<Request>>,
    /// What to type for passphrases, one after the other.
    types: Mutex<Vec<&'static str>>,
    /// Which passphrases were asked for, and whether the one before was wrong.
    unlocked: Mutex<Vec<(Request, bool)>>,
    absent: AtomicBool,
    /// Whether no window opens, although there is a display.
    fails: AtomicBool,
    /// The names of keys that signed with SHA-1.
    outdated: Mutex<Vec<String>>,
}

impl User {
    fn show(&self) -> Result<(), CannotAsk> {
        if self.absent.load(Ordering::SeqCst) {
            Err(CannotAsk::Nowhere)
        } else if self.fails.load(Ordering::SeqCst) {
            Err(CannotAsk::Failed)
        } else {
            Ok(())
        }
    }
}

impl Approver for User {
    fn approve(&self, request: &Request) -> Result<bool, CannotAsk> {
        self.show()?;
        self.asked.lock().unwrap().push(request.clone());
        Ok(self.agrees.load(Ordering::SeqCst))
    }

    fn passphrase(
        &self,
        request: &Request,
        wrong: bool,
    ) -> Result<Option<SecretString>, CannotAsk> {
        self.show()?;
        self.unlocked.lock().unwrap().push((request.clone(), wrong));
        let mut types = self.types.lock().unwrap();
        Ok((!types.is_empty()).then(|| types.remove(0).into()))
    }

    fn signed_with_sha1(&self, key: &str, purpose: &Purpose) {
        assert!(matches!(purpose, Purpose::Login(_)));
        self.outdated.lock().unwrap().push(key.to_owned());
    }

    fn can_ask(&self) -> bool {
        !self.absent.load(Ordering::SeqCst)
    }
}

/// What the agent has to work with, besides its own keys.
#[derive(Default)]
struct Extras {
    others: Vec<PathBuf>,
    offers: Vec<Offer>,
    /// Finds offers that change, in place of those above.
    find: Option<ReadOffers>,
    devices: Option<devices::Setup>,
    cards: Option<ReadCards>,
}

struct Agent {
    sandbox: Sandbox,
    user: Arc<User>,
    thread: Option<JoinHandle<()>>,
}

impl Agent {
    fn start() -> Self {
        Self::start_with(|_| Vec::new())
    }

    /// Starts it together with other agents, which `prepare` starts.
    fn start_with(prepare: impl FnOnce(&Sandbox) -> Vec<PathBuf>) -> Self {
        Self::start_as(prepare, Preferences::default())
    }

    /// By default, the preferences leave the logind of the developer alone.
    fn start_as(prepare: impl FnOnce(&Sandbox) -> Vec<PathBuf>, preferences: Preferences) -> Self {
        let prepare = |sandbox: &Sandbox| Extras {
            others: prepare(sandbox),
            ..Extras::default()
        };
        Self::launch(prepare, preferences)
    }

    /// Starts it with keys that it only knows.
    fn offering(prepare: impl FnOnce(&Sandbox) -> Vec<Offer>) -> Self {
        let prepare = |sandbox: &Sandbox| Extras {
            offers: prepare(sandbox),
            ..Extras::default()
        };
        Self::launch(prepare, Preferences::default())
    }

    /// Starts it with the help of OpenSSH for devices, which sees `environment`.
    fn with_devices(environment: &str) -> Self {
        let prepare = |sandbox: &Sandbox| {
            let program = sandbox.path().join("ssh-agent");
            let script = format!("#!/bin/sh\n{environment} exec ssh-agent \"$@\"\n");
            sandbox.write("ssh-agent", script);
            let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
            std::fs::set_permissions(&program, mode).unwrap();
            Extras {
                devices: Some(devices::Setup {
                    program,
                    directory: sandbox.path().join("run/devices"),
                    provider: std::env::var("KM_SK_DUMMY").ok(),
                }),
                ..Extras::default()
            }
        };
        Self::launch(prepare, Preferences::default())
    }

    fn launch(prepare: impl FnOnce(&Sandbox) -> Extras, preferences: Preferences) -> Self {
        let sandbox = Sandbox::new();
        let Extras {
            others,
            offers,
            find,
            devices,
            cards,
        } = prepare(&sandbox);
        let user = Arc::new(User::default());
        let (sender, ready) = mpsc::channel();
        let socket = sandbox.path().join("run/agent.sock");
        let keys = sandbox.path().join("openpgp");
        let ssh = km_ssh::store::KeyStore::new(sandbox.path().join("ssh"));
        let approver = Arc::clone(&user);
        let thread = std::thread::spawn(move || {
            let read = Box::new(move || preferences);
            let ready = || sender.send(()).unwrap();
            let setup = Setup {
                socket,
                passed: None,
                openpgp: keys,
                others,
                offers: find.unwrap_or_else(|| Box::new(move || offers.clone())),
                files: Box::new(move || {
                    let keys = ssh.list().unwrap().into_iter();
                    keys.filter(|key| key.path.exists())
                        .map(|key| (key.fingerprint, key.path))
                        .collect()
                }),
                devices,
                cards,
                gnupg: None,
                approver,
                preferences: read,
            };
            server::run(setup, ready).unwrap();
        });
        // It waits for the disk, which can take long while that is busy.
        ready.recv_timeout(Duration::from_secs(60)).unwrap();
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
        self.client()
            .add_ssh("id", &key, None, policy, None)
            .unwrap();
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

    /// Whether the user was told each time that the passphrase was wrong.
    fn unlocked(&self) -> Vec<bool> {
        let unlocked = self.user.unlocked.lock().unwrap();
        unlocked.iter().map(|(_, wrong)| *wrong).collect()
    }

    fn types(&self, passphrases: &[&'static str]) {
        self.user.types.lock().unwrap().extend(passphrases);
    }

    /// Creates an OpenPGP key whose passphrase is `secret`.
    fn generate_pgp(&self) -> String {
        generate_pgp(&self.sandbox)
    }

    fn is_waiting(&self) -> bool {
        self.client().status().unwrap().keys[0].waiting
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

fn generate_pgp(sandbox: &Sandbox) -> String {
    let store = km_pgp::store::KeyStore::new(sandbox.path().join("openpgp"));
    let passphrase = SecretString::from("secret");
    let entry = store.generate(PgpProfile::default(), "Me", None, Some(&passphrase));
    entry.unwrap().info.fingerprint
}

/// Writes a key whose passphrase is `secret`, and its public key.
fn write_locked(sandbox: &Sandbox) -> (PathBuf, PrivateKey) {
    let passphrase = SecretString::from("secret");
    let locked = generate(SshAlgorithm::Ed25519, "laptop", Some(&passphrase)).unwrap();
    let text = locked.to_openssh(LineEnding::LF).unwrap();
    let file = sandbox.write("id", text.as_bytes());
    sandbox.write("id.pub", locked.public_key().to_openssh().unwrap());
    let key = km_ssh::key::unlock(text.as_bytes(), Some(&passphrase)).unwrap();
    (file, key)
}

fn offer_locked(sandbox: &Sandbox) -> Vec<Offer> {
    let (file, key) = write_locked(sandbox);
    vec![Offer::Ssh {
        name: "laptop".to_owned(),
        file,
        public_key: key.public_key().to_openssh().unwrap(),
        certificate: None,
    }]
}

fn short(time: u64) -> Policy {
    Policy {
        lifetime: Some(Duration::from_secs(time)),
        ..Policy::default()
    }
}

/// Asks at the first use.
fn first(time: u64) -> Policy {
    Policy {
        approval: Approval::FIRST,
        ..short(time)
    }
}

fn setup_at(socket: PathBuf) -> Setup {
    Setup {
        socket,
        passed: None,
        openpgp: PathBuf::new(),
        others: Vec::new(),
        offers: Box::new(Vec::new),
        files: Box::new(Vec::new),
        devices: None,
        cards: None,
        gnupg: None,
        approver: Arc::new(User::default()),
        preferences: Box::new(Preferences::default),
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
    if !have_recent_tools(&["ssh-keygen", "ssh-add"]) {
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
    if !have_recent_tools(&["ssh-add"]) {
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
        assert_eq!(
            agent.client().status().unwrap().keys,
            [] as [km_agent::client::HeldKey; 0]
        );
    }
}

#[test]
fn key_for_git_makes_no_other_signature() {
    if !have_recent_tools(&["ssh-keygen"]) {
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
fn key_that_is_added_again_keeps_its_limits() {
    if !have_tools(&["ssh-add", "ssh-keygen", "id"]) {
        return;
    }
    let agent = Agent::start();
    // Writes the key to a file, from which `ssh-add` takes it.
    write_certified(&agent, SshAlgorithm::Ed25519);
    let text = std::fs::read(agent.sandbox.path().join("id")).unwrap();
    let key = PrivateKey::from_openssh(&text).unwrap();
    let policy = Policy {
        approval: Approval::Ask,
        lifetime: Some(Duration::from_secs(600)),
        ..only("git")
    };
    let add = |policy| {
        agent
            .client()
            .add_ssh("id", &key, None, policy, None)
            .unwrap();
    };
    add(policy);
    let added = agent.run("ssh-add", "-t 5000 id", b"");
    assert!(added.status.success(), "{added:?}");
    let held = agent.client().status().unwrap().keys;
    // The key and its certificate.
    assert_eq!(held.len(), 2, "{held:?}");
    for key in held {
        assert_eq!(key.policy.approval, Approval::Ask);
        assert_eq!(key.policy.only, ["git"]);
        assert!(key.policy.lifetime.unwrap() <= Duration::from_secs(600));
    }
    // Our own client can lift them.
    add(Policy::default());
    let held = agent.client().status().unwrap().keys;
    assert_eq!(held[0].policy, Policy::default());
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
    assert_eq!(
        agent.client().status().unwrap().keys,
        [] as [km_agent::client::HeldKey; 0]
    );
}

#[test]
fn usual_time_applies_to_keys_that_come_without_one() {
    if !have_tools(&["ssh-add"]) {
        return;
    }
    let preferences = Preferences {
        lifetime: Some(Duration::from_secs(1000)),
        ..Preferences::default()
    };
    let agent = Agent::start_as(|_| Vec::new(), preferences);
    let key = generate(SshAlgorithm::Ed25519, "laptop", None).unwrap();
    agent
        .sandbox
        .write("id", key.to_openssh(LineEnding::LF).unwrap());
    let left = |arguments: &str| {
        let added = agent.run("ssh-add", arguments, b"");
        assert!(added.status.success(), "{added:?}");
        let held = agent.client().status().unwrap().keys;
        held[0].policy.lifetime.map(|time| time.as_secs())
    };
    assert!(matches!(left("id"), Some(990..=1000)));
    assert!(matches!(left("-t 5000 id"), Some(4990..=5000)));
    // Our own programs decide themselves.
    agent.add(SshAlgorithm::Ed25519, Policy::default());
    let held = agent.client().status().unwrap().keys;
    assert_eq!(held[1].policy.lifetime, None);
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
    assert!(
        client
            .add_ssh("id", &key, None, Policy::default(), None)
            .is_err()
    );
    let error = client.unlock(&wrong).unwrap_err();
    assert!(matches!(error, ClientError::WrongSecret(_)), "{error}");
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
    assert!(matches!(refused, Err(ClientError::WrongSecret(_))));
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
fn openpgp_key_logs_in_with_its_subkey() {
    if !have_tools(&["ssh", "sshd", "ssh-add"]) {
        return;
    }
    for profile in [PgpProfile::default(), PgpProfile::GnupgCompatible] {
        let agent = Agent::start();
        let store = km_pgp::store::KeyStore::new(agent.sandbox.path().join("openpgp"));
        let key = store.generate(profile, "Me", None, None).unwrap();
        let id = key.info.fingerprint;
        let mut client = agent.client();
        client.add_pgp(&id, None, Policy::default()).unwrap();
        assert!(!agent.run("ssh-add", "-L", b"").status.success());
        assert!(store.export_login(&id).is_err());
        let add = |key: &mut _, password: &_| km_pgp::edit::add_login_subkey(key, password, None);
        store.edit(&id, None, add).unwrap();
        client.add_pgp(&id, None, Policy::default()).unwrap();
        let public = store.export_login(&id).unwrap();
        assert_eq!(agent.run("ssh-add", "-L", b"").stdout, public.as_bytes());
        agent.sandbox.write("id.pub", public);
        let output = log_in(&agent, "", "echo welcome");
        assert_eq!(output.stdout, b"welcome\n", "{output:?}");
        let keys = client.status().unwrap().keys;
        assert_eq!((keys.len(), keys[0].logs_in_with.len()), (1, 1));
        // Both go together.
        client.remove(&id).unwrap();
        assert!(!agent.run("ssh-add", "-L", b"").status.success());
    }
}

#[test]
fn second_agent_does_not_replace_the_first() {
    let agent = Agent::start();
    let error = server::run(setup_at(agent.socket()), || {}).unwrap_err();
    assert!(matches!(error, server::ServeError::AlreadyRunning));
    agent.client().status().unwrap();
}

#[test]
fn agent_refuses_a_directory_that_others_can_open() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let error = server::run(setup_at(dir.path().join("sock")), || {}).unwrap_err();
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

/// A throwaway server on the loopback interface, which runs only one command.
/// The file `known` names its key.
struct Server {
    process: std::process::Child,
    port: u16,
}

impl Server {
    /// `accepts` says in the words of `sshd_config` who may log in.
    fn start(agent: &Agent, accepts: &str, command: &str) -> Self {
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
             {accepts}\nStrictModes no\nUsePAM no\n\
             PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
             PermitUserRC no\nForceCommand {command}\n"
        );
        agent.sandbox.write("sshd_config", config);
        let program = km_testkit::find_tool("sshd").unwrap();
        let process = std::process::Command::new(program.canonicalize().unwrap())
            .args(["-D", "-e", "-f", &format!("{dir}/sshd_config")])
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let server = Self { process, port };
        wait_until("sshd", || {
            std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
        });
        server
    }

    /// Returns what the command printed.
    fn log_in(&self, agent: &Agent, options: &str) -> Output {
        let arguments = format!(
            "-F none {options} -p {port} -o BatchMode=yes -o UserKnownHostsFile={dir}/known \
             -o GlobalKnownHostsFile=/dev/null 127.0.0.1",
            port = self.port,
            dir = agent.sandbox.path().display(),
        );
        agent.run("ssh", &arguments, b"")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn wait_until(what: &str, ready: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(std::time::Instant::now() < deadline, "{what} did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Logs in once with the key in the file `id.pub`.
fn log_in(agent: &Agent, options: &str, command: &str) -> Output {
    let accepts = format!(
        "AuthorizedKeysFile {}/id.pub",
        agent.sandbox.path().display()
    );
    Server::start(agent, &accepts, command).log_in(agent, options)
}

#[test]
fn key_logs_in_only_when_that_is_its_purpose() {
    if !have_recent_tools(&["ssh", "sshd"]) {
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
fn rsa_key_logs_in_to_a_server_that_knows_only_sha1() {
    if !have_tools(&["ssh", "sshd"]) {
        return;
    }
    let agent = Agent::start();
    let accepts = format!(
        "AuthorizedKeysFile {}/id.pub\nPubkeyAcceptedAlgorithms ssh-rsa",
        agent.sandbox.path().display()
    );
    agent.user.agrees.store(true, Ordering::SeqCst);
    agent.add(SshAlgorithm::Rsa4096, first(600));
    let old = Server::start(&agent, &accepts, "echo welcome");
    let options = "-o PubkeyAcceptedAlgorithms=ssh-rsa";
    let is_told = || agent.client().status().unwrap().keys[0].sha1;
    // A better signature does not count as outdated, and needs its own answer.
    assert!(!old.log_in(&agent, "").status.success());
    assert!(!is_told());
    for _ in 0..2 {
        let output = old.log_in(&agent, options);
        assert_eq!(output.stdout, b"welcome\n", "{output:?}");
    }
    assert!(is_told());
    assert_eq!(*agent.user.outdated.lock().unwrap(), ["laptop"; 2]);
    let asked = agent.user.asked.lock().unwrap();
    assert!(asked.last().unwrap().sha1);
    assert_eq!(asked.iter().filter(|request| request.sha1).count(), 1);
}

/// The answer of the agent to a request for a signature by this key.
fn ask_to_sign(agent: &Agent, key: &PrivateKey, data: &[u8], flags: u32) -> Vec<u8> {
    use std::io::{Read as _, Write as _};
    let mut message = vec![13];
    for part in [&*key.public_key().to_bytes().unwrap(), data] {
        message.extend(u32::try_from(part.len()).unwrap().to_be_bytes());
        message.extend(part);
    }
    message.extend(flags.to_be_bytes());
    let mut stream = std::os::unix::net::UnixStream::connect(agent.socket()).unwrap();
    let length = u32::try_from(message.len()).unwrap().to_be_bytes();
    stream.write_all(&[&length[..], &message].concat()).unwrap();
    let mut length = [0; 4];
    stream.read_exact(&mut length).unwrap();
    let mut answer = vec![0; usize::try_from(u32::from_be_bytes(length)).unwrap()];
    stream.read_exact(&mut answer).unwrap();
    answer
}

#[test]
fn sha1_is_used_for_nothing_but_logins() {
    let agent = Agent::start();
    let key = agent.add(SshAlgorithm::Rsa4096, Policy::default());
    let encode = |parts: &[&[u8]]| {
        let part = |part: &&[u8]| {
            let length = u32::try_from(part.len()).unwrap().to_be_bytes();
            [&length[..], part].concat()
        };
        parts.iter().flat_map(part).collect::<Vec<u8>>()
    };
    let login = [
        encode(&[&[1; 32]]),
        vec![50],
        encode(&[b"me", b"ssh-connection", b"publickey"]),
        vec![1],
        encode(&[b"ssh-rsa", b"key"]),
    ]
    .concat();
    let git = [
        b"SSHSIG".to_vec(),
        encode(&[b"git", b"", b"sha512", &[7; 64]]),
    ]
    .concat();
    for (data, flags, signs) in [
        (&login[..], 0, true),
        (&login, 2, true),
        // Not a value that OpenSSH ever sends.
        (&login, 1, false),
        (&git, 0, false),
        (&git, 4, true),
        (b"anything", 0, false),
    ] {
        let answer = ask_to_sign(&agent, &key, data, flags);
        assert_eq!(answer[0] == 14, signs, "{flags} {data:?}");
    }
    assert_eq!(agent.user.outdated.lock().unwrap().len(), 1);
}

#[test]
fn other_computer_may_sign_through_us_but_not_change_the_agent() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-add", "ssh-keygen"]) {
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

/// Makes the files `id`, `id.pub` and `id-cert.pub`, and the authority `ca`.
fn write_certified(agent: &Agent, algorithm: SshAlgorithm) {
    let sandbox = &agent.sandbox;
    let write = |name: &str, algorithm| {
        let key = generate(algorithm, "laptop", None).unwrap();
        sandbox.write(name, key.to_openssh(LineEnding::LF).unwrap().as_bytes());
        let public = key.public_key().to_openssh().unwrap();
        sandbox.write(&format!("{name}.pub"), public);
    };
    write("id", algorithm);
    write("ca", SshAlgorithm::Ed25519);
    let user = sandbox.run_ok("id", &["-un"], b"");
    let user = String::from_utf8(user).unwrap();
    let arguments = ["-q", "-s", "ca", "-I", "badge", "-n", user.trim(), "id.pub"];
    sandbox.run_ok("ssh-keygen", &arguments, b"");
}

fn lines(output: &Output) -> usize {
    String::from_utf8_lossy(&output.stdout).lines().count()
}

#[test]
fn ssh_add_manages_certificates() {
    if !have_recent_tools(&["ssh-add", "ssh-keygen", "id"]) {
        return;
    }
    for &algorithm in SshAlgorithm::ALL {
        let agent = Agent::start();
        write_certified(&agent, algorithm);
        let complains = |output: &Output| {
            let text = String::from_utf8_lossy(&output.stderr);
            !output.status.success() || text.contains("refused") || text.contains("failed")
        };
        let added = agent.run("ssh-add", "-c id", b"");
        assert!(!complains(&added), "{algorithm}: {added:?}");
        assert_eq!(lines(&agent.run("ssh-add", "-L", b"")), 2, "{algorithm}");
        let held = agent.client().status().unwrap().keys;
        assert_eq!(held[1].certificate.as_deref(), Some("badge"));
        // The limits of the key hold for its certificate too.
        assert_eq!(held[1].policy.approval, Approval::Ask, "{algorithm}");
        agent.user.agrees.store(true, Ordering::SeqCst);
        let tested = agent.run("ssh-add", "-T id-cert.pub", b"");
        assert!(tested.status.success(), "{algorithm}: {tested:?}");
        let removed = agent.run("ssh-add", "-d id", b"");
        assert!(!complains(&removed), "{algorithm}: {removed:?}");
        assert_eq!(
            agent.client().status().unwrap().keys,
            [] as [km_agent::client::HeldKey; 0]
        );
    }
}

#[test]
fn certificate_arrives_without_its_plain_key() {
    if !have_tools(&["ssh-add", "ssh-keygen", "id"]) {
        return;
    }
    for &algorithm in SshAlgorithm::ALL {
        // The library cannot read this message, so it needs the plain key.
        if algorithm == SshAlgorithm::MlDsa44Ed25519 {
            continue;
        }
        let agent = Agent::start();
        write_certified(&agent, algorithm);
        let added = agent.run("ssh-add", "-C id", b"");
        // It ends with 1 even when the agent of OpenSSH has accepted.
        let text = String::from_utf8_lossy(&added.stderr);
        assert!(text.contains("Certificate added"), "{algorithm}: {text}");
        assert_eq!(lines(&agent.run("ssh-add", "-L", b"")), 1, "{algorithm}");
        let tested = agent.run("ssh-add", "-T id-cert.pub", b"");
        assert!(tested.status.success(), "{algorithm}: {tested:?}");
    }
}

#[test]
fn certificate_keeps_the_limits_that_came_with_it() {
    if !have_recent_tools(&["ssh-add", "ssh-keygen", "id"]) {
        return;
    }
    for &algorithm in SshAlgorithm::ALL {
        let agent = Agent::start();
        write_certified(&agent, algorithm);
        let limits = |index: usize| {
            let policy = agent.client().status().unwrap().keys[index].policy.clone();
            (policy.approval, policy.lifetime.map(|time| time.as_secs()))
        };
        agent.run("ssh-add", "-k id", b"");
        assert_eq!(limits(0), (Approval::Always, None), "{algorithm}");
        let added = agent.run("ssh-add", "-C -c -t 1000 id", b"");
        let text = String::from_utf8_lossy(&added.stderr);
        assert!(text.contains("Certificate added"), "{algorithm}: {text}");
        let (approval, lifetime) = limits(1);
        assert_eq!(approval, Approval::Ask, "{algorithm}");
        assert!(lifetime.is_some_and(|time| time <= 1000), "{algorithm}");
        // The limits of the key itself count as well.
        agent.run("ssh-add", "-D", b"");
        agent.run("ssh-add", "-k -c -t 1000 id", b"");
        agent.run("ssh-add", "-C -t 2000 id", b"");
        let (approval, lifetime) = limits(1);
        assert_eq!(approval, Approval::Ask, "{algorithm}");
        // The library can read the other messages, and that program has the key.
        if algorithm == SshAlgorithm::MlDsa44Ed25519 {
            assert!(lifetime.is_some_and(|time| time <= 1000), "{lifetime:?}");
        }
    }
}

#[test]
fn certificate_in_the_agent_logs_in() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen", "id"]) {
        return;
    }
    let agent = Agent::start();
    write_certified(&agent, SshAlgorithm::default());
    let read = |name| std::fs::read_to_string(agent.sandbox.path().join(name)).unwrap();
    let key = PrivateKey::from_openssh(read("id")).unwrap();
    let certificate = read("id-cert.pub");
    let accepts = format!(
        "AuthorizedKeysFile none\nTrustedUserCAKeys {}/ca.pub",
        agent.sandbox.path().display()
    );
    let server = Server::start(&agent, &accepts, "echo welcome");
    let mut client = agent.client();
    let mut add = |certificate, policy| {
        client
            .add_ssh("id", &key, certificate, policy, None)
            .unwrap();
    };
    add(Some(certificate.as_str()), Policy::default());
    let output = server.log_in(&agent, "");
    assert_eq!(output.stdout, b"welcome\n", "{output:?}");
    // New limits replace those of the certificate as well.
    add(Some(certificate.as_str()), only("git"));
    assert!(!server.log_in(&agent, "").status.success());
    add(None, Policy::default());
    assert_eq!(agent.client().status().unwrap().keys.len(), 1);
}

#[test]
fn certificate_for_another_key_is_refused() {
    if !have_tools(&["ssh-keygen", "id"]) {
        return;
    }
    let agent = Agent::start();
    write_certified(&agent, SshAlgorithm::Ed25519);
    let file = agent.sandbox.path().join("id-cert.pub");
    let certificate = std::fs::read_to_string(file).unwrap();
    let key = generate(SshAlgorithm::Ed25519, "", None).unwrap();
    let mut client = agent.client();
    let added = client.add_ssh("id", &key, Some(&certificate), Policy::default(), None);
    assert!(matches!(added, Err(ClientError::Refused(_))), "{added:?}");
}

/// The agent of OpenSSH, which ends with this value.
struct OpenSshAgent {
    process: std::process::Child,
    socket: PathBuf,
}

impl OpenSshAgent {
    fn start(sandbox: &Sandbox) -> Self {
        let socket = sandbox.path().join("other.sock");
        let mut command = sandbox.command("ssh-agent");
        if let Some(provider) = std::env::var_os("KM_SK_DUMMY") {
            command.arg("-P").arg(provider);
        }
        let process = command.arg("-D").arg("-a").arg(&socket);
        let process = process.stdout(std::process::Stdio::null()).spawn().unwrap();
        let agent = Self { process, socket };
        wait_until("ssh-agent", || agent.socket.exists());
        agent
    }
}

impl Drop for OpenSshAgent {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Our agent together with that of OpenSSH.
fn joined() -> (OpenSshAgent, Agent) {
    let mut other = None;
    let agent = Agent::start_with(|sandbox| {
        let started = other.insert(OpenSshAgent::start(sandbox));
        vec![started.socket.clone(), sandbox.path().join("missing.sock")]
    });
    (other.unwrap(), agent)
}

/// Makes a key that only the other agent has. The file `id.pub` names it.
fn give(other: &OpenSshAgent, agent: &Agent, algorithm: SshAlgorithm) -> PrivateKey {
    let key = generate(algorithm, "elsewhere", None).unwrap();
    let sandbox = &agent.sandbox;
    sandbox.write("id", key.to_openssh(LineEnding::LF).unwrap().as_bytes());
    sandbox.write("id.pub", key.public_key().to_openssh().unwrap());
    let mut add = sandbox.command("ssh-add");
    let add = add.env("SSH_AUTH_SOCK", &other.socket).args(["-q", "id"]);
    assert!(add.status().unwrap().success());
    // Or else `ssh-keygen` would do without an agent.
    std::fs::remove_file(sandbox.path().join("id")).unwrap();
    key
}

const AGENT_TOOLS: [&str; 5] = ["ssh", "sshd", "ssh-agent", "ssh-add", "ssh-keygen"];

#[test]
fn keys_of_another_agent_are_offered_too() {
    if !have_recent_tools(&AGENT_TOOLS) {
        return;
    }
    let (other, agent) = joined();
    for &algorithm in SshAlgorithm::ALL {
        give(&other, &agent, algorithm);
        let tested = agent.run("ssh-add", "-T id.pub", b"");
        assert!(tested.status.success(), "{algorithm}: {tested:?}");
        assert!(agent.signs("git"), "{algorithm}");
        assert!(agent.run("ssh-add", "-d id", b"").status.success());
        assert!(!agent.signs("git"), "{algorithm}");
    }
    give(&other, &agent, SshAlgorithm::default());
    let output = log_in(&agent, "", "echo welcome");
    assert_eq!(output.stdout, b"welcome\n", "{output:?}");
    let mut client = agent.client();
    let status = client.status().unwrap();
    assert_eq!(status.keys, [] as [km_agent::client::HeldKey; 0]);
    let counts: Vec<_> = status.others.iter().map(|other| other.keys).collect();
    assert_eq!(counts, [Some(1), None]);
    client.leave(&other.socket).unwrap();
    assert!(!agent.signs("git"));
    client.join(&other.socket).unwrap();
    client.join(&agent.socket()).unwrap();
    assert_eq!(client.status().unwrap().others.len(), 2);
    assert!(agent.signs("git"));
    let password = SecretString::from("secret");
    client.lock(&password).unwrap();
    assert!(!agent.signs("git"));
    assert_eq!(
        client.status().unwrap().others,
        [] as [km_agent::client::OtherAgent; 0]
    );
    client.unlock(&password).unwrap();
    assert!(agent.run("ssh-add", "-D", b"").status.success());
    assert!(!agent.signs("git"));
}

#[test]
fn another_agent_with_the_same_key_does_not_undo_a_limit() {
    if !have_tools(&AGENT_TOOLS) {
        return;
    }
    let (other, agent) = joined();
    let key = give(&other, &agent, SshAlgorithm::Ed25519);
    let mut policy = only("git");
    policy.approval = Approval::Ask;
    agent
        .client()
        .add_ssh("id", &key, None, policy, None)
        .unwrap();
    assert_eq!(lines(&agent.run("ssh-add", "-L", b"")), 1);
    assert!(!agent.signs("file"));
    assert!(!agent.signs("git"), "the user refused");
    agent.user.agrees.store(true, Ordering::SeqCst);
    assert!(agent.signs("git"));
}

#[test]
fn other_agent_learns_for_whom_a_connection_is() {
    if !have_tools(&AGENT_TOOLS) {
        return;
    }
    let (other, agent) = joined();
    let key = generate(SshAlgorithm::Ed25519, "", None).unwrap();
    let sandbox = &agent.sandbox;
    sandbox.write("id", key.to_openssh(LineEnding::LF).unwrap().as_bytes());
    sandbox.write("id.pub", key.public_key().to_openssh().unwrap());
    let accepts = format!("AuthorizedKeysFile {}/id.pub", sandbox.path().display());
    let server = Server::start(&agent, &accepts, "echo welcome");
    let wrong = generate(SshAlgorithm::Ed25519, "", None).unwrap();
    let wrong = wrong.public_key().to_openssh().unwrap();
    sandbox.write("wrong", format!("example.org {wrong}\n"));
    let add = |arguments: &str| {
        let mut command = sandbox.command("ssh-add");
        let command = command.env("SSH_AUTH_SOCK", &other.socket);
        let output = command.args(arguments.split(' ')).output().unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    add("-H wrong -h example.org id");
    assert_eq!(
        agent.client().status().unwrap().keys,
        [] as [km_agent::client::HeldKey; 0]
    );
    assert!(!server.log_in(&agent, "").status.success());
    assert!(agent.run("ssh-add", "-D", b"").status.success());
    let place = format!("[127.0.0.1]:{}", server.port);
    add(&format!("-H known -h {place} id"));
    let output = server.log_in(&agent, "");
    assert_eq!(output.stdout, b"welcome\n", "{output:?}");
}

/// Writes the key `id` and starts a server that accepts it.
fn server_for_id(agent: &Agent, command: &str) -> Server {
    let key = generate(SshAlgorithm::default(), "", None).unwrap();
    let sandbox = &agent.sandbox;
    sandbox.write("id", key.to_openssh(LineEnding::LF).unwrap().as_bytes());
    sandbox.write("id.pub", key.public_key().to_openssh().unwrap());
    let accepts = format!("AuthorizedKeysFile {}/id.pub", sandbox.path().display());
    Server::start(agent, &accepts, command)
}

#[test]
fn key_with_a_destination_logs_in_only_there() {
    if !have_recent_tools(&AGENT_TOOLS) {
        return;
    }
    let agent = Agent::start();
    let server = server_for_id(&agent, "echo welcome");
    let sandbox = &agent.sandbox;
    let wrong = generate(SshAlgorithm::Ed25519, "", None).unwrap();
    let wrong = wrong.public_key().to_openssh().unwrap();
    sandbox.write("wrong", format!("example.org {wrong}\n"));
    let add = |arguments: &str| {
        let added = agent.run("ssh-add", arguments, b"");
        assert!(added.status.success(), "{added:?}");
        assert_eq!(agent.client().status().unwrap().keys.len(), 1);
    };
    add("-H wrong -h example.org id");
    assert!(!server.log_in(&agent, "").status.success());
    assert!(!agent.signs("git"), "that is not a login");
    let place = format!("[127.0.0.1]:{}", server.port);
    agent.user.agrees.store(true, Ordering::SeqCst);
    add(&format!("-c -H known -h {place} id"));
    let output = server.log_in(&agent, "");
    assert_eq!(output.stdout, b"welcome\n", "{output:?}");
    let asked = agent.user.asked.lock().unwrap().clone();
    assert_eq!(asked[0].host.as_deref(), Some(&*place), "{asked:?}");
    // Added again without the limit, as `AddKeysToAgent` does.
    add("id");
    assert!(!agent.signs("git"));
    add(&format!("-H known -h nobody@{place} id"));
    assert!(!server.log_in(&agent, "").status.success());
}

#[test]
fn key_with_a_destination_goes_no_further() {
    if !have_recent_tools(&AGENT_TOOLS) {
        return;
    }
    let agent = Agent::start();
    let list = km_testkit::find_tool("ssh-add").unwrap();
    let server = server_for_id(&agent, &format!("{} -L || true", list.display()));
    let place = format!("[127.0.0.1]:{}", server.port);
    let seen_there = || {
        let output = server.log_in(&agent, "-A");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8_lossy(&output.stdout).contains("ssh-")
    };
    assert!(agent.run("ssh-add", "id", b"").status.success());
    assert!(seen_there());
    agent.run("ssh-add", "-D", b"");
    let added = agent.run("ssh-add", &format!("-H known -h {place} id"), b"");
    assert!(added.status.success(), "{added:?}");
    assert!(!seen_there());
}

#[test]
fn other_computers_cannot_send_long_messages() {
    use std::io::{Read as _, Write as _};
    let agent = Agent::start();
    let length = |length: usize| u32::try_from(length).unwrap().to_be_bytes();
    let forward = |stream: &mut std::os::unix::net::UnixStream| {
        // Without the details, it counts as another computer.
        let name = b"session-bind@openssh.com";
        let message = [&[27][..], &length(name.len()), name].concat();
        stream.write_all(&length(message.len())).unwrap();
        stream.write_all(&message).unwrap();
        let mut answer = [0; 5];
        stream.read_exact(&mut answer).unwrap();
    };
    for (forwarded, size, accepted) in [
        (false, 256 * 1024 + 1, true),
        (true, 256 * 1024 + 1, false),
        (true, 256 * 1024, true),
    ] {
        let mut stream = std::os::unix::net::UnixStream::connect(agent.socket()).unwrap();
        if forwarded {
            forward(&mut stream);
        }
        // An unknown message, which gets an answer when it has been read.
        let _ = stream.write_all(&length(size));
        let _ = stream.write_all(&vec![255; size]);
        let answered = stream.read_exact(&mut [0; 5]).is_ok();
        assert_eq!(answered, accepted, "{forwarded} {size}");
    }
}

#[test]
fn agent_tells_its_extensions() {
    if !have_recent_tools(&["ssh-add"]) {
        return;
    }
    let output = Agent::start().run("ssh-add", "-Q", b"");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(text.contains("session-bind@openssh.com"), "{output:?}");
}

#[test]
fn security_key_is_left_to_an_agent_that_can_use_it() {
    let Some(provider) = library("KM_SK_DUMMY") else {
        return;
    };
    if !have_tools(&AGENT_TOOLS) {
        return;
    }
    let (other, agent) = joined();
    let run = |tool: &str, arguments: &[&str]| {
        let mut command = agent.sandbox.command(tool);
        command
            .env("SSH_AUTH_SOCK", agent.socket())
            .env("SSH_SK_PROVIDER", &provider)
            .args(arguments)
            .output()
            .unwrap()
    };
    let generate = ["-q", "-t", "ed25519-sk", "-N", "", "-f", "id_sk"];
    let made = run("ssh-keygen", &generate);
    assert!(made.status.success(), "{made:?}");
    let added = run("ssh-add", &["id_sk"]);
    assert!(added.status.success(), "{added:?}");
    assert_eq!(
        agent.client().status().unwrap().keys,
        [] as [km_agent::client::HeldKey; 0]
    );
    let tested = run("ssh-add", &["-T", "id_sk.pub"]);
    assert!(tested.status.success(), "{tested:?}");
    // Without help, a key that can never sign must not seem to be added.
    agent.client().leave(&other.socket).unwrap();
    assert!(!run("ssh-add", &["id_sk"]).status.success());
}

/// A library that a test needs. `variable` names it.
fn library(variable: &str) -> Option<String> {
    let library = std::env::var(variable).ok();
    let required = std::env::var_os("KM_REQUIRE_INTEROP").is_some_and(|value| value == "1");
    assert!(library.is_some() || !required, "{variable} is not set");
    if library.is_none() {
        skip(&format!("{variable} is not set"));
    }
    library
}

/// Starts an agent that uses a security key in software, whose key is in the
/// file `id_sk`.
fn with_security_key() -> Option<Agent> {
    let provider = library("KM_SK_DUMMY")?;
    if !have_tools(&AGENT_TOOLS) {
        return None;
    }
    let agent = Agent::with_devices("");
    let generate = ["-q", "-t", "ed25519-sk", "-N", "", "-f", "id_sk"];
    let mut command = agent.sandbox.command("ssh-keygen");
    let made = command
        .env("SSH_SK_PROVIDER", provider)
        .args(generate)
        .output();
    assert!(made.unwrap().status.success());
    Some(agent)
}

fn sign_with(agent: &Agent, key: &str, namespace: &str) -> Output {
    let arguments = format!("-Y sign -n {namespace} -f {key}");
    agent.run("ssh-keygen", &arguments, b"data")
}

#[test]
fn certificate_of_a_security_key_keeps_its_limits() {
    let Some(agent) = with_security_key() else {
        return;
    };
    let provider = library("KM_SK_DUMMY").unwrap();
    let make = |kind: &str, file: &str| {
        let options = ["-q", "-t", kind, "-w", &provider, "-N", "", "-f", file];
        agent.sandbox.run_ok("ssh-keygen", &options, b"");
    };
    make("ed25519", "ca");
    make("ecdsa-sk", "id_ec");
    for file in ["id_sk", "id_ec"] {
        let public = format!("{file}.pub");
        let sign = ["-q", "-s", "ca", "-I", "badge", "-n", "me", &public];
        agent.sandbox.run_ok("ssh-keygen", &sign, b"");
        for options in ["-k", "-C -c -t 1000"] {
            let added = agent.run("ssh-add", &format!("-S {provider} {options} {file}"), b"");
            let text = String::from_utf8_lossy(&added.stderr);
            assert!(text.contains(" added: "), "{options}: {text}");
        }
        let held = agent.client().status().unwrap().keys.pop().unwrap();
        assert_eq!(held.certificate.as_deref(), Some("badge"));
        assert_eq!(held.policy.approval, Approval::Ask);
        assert!(held.policy.lifetime.is_some());
    }
}

/// Checks a signature with the program of OpenSSH.
fn is_signed(agent: &Agent, output: &Output, key: &str) -> bool {
    let public = std::fs::read_to_string(agent.sandbox.path().join(key)).unwrap();
    agent.sandbox.write("allowed", format!("me {public}"));
    agent.sandbox.write("data.sig", &output.stdout);
    let arguments = "-Y verify -n git -f allowed -I me -s data.sig";
    let checked = agent.run("ssh-keygen", arguments, b"data");
    output.status.success() && checked.status.success()
}

#[test]
fn security_key_signs_within_its_limits() {
    let Some(agent) = with_security_key() else {
        return;
    };
    let text = std::fs::read(agent.sandbox.path().join("id_sk")).unwrap();
    let key = PrivateKey::from_openssh(text).unwrap();
    let policy = Policy {
        approval: Approval::Ask,
        ..only("git")
    };
    let mut client = agent.client();
    client.add_ssh("id", &key, None, policy, None).unwrap();
    let held = client.status().unwrap().keys.remove(0);
    assert_eq!(held.device.as_deref(), Some("a security key"));

    // Refused before the device is asked.
    assert!(!sign_with(&agent, "id_sk.pub", "file").status.success());
    assert_eq!(agent.questions(), 0);
    assert!(!sign_with(&agent, "id_sk.pub", "git").status.success());
    assert_eq!(agent.questions(), 1);
    agent.user.agrees.store(true, Ordering::SeqCst);
    let output = sign_with(&agent, "id_sk.pub", "git");
    assert!(is_signed(&agent, &output, "id_sk.pub"), "{output:?}");
    assert_eq!(agent.questions(), 2);
    // Nobody else could reach the agent of OpenSSH.
    let left = std::fs::read_dir(agent.sandbox.path().join("run/devices"));
    assert_eq!(left.unwrap().count(), 0);
}

#[test]
fn ssh_add_gives_us_a_security_key() {
    let Some(agent) = with_security_key() else {
        return;
    };
    let add = |provider: &str| {
        let mut command = agent.sandbox.command("ssh-add");
        command
            .env("SSH_AUTH_SOCK", agent.socket())
            .env("SSH_SK_PROVIDER", provider)
            .args(["-c", "id_sk"]);
        command.output().unwrap()
    };
    // One that OpenSSH would not load must not seem to be added.
    assert!(!add("/tmp/other.so").status.success());
    let provider = library("KM_SK_DUMMY").unwrap();
    let added = add(&provider);
    assert!(added.status.success(), "{added:?}");
    agent.user.agrees.store(true, Ordering::SeqCst);
    let output = sign_with(&agent, "id_sk.pub", "git");
    assert!(is_signed(&agent, &output, "id_sk.pub"), "{output:?}");
    // Asked by us, and not once more by OpenSSH.
    assert_eq!(agent.questions(), 1);
    assert!(agent.run("ssh-add", "-d id_sk", b"").status.success());
    assert!(!sign_with(&agent, "id_sk.pub", "git").status.success());
}

/// Starts an agent with a PKCS#11 token in software, whose PIN is `123456`.
fn with_token() -> Option<(Agent, String)> {
    let library = library("KM_SOFTHSM")?;
    if !have_tools(&["ssh-add", "ssh-agent", "openssl", "softhsm2-util"]) {
        return None;
    }
    let agent = Agent::with_devices("SOFTHSM2_CONF=\"${0%/*}/softhsm.conf\"");
    let sandbox = &agent.sandbox;
    let tokens = sandbox.path().join("tokens");
    std::fs::create_dir(&tokens).unwrap();
    let settings = format!("directories.tokendir = {}\n", tokens.display());
    sandbox.write("softhsm.conf", settings);
    let make = "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem";
    let make: Vec<_> = make.split(' ').collect();
    sandbox.run_ok("openssl", &make, b"");
    for arguments in [
        "--init-token --free --label test --so-pin 12345678 --pin 123456",
        "--import key.pem --token test --label login --id A1 --pin 123456",
    ] {
        let mut command = sandbox.command("softhsm2-util");
        command
            .env("SOFTHSM2_CONF", sandbox.path().join("softhsm.conf"))
            .args(arguments.split(' '));
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    Some((agent, library))
}

/// Runs `ssh-add` for a token. The answer to its question is `pin`.
fn ssh_add_token(agent: &Agent, arguments: &[&str], pin: &str) -> bool {
    let askpass = agent.sandbox.path().join("askpass");
    agent
        .sandbox
        .write("askpass", format!("#!/bin/sh\necho {pin}\n"));
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(&askpass, mode).unwrap();
    let mut command = agent.sandbox.command("ssh-add");
    command
        .env("SSH_AUTH_SOCK", agent.socket())
        .env("SSH_ASKPASS", askpass)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .args(arguments);
    command.output().unwrap().status.success()
}

#[test]
fn token_signs_until_it_is_removed() {
    let Some((agent, library)) = with_token() else {
        return;
    };
    assert!(!ssh_add_token(&agent, &["-s", &library], "654321"));
    assert_eq!(
        agent.client().status().unwrap().keys,
        [] as [km_agent::client::HeldKey; 0]
    );

    assert!(ssh_add_token(&agent, &["-c", "-s", &library], "123456"));
    let held = agent.client().status().unwrap().keys.remove(0);
    assert_eq!(held.device, Some(format!("the token of {library}")));
    assert_eq!(held.policy.approval, Approval::Ask);
    let public = agent.run("ssh-add", "-L", b"").stdout;
    agent.sandbox.write("token.pub", public);
    assert!(!sign_with(&agent, "token.pub", "git").status.success());
    agent.user.agrees.store(true, Ordering::SeqCst);
    let output = sign_with(&agent, "token.pub", "git");
    assert!(is_signed(&agent, &output, "token.pub"), "{output:?}");
    assert_eq!(agent.questions(), 2);

    // Adding it again works, and lifts no limit.
    assert!(ssh_add_token(&agent, &["-s", &library], "123456"));
    let held = agent.client().status().unwrap().keys;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].policy.approval, Approval::Ask);

    assert!(ssh_add_token(&agent, &["-e", &library], ""));
    assert_eq!(
        agent.client().status().unwrap().keys,
        [] as [km_agent::client::HeldKey; 0]
    );
    assert!(!sign_with(&agent, "token.pub", "git").status.success());
}

#[test]
fn keys_of_a_token_disappear_with_the_agent_that_uses_it() {
    let Some((agent, library)) = with_token() else {
        return;
    };
    let add = || assert!(ssh_add_token(&agent, &["-s", &library], "123456"));
    let count = || agent.client().status().unwrap().keys.len();
    let kill = || {
        // Only that of this test has this directory.
        let devices = agent.sandbox.path().join("run/devices");
        agent
            .sandbox
            .run_ok("pkill", &["-KILL", "-f", devices.to_str().unwrap()], b"");
    };
    add();
    let public = agent.run("ssh-add", "-L", b"").stdout;
    agent.sandbox.write("token.pub", public);
    assert_eq!(count(), 1);
    kill();
    assert!(!sign_with(&agent, "token.pub", "git").status.success());
    assert_eq!(count(), 0);
    add();
    kill();
    // Also if nobody uses it.
    wait_until("the end of the key", || count() == 0);
}

#[test]
fn gnupg_key_logs_in_through_our_agent() {
    if !have_tools(&["ssh", "sshd", "gpg", "gpgconf", "gpg-connect-agent"]) {
        return;
    }
    let agent = Agent::start_with(|sandbox| {
        sandbox.write("gpg-agent.conf", "enable-ssh-support\n");
        let make = "--batch --passphrase= --quick-generate-key me@example.org ed25519 cert,auth";
        let make: Vec<_> = make.split_whitespace().collect();
        sandbox.run_ok("gpg", &make, b"");
        let list = ["--batch", "--with-colons", "--with-keygrip", "-K"];
        let list = String::from_utf8(sandbox.run_ok("gpg", &list, b"")).unwrap();
        let grip = list.lines().find_map(|line| line.strip_prefix("grp:"));
        sandbox.write(
            "sshcontrol",
            format!("{}\n", grip.unwrap().trim_matches(':')),
        );
        let id = list.lines().find_map(|line| line.strip_prefix("fpr:"));
        let id = format!("{}!", id.unwrap().trim_matches(':'));
        let public = sandbox.run_ok("gpg", &["--export-ssh-key", &id], b"");
        sandbox.write("id.pub", public);
        let socket = sandbox.run_ok("gpgconf", &["--list-dirs", "agent-ssh-socket"], b"");
        vec![String::from_utf8(socket).unwrap().trim().into()]
    });
    let status = agent.client().status().unwrap();
    assert_eq!(status.others[0].keys, Some(1), "{status:?}");
    assert!(agent.signs("git"));
    let output = log_in(&agent, "", "echo welcome");
    assert_eq!(output.stdout, b"welcome\n", "{output:?}");
}

#[test]
fn forgotten_key_returns_after_one_question() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let agent = Agent::start();
    let (file, key) = write_locked(&agent.sandbox);
    let policy = Policy {
        lifetime: Some(Duration::from_secs(2)),
        ..only("git")
    };
    let mut client = agent.client();
    client
        .add_ssh("id", &key, None, policy, Some(&file))
        .unwrap();
    assert!(agent.signs("git"));
    assert_eq!(agent.unlocked(), [] as [bool; 0]);
    wait_until("the time of the key is over", || agent.is_waiting());
    // The limits hold before anybody is asked.
    assert!(!agent.signs("file"));
    assert_eq!(agent.unlocked(), [] as [bool; 0]);
    agent.types(&["guess", "secret"]);
    assert!(agent.signs("git"));
    assert!(!agent.is_waiting());
    assert!(agent.signs("git"));
    assert_eq!(agent.unlocked(), [false, true]);
    assert_eq!(agent.questions(), 0);
}

#[test]
fn forgotten_key_without_a_passphrase_needs_an_approval() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let agent = Agent::start();
    let (_, key) = write_locked(&agent.sandbox);
    let text = key.to_openssh(LineEnding::LF).unwrap();
    let file = agent.sandbox.write("open", text.as_bytes());
    let mut client = agent.client();
    client
        .add_ssh("id", &key, None, short(1), Some(&file))
        .unwrap();
    assert!(agent.signs("git"));
    assert_eq!(agent.questions(), 0);
    wait_until("the time of the key is over", || agent.is_waiting());
    // The user says no, and the next program must ask again.
    assert!(!agent.signs("git"));
    assert!(agent.is_waiting());
    assert!(!agent.signs("git"));
    assert_eq!(agent.questions(), 2);
    agent.user.agrees.store(true, Ordering::SeqCst);
    assert!(agent.signs("git"));
    assert!(agent.signs("git"));
    assert_eq!(agent.questions(), 3);
    assert_eq!(agent.unlocked(), [] as [bool; 0]);
}

#[test]
fn answer_at_the_first_use_holds_until_the_key_is_forgotten() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let agent = Agent::start();
    let (_, key) = write_locked(&agent.sandbox);
    let text = key.to_openssh(LineEnding::LF).unwrap();
    let file = agent.sandbox.write("open", text.as_bytes());
    let add = || {
        let policy = first(3);
        let mut client = agent.client();
        client
            .add_ssh("id", &key, None, policy, Some(&file))
            .unwrap();
    };
    add();
    // A refusal holds only this time.
    assert!(!agent.signs("git"));
    agent.user.agrees.store(true, Ordering::SeqCst);
    assert!(agent.signs("git") && agent.signs("git"));
    assert_eq!(agent.questions(), 2);
    // The answer was for another purpose.
    assert!(agent.signs("file") && agent.signs("file"));
    assert_eq!(agent.questions(), 3);
    wait_until("the time of the key is over", || agent.is_waiting());
    // It returns by itself, but its answers do not.
    assert!(agent.signs("git") && agent.signs("git"));
    assert_eq!(agent.questions(), 4);
    assert!(agent.signs("file"));
    assert_eq!(agent.questions(), 5);
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    agent.client().remove(&fingerprint).unwrap();
    add();
    assert!(agent.signs("git"));
    assert_eq!(agent.questions(), 6);
    assert_eq!(agent.unlocked(), [] as [bool; 0]);
}

#[test]
fn passphrase_counts_as_the_answer_at_the_first_use() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let agent = Agent::offering(offer_locked);
    agent.types(&["secret"]);
    assert!(agent.signs("git") && agent.signs("git"));
    assert_eq!((agent.unlocked().len(), agent.questions()), (1, 0));
    // Nobody has agreed to this.
    assert!(!agent.signs("file"));
    assert_eq!((agent.unlocked().len(), agent.questions()), (1, 1));
}

#[test]
fn offered_key_without_a_passphrase_asks_at_the_first_use() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let agent = Agent::offering(|sandbox| {
        let (_, key) = write_locked(sandbox);
        let text = key.to_openssh(LineEnding::LF).unwrap();
        vec![Offer::Ssh {
            name: "laptop".to_owned(),
            file: sandbox.write("open", text.as_bytes()),
            public_key: key.public_key().to_openssh().unwrap(),
            certificate: None,
        }]
    });
    assert!(!agent.signs("git"));
    agent.user.agrees.store(true, Ordering::SeqCst);
    assert!(agent.signs("git") && agent.signs("git"));
    assert_eq!((agent.unlocked().len(), agent.questions()), (0, 2));
}

#[test]
fn passphrase_typed_in_our_program_counts_for_what_it_was_typed() {
    let agent = Agent::start();
    let id = agent.generate_pgp();
    let secret = SecretString::from("secret");
    let mut client = agent.client();
    client.add_pgp(&id, Some(&secret), first(1)).unwrap();
    wait_until("the time of the key is over", || agent.is_waiting());
    let held = client.status().unwrap().keys.remove(0);
    let wrong = SecretString::from("guess");
    let refused = client.give_back(&held, None, Some(&wrong), Purpose::OpenPgp);
    assert!(refused.is_err());
    client
        .give_back(&held, None, Some(&secret), Purpose::OpenPgp)
        .unwrap();
    assert!(client.sign_pgp(&id, b"hello").is_ok());
    assert_eq!(agent.questions(), 0);
    assert!(client.open_pgp_session_key(&id, b"").is_err());
    assert_eq!(agent.questions(), 1);
}

#[test]
fn refusal_without_anybody_to_ask_says_what_to_do() {
    let agent = Agent::start();
    let id = agent.generate_pgp();
    let secret = SecretString::from("secret");
    let mut client = agent.client();
    client.add_pgp(&id, Some(&secret), first(600)).unwrap();
    assert!(!client.status().unwrap().cannot_ask);
    let refused = |client: &mut Client| client.sign_pgp(&id, b"hello").unwrap_err().to_string();
    assert!(refused(&mut client).contains("not approved"));
    agent.user.fails.store(true, Ordering::SeqCst);
    assert!(refused(&mut client).contains("could not show its question"));
    agent.user.absent.store(true, Ordering::SeqCst);
    assert!(client.status().unwrap().cannot_ask);
    assert!(refused(&mut client).contains("--approval always"));
}

#[test]
fn forgotten_key_that_another_program_adds_keeps_its_time() {
    if !have_tools(&["ssh-add"]) {
        return;
    }
    let agent = Agent::start();
    let (_, key) = write_locked(&agent.sandbox);
    let text = key.to_openssh(LineEnding::LF).unwrap();
    let file = agent.sandbox.write("open", text.as_bytes());
    let mut client = agent.client();
    client
        .add_ssh("id", &key, None, short(1), Some(&file))
        .unwrap();
    wait_until("the time of the key is over", || agent.is_waiting());
    let added = agent.run("ssh-add", "open", b"");
    assert!(added.status.success(), "{added:?}");
    let held = client.status().unwrap().keys;
    assert!(held[0].policy.lifetime.unwrap() <= Duration::from_secs(1));
    wait_until("the time is over again", || agent.is_waiting());
}

#[test]
fn renamed_file_of_a_key_is_found_again() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let directory = Arc::new(Mutex::new(PathBuf::new()));
    let place = Arc::clone(&directory);
    let agent = Agent::launch(
        move |sandbox| {
            *directory.lock().unwrap() = sandbox.path().to_owned();
            let offer = offer_locked(sandbox).remove(0);
            Extras {
                find: Some(Box::new(move || {
                    let mut offer = offer.clone();
                    let new = place.lock().unwrap().join("new");
                    if let Offer::Ssh { file, .. } = &mut offer
                        && new.exists()
                    {
                        *file = new;
                    }
                    vec![offer]
                })),
                ..Extras::default()
            }
        },
        Preferences {
            lifetime: Some(Duration::from_secs(3)),
            ..Preferences::default()
        },
    );
    agent.types(&["secret", "secret"]);
    assert!(agent.signs("git"));
    let file = |name: &str| agent.sandbox.path().join(name);
    std::fs::rename(file("id"), file("new")).unwrap();
    // Its secret stays until its time is over.
    std::thread::sleep(Duration::from_millis(2100));
    assert!(!agent.is_waiting());
    wait_until("the time of the key is over", || agent.is_waiting());
    assert!(agent.signs("git"));
    assert_eq!(agent.unlocked().len(), 2);
}

/// Longer than the agent trusts what it knows about the files.
fn let_the_agent_look() {
    std::thread::sleep(Duration::from_millis(2100));
}

#[test]
fn key_goes_with_its_file() {
    let agent = Agent::start();
    let mut client = agent.client();
    let sandbox = &agent.sandbox;
    let mut add = |name: &str, has_file: bool| {
        let key = generate(SshAlgorithm::Ed25519, name, None).unwrap();
        let text = key.to_openssh(LineEnding::LF).unwrap();
        std::fs::create_dir_all(sandbox.path().join(name).parent().unwrap()).unwrap();
        let file = sandbox.write(name, text.as_bytes());
        let file = has_file.then_some(&*file);
        client
            .add_ssh(name, &key, None, Policy::default(), file)
            .unwrap();
    };
    add("deleted", true);
    add("no-file", false);
    add("disk/away", true);
    add("closed/unreadable", true);
    let pgp = agent.generate_pgp();
    let passphrase = SecretString::from("secret");
    let mut client = agent.client();
    client
        .add_pgp(&pgp, Some(&passphrase), Policy::default())
        .unwrap();
    let path = |name: &str| agent.sandbox.path().join(name);
    let names = || -> Vec<_> {
        let keys = agent.client().status().unwrap().keys;
        keys.into_iter().map(|key| key.name).collect()
    };
    assert_eq!(names().len(), 5);

    // A failed look removes nothing: neither when a disk is not connected, nor
    // when a folder cannot be read.
    let allow = |mode| {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
        std::fs::set_permissions(path("closed"), mode).unwrap();
    };
    std::fs::rename(path("disk"), path("unplugged")).unwrap();
    std::fs::rename(path("openpgp"), path("openpgp-unplugged")).unwrap();
    allow(0o000);
    let_the_agent_look();
    let kept = names().len();
    allow(0o700);
    std::fs::rename(path("openpgp-unplugged"), path("openpgp")).unwrap();
    assert_eq!(kept, 5);

    std::fs::remove_file(path("deleted")).unwrap();
    km_pgp::store::KeyStore::new(path("openpgp"))
        .delete(&pgp)
        .unwrap();
    let_the_agent_look();
    assert_eq!(names(), ["no-file", "disk/away", "closed/unreadable"]);
}

#[test]
fn key_from_another_program_goes_with_its_file() {
    if !have_tools(&["ssh-add", "ssh-keygen"]) {
        return;
    }
    let agent = Agent::start();
    let store = km_ssh::store::KeyStore::new(agent.sandbox.path().join("ssh"));
    let create = |name: &str| {
        let key = store.generate(name, SshAlgorithm::Ed25519, name, None);
        key.unwrap().path
    };
    let names = || -> Vec<_> {
        let keys = agent.client().status().unwrap().keys;
        keys.into_iter().map(|key| key.name).collect()
    };
    let add = |file: &str| assert!(agent.run("ssh-add", file, b"").status.success());
    // As if an earlier program had just asked for the keys.
    assert_eq!(names(), [""; 0]);
    let (deleted, replaced, moved) = (create("deleted"), create("replaced"), create("moved"));
    create("kept");
    for name in ["deleted", "replaced", "moved", "kept"] {
        add(&format!("ssh/{name}"));
    }
    // This one is nowhere that we know.
    let elsewhere = generate(SshAlgorithm::Ed25519, "elsewhere", None).unwrap();
    let text = elsewhere.to_openssh(LineEnding::LF).unwrap();
    let file = agent.sandbox.write("elsewhere", text.as_bytes());
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(&file, mode).unwrap();
    add("elsewhere");

    // Nobody has asked the agent since the keys were added.
    std::fs::remove_file(file).unwrap();
    std::fs::remove_file(deleted).unwrap();
    std::fs::remove_file(&replaced).unwrap();
    std::fs::remove_file(replaced.with_extension("pub")).unwrap();
    create("replaced");
    std::fs::rename(&moved, moved.with_file_name("new")).unwrap();
    let_the_agent_look();
    assert_eq!(names(), ["moved", "kept", "elsewhere"]);
    std::fs::remove_file(moved.with_file_name("new")).unwrap();
    let_the_agent_look();
    assert_eq!(lines(&agent.run("ssh-add", "-L", b"")), 2);
}

#[test]
fn agents_that_joined_each_other_do_not_ask_in_a_circle() {
    if !have_tools(&["ssh-add", "ssh-keygen"]) {
        return;
    }
    let (first, second) = (Agent::start(), Agent::start());
    first.client().join(&second.socket()).unwrap();
    second.client().join(&first.socket()).unwrap();
    first.add(SshAlgorithm::Ed25519, Policy::default());
    let key = second.add(SshAlgorithm::Ed25519, Policy::default());
    let public = key.public_key().to_openssh().unwrap();
    first.sandbox.write("id.pub", public);
    let start = std::time::Instant::now();
    for agent in [&first, &second] {
        assert_eq!(lines(&agent.run("ssh-add", "-L", b"")), 2);
    }
    // The key is in the other agent.
    assert!(first.signs("git"));
    first.run("ssh-add", "-D", b"");
    assert!(!first.signs("git"));
    // Without a way out, they wait for each other until their patience is over.
    assert!(start.elapsed() < Duration::from_secs(4), "{start:?}");
}

#[test]
fn key_stays_locked_without_the_right_passphrase() {
    if !have_tools(&["ssh-keygen", "ssh-add"]) {
        return;
    }
    let agent = Agent::offering(offer_locked);
    agent.types(&["one", "two", "three", "secret"]);
    assert!(!agent.signs("git"));
    assert_eq!(agent.unlocked(), [false, true, true]);
    assert!(agent.is_waiting());
    assert!(agent.signs("git"));
    assert_eq!(agent.unlocked().len(), 4);
}

#[test]
fn locked_key_is_offered_only_if_someone_can_unlock_it() {
    if !have_tools(&["ssh-add"]) {
        return;
    }
    let agent = Agent::offering(offer_locked);
    assert_eq!(lines(&agent.run("ssh-add", "-L", b"")), 1);
    agent.user.absent.store(true, Ordering::SeqCst);
    assert!(!agent.run("ssh-add", "-L", b"").status.success());
}

#[test]
fn another_agent_signs_with_a_key_that_nobody_can_unlock_here() {
    if !have_tools(&AGENT_TOOLS) {
        return;
    }
    let mut other = None;
    let prepare = |sandbox: &Sandbox| {
        let started = other.insert(OpenSshAgent::start(sandbox));
        let offers = offer_locked(sandbox);
        let passphrase = SecretString::from("secret");
        let text = std::fs::read(sandbox.path().join("id")).unwrap();
        let key = km_ssh::key::unlock(&text, Some(&passphrase)).unwrap();
        sandbox.write("id", key.to_openssh(LineEnding::LF).unwrap().as_bytes());
        let mut add = sandbox.command("ssh-add");
        let add = add.env("SSH_AUTH_SOCK", &started.socket);
        assert!(add.args(["-q", "id"]).status().unwrap().success());
        // Or else `ssh-keygen` would do without an agent.
        std::fs::remove_file(sandbox.path().join("id")).unwrap();
        Extras {
            others: vec![started.socket.clone()],
            offers,
            ..Extras::default()
        }
    };
    let agent = Agent::launch(prepare, Preferences::default());
    // The user could unlock it here, but does not.
    assert_eq!(lines(&agent.run("ssh-add", "-L", b"")), 1);
    assert!(!agent.signs("git"));
    agent.user.absent.store(true, Ordering::SeqCst);
    assert_eq!(lines(&agent.run("ssh-add", "-L", b"")), 1);
    assert!(agent.signs("git"));
}

#[test]
fn unlocked_key_still_needs_the_approval() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let agent = Agent::start();
    let (file, key) = write_locked(&agent.sandbox);
    let policy = Policy {
        approval: Approval::Ask,
        ..short(1)
    };
    let mut client = agent.client();
    client
        .add_ssh("id", &key, None, policy, Some(&file))
        .unwrap();
    wait_until("the time of the key is over", || agent.is_waiting());
    agent.types(&["secret"]);
    assert!(!agent.signs("git"));
    assert_eq!((agent.unlocked().len(), agent.questions()), (1, 1));
}

#[test]
fn openpgp_key_signs_digests_and_opens_messages() {
    use km_pgp::message::{Options, Recipient, Sealed, Verdict, encrypt, sign, verify};
    use km_pgp::remote;
    let agent = Agent::start();
    let id = agent.generate_pgp();
    let store = km_pgp::store::KeyStore::new(agent.sandbox.path().join("openpgp"));
    let public = store.public_key(&id).unwrap();
    let mut client = agent.client();
    client
        .add_pgp(&id, Some(&SecretString::from("secret")), short(2))
        .unwrap();
    let held = client.status().unwrap().keys.remove(0);
    let part = held.signs_with.unwrap();
    assert!(held.opens);
    let refused = client.sign_pgp_digest(&id, &part, 10, b"too short");
    assert!(matches!(refused, Err(ClientError::Refused(_))));

    let (remote_id, remote_part) = (id.clone(), part.clone());
    let remote_client = Mutex::new(agent.client());
    let work = move |hash: u8, digest: &[u8]| {
        let mut client = remote_client.lock().unwrap();
        client
            .sign_pgp_digest(&remote_id, &remote_part, hash, digest)
            .map_err(|error| error.to_string())
    };
    let signer = remote::signer(&public, &part, Box::new(work)).unwrap();
    let signature = sign(&signer, &b"hello"[..]).unwrap();
    let keys = [public.clone()];
    let checked = verify(signature.as_bytes(), || Ok(&b"hello"[..]), &keys);
    assert_eq!(checked.unwrap()[0].verdict, Verdict::Valid);

    let mut sealed = Vec::new();
    let options = Options {
        recipients: vec![Recipient::new(&public).unwrap()],
        ..Options::default()
    };
    encrypt(&options, &b"secret text"[..], &mut sealed).unwrap();
    wait_until("the time of the key is over", || agent.is_waiting());
    agent.types(&["secret"]);
    let message = Sealed::read(&sealed[..]).unwrap();
    let packets = message.packets_for(&public);
    let session = client.open_pgp_session_key(&id, &packets[0]).unwrap();
    let mut opened = Vec::new();
    message
        .open(&[remote::opener(session)], &[], &[], &mut opened)
        .unwrap();
    assert_eq!(opened, b"secret text");
    assert_eq!(agent.unlocked(), [false]);
    let asked = &agent.user.unlocked.lock().unwrap()[0].0;
    assert_eq!(asked.purpose, Purpose::OpenPgpDecrypt);
}

/// A key that is only on a card, whose PIN is 123456.
struct Card {
    agent: Agent,
    cards: SimulatedCards,
    /// How often the agent used the card.
    uses: Arc<AtomicUsize>,
    /// Lets the agent wait for the card.
    is_slow: Arc<AtomicBool>,
    store: KeyStore,
    id: String,
}

fn pin(text: &str) -> Pin {
    Pin::new(SecretString::from(text))
}

impl Card {
    fn new(policy: Policy) -> Self {
        let (cards, uses) = (SimulatedCards::new(&[1]), Arc::<AtomicUsize>::default());
        let is_slow = Arc::<AtomicBool>::default();
        let mut made = None;
        let prepare = |sandbox: &Sandbox| {
            let store = KeyStore::new(sandbox.path().join("openpgp"));
            let mut card = OpenCard::open(&cards, None).unwrap();
            let new = NewCardKey {
                user_id: "Me <me@example.org>".to_owned(),
                algorithm: CardAlgorithm::Curve25519,
                replace: false,
            };
            let key = card.generate(&pin("12345678"), &pin("123456"), &new, &|| {});
            let info = card.info().unwrap();
            let entry = card::store_generated(&info, &key.unwrap(), &store).unwrap();
            made = Some((store, entry.info.fingerprint));
            let (cards, uses) = (cards.clone(), Arc::clone(&uses));
            let is_slow = Arc::clone(&is_slow);
            let read = move || -> Result<Box<dyn CardSource>, CardError> {
                uses.fetch_add(1, Ordering::SeqCst);
                if is_slow.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(500));
                }
                Ok(Box::new(cards.clone()))
            };
            Extras {
                cards: Some(Box::new(read)),
                ..Extras::default()
            }
        };
        let agent = Agent::launch(prepare, Preferences::default());
        let (store, id) = made.unwrap();
        agent.client().add_pgp(&id, None, policy).unwrap();
        Self {
            agent,
            cards,
            uses,
            is_slow,
            store,
            id,
        }
    }

    /// Changes the PIN without telling the agent.
    fn change_pin(&self) {
        let mut open = OpenCard::open(&self.cards, None).unwrap();
        open.change_pin(PinKind::User, &pin("123456"), &"222222".into())
            .unwrap();
    }

    fn signs(&self) -> Result<String, ClientError> {
        self.agent.client().sign_pgp(&self.id, b"hello")
    }

    /// Opens a message with the help of the agent.
    fn opens(&self) -> Vec<u8> {
        use km_pgp::message::{Options, Recipient, Sealed, encrypt};
        let public = self.store.public_key(&self.id).unwrap();
        let options = Options {
            recipients: vec![Recipient::new(&public).unwrap()],
            ..Options::default()
        };
        let (mut sealed, mut opened) = (Vec::new(), Vec::new());
        encrypt(&options, &b"secret text"[..], &mut sealed).unwrap();
        let message = Sealed::read(&sealed[..]).unwrap();
        let packets = message.packets_for(&public);
        let mut client = self.agent.client();
        let session = client.open_pgp_session_key(&self.id, &packets[0]).unwrap();
        let openers = [km_pgp::remote::opener(session)];
        message.open(&openers, &[], &[], &mut opened).unwrap();
        opened
    }
}

#[test]
fn card_works_after_its_pin_was_asked_for_once() {
    let card = Card::new(Policy::default());
    let keys = card.agent.client().status().unwrap().keys;
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].device.as_deref(), Some("the card FFFE:00000001"));
    assert!(keys[0].waiting && keys[0].opens && keys[0].signs_with.is_some());
    assert_eq!(keys[0].logs_in_with.len(), 1);
    assert_eq!(card.uses.load(Ordering::SeqCst), 0);

    card.agent.types(&["654321", "123456"]);
    let signature = card.signs().unwrap();
    let public = [card.store.public_key(&card.id).unwrap()];
    let checked = km_pgp::message::verify(signature.as_bytes(), || Ok(&b"hello"[..]), &public);
    assert_eq!(checked.unwrap()[0].verdict, km_pgp::message::Verdict::Valid);
    assert_eq!(card.opens(), b"secret text");
    assert_eq!(card.agent.unlocked(), [false, true]);
    let asked = card.agent.user.unlocked.lock().unwrap();
    let tries = asked.iter().map(|(request, _)| {
        let card = request.card.as_ref().unwrap();
        assert_eq!(card.name, "FFFE:00000001");
        card.tries
    });
    assert_eq!(tries.collect::<Vec<_>>(), [3, 2]);
}

#[test]
fn changed_pin_is_asked_for_again() {
    let card = Card::new(Policy::default());
    card.agent.types(&["123456"]);
    card.signs().unwrap();
    let mut client = card.agent.client();
    client.forget_card("FFFE:99999999").unwrap();
    assert!(!client.status().unwrap().keys[0].waiting);
    client.forget_card("FFFE:00000001").unwrap();
    assert!(client.status().unwrap().keys[0].waiting);
    card.agent.types(&["123456"]);
    card.signs().unwrap();
    assert_eq!(card.agent.unlocked(), [false, false]);
}

#[test]
fn card_logs_in_over_ssh() {
    if !have_tools(&["ssh", "sshd", "ssh-add"]) {
        return;
    }
    let card = Card::new(Policy::default());
    let public = card.store.export_login(&card.id).unwrap();
    let listed = card.agent.run("ssh-add", "-L", b"").stdout;
    assert_eq!(listed, public.as_bytes());
    card.agent.sandbox.write("id.pub", public);
    card.agent.types(&["123456"]);
    let output = log_in(&card.agent, "", "echo welcome");
    assert_eq!(output.stdout, b"welcome\n", "{output:?}");
}

#[test]
fn limits_apply_before_a_card_is_used() {
    let ask = Policy {
        approval: Approval::Ask,
        ..Policy::default()
    };
    let card = Card::new(ask);
    card.agent.types(&["123456"]);
    assert!(card.signs().is_err());
    assert_eq!(card.agent.questions(), 1);
    let key = card.agent.run("ssh-add", "-L", b"").stdout;
    card.agent.sandbox.write("id.pub", key);
    card.agent.sandbox.write("message", "hello");
    assert!(!card.agent.signs("git"));
    card.agent.user.agrees.store(true, Ordering::SeqCst);
    assert!(card.signs().is_ok());
}

#[test]
fn agent_does_not_block_a_card() {
    let card = Card::new(Policy::default());
    card.agent.types(&["654321", "654321", "654321"]);
    assert!(card.signs().is_err());
    assert_eq!(card.cards.tries(PinKind::User), 1);
    // Nobody is asked for the last try.
    assert!(card.signs().is_err());
    assert_eq!(card.agent.unlocked().len(), 2);
    assert_eq!(card.cards.tries(PinKind::User), 1);
}

#[test]
fn agent_forgets_a_pin_that_was_changed() {
    let card = Card::new(Policy::default());
    card.agent.types(&["123456"]);
    card.signs().unwrap();
    card.change_pin();
    assert!(card.signs().is_err());
    assert_eq!(card.cards.tries(PinKind::User), 2);
    assert!(card.agent.is_waiting());
    card.agent.types(&["222222"]);
    card.signs().unwrap();
    assert_eq!(card.cards.tries(PinKind::User), 3);
}

#[test]
fn requests_that_wait_for_a_card_do_not_use_up_its_tries() {
    let card = Card::new(Policy::default());
    card.agent.types(&["123456"]);
    card.signs().unwrap();
    card.change_pin();
    card.is_slow.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        let work = [(); 3].map(|()| scope.spawn(|| card.signs()));
        assert!(work.into_iter().all(|work| work.join().unwrap().is_err()));
    });
    assert_eq!(card.cards.tries(PinKind::User), 2);
}

#[test]
fn request_that_waits_for_a_card_learns_of_a_new_pin() {
    let card = Card::new(Policy::default());
    card.agent.types(&["123456"]);
    card.signs().unwrap();
    card.is_slow.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        let before = card.uses.load(Ordering::SeqCst);
        let first = scope.spawn(|| card.signs());
        while card.uses.load(Ordering::SeqCst) == before {
            std::thread::yield_now();
        }
        // It has the PIN already, and waits for the first one.
        let second = scope.spawn(|| card.signs());
        std::thread::sleep(Duration::from_millis(200));
        card.agent.client().forget_card("FFFE:00000001").unwrap();
        // It may have been too early for this one.
        let _ = first.join().unwrap();
        assert!(second.join().unwrap().is_err());
    });
}

/// An agent that is not ours. Remembers the messages, and treats each one as
/// `answer` says: without an answer, it hangs up.
struct Stranger {
    socket: PathBuf,
    heard: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Counts the connections that have ended.
    ended: Arc<AtomicUsize>,
}

impl Stranger {
    fn start(
        socket: PathBuf,
        answer: impl Fn(&[u8]) -> Option<Vec<u8>> + Clone + Send + 'static,
    ) -> Self {
        use std::io::{Read as _, Write as _};
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let stranger = Self {
            socket,
            heard: Arc::default(),
            ended: Arc::default(),
        };
        let (heard, ended) = (Arc::clone(&stranger.heard), Arc::clone(&stranger.ended));
        // Ends with the test.
        std::thread::spawn(move || {
            for mut stream in listener.incoming().map_while(Result::ok) {
                let (heard, ended) = (Arc::clone(&heard), Arc::clone(&ended));
                let answer = answer.clone();
                std::thread::spawn(move || {
                    let mut length = [0; 4];
                    while stream.read_exact(&mut length).is_ok() {
                        let mut message = vec![0; u32::from_be_bytes(length) as usize];
                        stream.read_exact(&mut message).unwrap();
                        heard.lock().unwrap().push(message.clone());
                        let Some(answer) = answer(&message) else {
                            break;
                        };
                        if !answer.is_empty() {
                            let _ = stream.write_all(&packet(&answer));
                        }
                    }
                    ended.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        stranger
    }

    fn heard(&self, kind: u8) -> usize {
        let heard = self.heard.lock().unwrap();
        heard.iter().filter(|message| message[0] == kind).count()
    }
}

/// Puts the length in front, as in all messages and strings of the protocol.
fn packet(bytes: &[u8]) -> Vec<u8> {
    let length = u32::try_from(bytes.len()).unwrap().to_be_bytes();
    [&length[..], bytes].concat()
}

const REQUEST_IDENTITIES: u8 = 11;
const SIGN_REQUEST: u8 = 13;
const ADD_SMARTCARD_KEY: u8 = 20;

/// The answer with one key, whose blob is `key`.
fn one_key() -> Vec<u8> {
    [&[12, 0, 0, 0, 1][..], &packet(b"key"), &packet(b"name")].concat()
}

#[test]
fn pin_of_a_token_goes_to_one_other_agent_only_once() {
    use std::io::{Read as _, Write as _};
    let mut strangers = Vec::new();
    let agent = Agent::start_with(|sandbox| {
        // It hangs up when it gets a PIN, and otherwise knows only its keys.
        let answer = |message: &[u8]| match message[0] {
            REQUEST_IDENTITIES => Some(one_key()),
            ADD_SMARTCARD_KEY => None,
            _ => Some(vec![5]),
        };
        for name in ["one.sock", "two.sock"] {
            strangers.push(Stranger::start(sandbox.path().join(name), answer));
        }
        let sockets = strangers.iter().map(|stranger| stranger.socket.clone());
        std::iter::once(sandbox.path().join("missing.sock"))
            .chain(sockets)
            .collect()
    });
    let mut stream = std::os::unix::net::UnixStream::connect(agent.socket()).unwrap();
    let add = [
        &[ADD_SMARTCARD_KEY][..],
        &packet(b"library"),
        &packet(b"1234"),
    ]
    .concat();
    // The first message opens the connections, which are used for the second.
    for message in [&[REQUEST_IDENTITIES][..], &add] {
        stream.write_all(&packet(message)).unwrap();
        let mut length = [0; 4];
        stream.read_exact(&mut length).unwrap();
        let mut answer = vec![0; u32::from_be_bytes(length) as usize];
        stream.read_exact(&mut answer).unwrap();
        assert_eq!(answer == [5], message == add);
    }
    let heard = strangers.iter().map(|other| other.heard(ADD_SMARTCARD_KEY));
    assert_eq!(heard.collect::<Vec<_>>(), [1, 0]);
}

#[test]
fn another_agent_learns_that_a_program_has_ended() {
    use std::io::Write as _;
    let mut stranger = None;
    let agent = Agent::start_with(|sandbox| {
        // It goes on asking the user, so there is no answer yet.
        let answer = |message: &[u8]| {
            Some(match message[0] {
                REQUEST_IDENTITIES => one_key(),
                SIGN_REQUEST => Vec::new(),
                _ => vec![5],
            })
        };
        let socket = sandbox.path().join("other.sock");
        let started = stranger.insert(Stranger::start(socket, answer));
        vec![started.socket.clone()]
    });
    let stranger = stranger.unwrap();
    let mut stream = std::os::unix::net::UnixStream::connect(agent.socket()).unwrap();
    let sign = [
        &[SIGN_REQUEST][..],
        &packet(b"key"),
        &packet(b"data"),
        &[0; 4],
    ]
    .concat();
    stream.write_all(&packet(&sign)).unwrap();
    wait_until("the request", || stranger.heard(SIGN_REQUEST) == 1);
    assert_eq!(stranger.ended.load(Ordering::SeqCst), 0);
    drop(stream);
    wait_until("the end", || stranger.ended.load(Ordering::SeqCst) == 1);
}
