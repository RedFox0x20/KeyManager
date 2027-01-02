//! Runs `gpg` with our agent in the place of its own.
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
use km_agent::client::Client;
use km_agent::gnupg;
use km_agent::policy::{Approval, Approver, CannotAsk, Policy, Purpose, Request};
use km_agent::server::{self, Offer, Preferences, Setup};
use km_core::algorithm::PgpProfile;
use km_pgp::edit;
use km_pgp::store::KeyStore;
use km_platform::fs::create_private_dir;
use km_testkit::{Sandbox, find_tool, have_tools};
use secrecy::SecretString;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

/// Knows the passphrase, and remembers the questions.
#[derive(Default)]
struct User {
    refuses: AtomicBool,
    absent: AtomicBool,
    /// Whether no window opens, although there is a display.
    fails: AtomicBool,
    unlocked: Mutex<Vec<Request>>,
    approved: Mutex<Vec<Request>>,
    /// How many signatures used SHA-1.
    outdated: AtomicUsize,
}

impl Approver for User {
    fn approve(&self, request: &Request) -> Result<bool, CannotAsk> {
        if self.fails.load(Ordering::SeqCst) {
            return Err(CannotAsk::Failed);
        }
        self.approved.lock().unwrap().push(request.clone());
        Ok(!self.refuses.load(Ordering::SeqCst))
    }

    fn passphrase(&self, request: &Request, _: bool) -> Result<Option<SecretString>, CannotAsk> {
        if self.fails.load(Ordering::SeqCst) {
            return Err(CannotAsk::Failed);
        }
        self.unlocked.lock().unwrap().push(request.clone());
        let answer = if request.card.is_some() {
            "123456"
        } else {
            "secret"
        };
        Ok((!self.refuses.load(Ordering::SeqCst)).then(|| answer.into()))
    }

    fn signed_with_sha1(&self, _: &str, purpose: &Purpose) {
        assert_eq!(*purpose, Purpose::OpenPgp);
        self.outdated.fetch_add(1, Ordering::SeqCst);
    }

    fn can_ask(&self) -> bool {
        !self.absent.load(Ordering::SeqCst)
    }
}

struct Agent {
    sandbox: Sandbox,
    user: Arc<User>,
    socket: PathBuf,
    extra: PathBuf,
    thread: Option<JoinHandle<()>>,
}

/// Where `gpg` looks for something in the sandbox.
fn place(sandbox: &Sandbox, name: &str) -> PathBuf {
    let place = sandbox.run_ok("gpgconf", &["--list-dirs", name], b"");
    String::from_utf8(place).unwrap().trim().into()
}

fn offers(directory: &Path) -> Vec<Offer> {
    let keys = KeyStore::new(directory.to_owned()).list().unwrap().keys;
    let offer = |key: km_pgp::store::KeyEntry| Offer::OpenPgp {
        name: key.info.name().to_owned(),
        fingerprint: key.info.fingerprint,
    };
    keys.into_iter().map(offer).collect()
}

impl Agent {
    fn start() -> Self {
        Self::with_cards(|_| None)
    }

    fn with_cards(prepare: impl FnOnce(&Sandbox) -> Option<ReadCards>) -> Self {
        Self::launch(prepare, Ok)
    }

    /// Starts it with a key on a card, of which `GnuPG` knows the public half.
    fn with_card() -> (Self, String) {
        use km_hardware::card::{self, CardAlgorithm, NewCardKey, OpenCard, Pin};
        use km_hardware::simulation::SimulatedCards;

        let mut id = String::new();
        let agent = Agent::with_cards(|sandbox| {
            let cards = SimulatedCards::new(&[1]);
            let mut card = OpenCard::open(&cards, None).unwrap();
            let new = NewCardKey {
                user_id: "Me".to_owned(),
                algorithm: CardAlgorithm::Curve25519,
                replace: false,
            };
            let pin = |text: &str| Pin::new(SecretString::from(text));
            let key = card.generate(&pin("12345678"), &pin("123456"), &new, &|| {});
            let info = card.info().unwrap();
            let store = KeyStore::new(sandbox.path().join("openpgp"));
            let entry = card::store_generated(&info, &key.unwrap(), &store).unwrap();
            id = entry.info.fingerprint;
            Some(Box::new(move || Ok(Box::new(cards.clone()))))
        });
        let store = KeyStore::new(agent.sandbox.path().join("openpgp"));
        agent.gpg("--import", store.export_public(&id).unwrap().as_ref());
        (agent, id)
    }

    /// `change` can spoil the setup.
    fn launch(
        prepare: impl FnOnce(&Sandbox) -> Option<ReadCards>,
        change: impl FnOnce(gnupg::Setup) -> Result<gnupg::Setup, gnupg::Broken>,
    ) -> Self {
        let sandbox = Sandbox::new();
        let cards = prepare(&sandbox);
        let (socket, extra) = (
            place(&sandbox, "agent-socket"),
            place(&sandbox, "agent-extra-socket"),
        );
        let user = Arc::new(User::default());
        let (sender, ready) = mpsc::channel();
        let keys = sandbox.path().join("openpgp");
        let setup = Setup {
            socket: sandbox.path().join("run/agent.sock"),
            passed: None,
            openpgp: keys.clone(),
            others: vec![place(&sandbox, "agent-ssh-socket")],
            offers: Box::new(move || offers(&keys)),
            files: Box::new(Vec::new),
            devices: None,
            cards,
            gnupg: Some(change(gnupg::Setup {
                socket: socket.clone(),
                extra: Some(extra.clone()),
                ssh: Some(place(&sandbox, "agent-ssh-socket")),
                passed: [None, None],
                directory: sandbox.path().join("run/gnupg"),
                // It is told by its environment where the sandbox is.
                program: wrap(&sandbox),
                home: None,
            })),
            approver: Arc::clone(&user) as Arc<dyn Approver>,
            preferences: Box::new(Preferences::default),
        };
        let thread = std::thread::spawn(move || {
            server::run(setup, || sender.send(()).unwrap()).unwrap();
        });
        // It waits for the disk, which can take long while that is busy.
        ready.recv_timeout(Duration::from_secs(60)).unwrap();
        Self {
            sandbox,
            user,
            socket,
            extra,
            thread: Some(thread),
        }
    }

    fn client(&self) -> Client {
        Client::connect(&self.sandbox.path().join("run/agent.sock")).unwrap()
    }

    /// Creates a key in our store. `GnuPG` gets only the public half.
    fn generate(&self) -> String {
        self.generate_with(Some("secret"))
    }

    fn generate_with(&self, passphrase: Option<&str>) -> String {
        let store = KeyStore::new(self.sandbox.path().join("openpgp"));
        let passphrase = passphrase.map(SecretString::from);
        let entry = store
            .generate(PgpProfile::GnupgCompatible, "Me", None, passphrase.as_ref())
            .unwrap();
        let id = entry.info.fingerprint;
        let public = store.export_public(&id).unwrap();
        self.gpg("--import", public.as_ref());
        id
    }

    /// Takes over a key from elsewhere. `GnuPG` gets only the public half.
    fn import(&self, secret: &[u8], public: &[u8]) {
        let store = KeyStore::new(self.sandbox.path().join("openpgp"));
        store.import(secret).unwrap();
        self.gpg("--import", public);
        // The agent looks at the files again after two seconds.
        std::thread::sleep(Duration::from_millis(2100));
    }

    /// Starts it with a key of the oldest kind, for which `gpg` chooses SHA-1.
    fn with_old_dsa_key() -> (Self, String) {
        let origin = Sandbox::new();
        let gpg = |arguments: &str| {
            let common = "--batch --yes --pinentry-mode loopback --passphrase secret";
            let arguments: Vec<_> = common.split(' ').chain(arguments.split(' ')).collect();
            origin.run_ok("gpg", &arguments, b"")
        };
        gpg("--quick-gen-key Me dsa1024 sign never");
        let listed = String::from_utf8(gpg("--with-colons -k")).unwrap();
        let id = listed.lines().find(|line| line.starts_with("fpr")).unwrap();
        let id = id.split(':').nth(9).unwrap().to_owned();
        let agent = Self::start();
        agent.import(&gpg("--export-secret-keys"), &gpg("--export"));
        (agent, id)
    }

    /// The keygrip of the primary key.
    fn keygrip(&self, id: &str) -> String {
        let store = KeyStore::new(self.sandbox.path().join("openpgp"));
        km_pgp::raw::parts(&store.public_key(id).unwrap())
            .remove(0)
            .keygrip
    }

    fn is_told_of_sha1(&self) -> bool {
        self.client().status().unwrap().keys[0].sha1_openpgp
    }

    /// How many signatures used SHA-1.
    fn outdated(&self) -> usize {
        self.user.outdated.load(Ordering::SeqCst)
    }

    fn run(&self, arguments: &str, input: &[u8]) -> Output {
        let common = "--batch --yes --trust-model always";
        let arguments: Vec<_> = common
            .split(' ')
            .chain(arguments.split(' '))
            .map(|argument| if argument == "EMPTY" { "" } else { argument })
            .collect();
        self.sandbox.run("gpg", &arguments, input)
    }

    fn gpg(&self, arguments: &str, input: &[u8]) -> Vec<u8> {
        let output = self.run(arguments, input);
        assert!(output.status.success(), "{arguments}: {output:?}");
        output.stdout
    }

    fn signs(&self, key: &str) {
        let signature = self.gpg(&format!("-u {key} -bs"), b"hello");
        self.sandbox.write("signature", signature);
        self.sandbox.write("message", "hello");
        self.gpg("--verify signature message", b"");
    }

    fn decrypts(&self, key: &str) {
        let sealed = self.gpg(&format!("-r {key} -e"), b"secret text");
        assert_eq!(self.gpg("-d", &sealed), b"secret text");
    }

    /// Lets `gpg` send the passphrase itself, as scripts do. Returns what it
    /// complained about if it failed.
    fn with_passphrase(&self, passphrase: &str, arguments: &str) -> Result<Vec<u8>, String> {
        let common = "--pinentry-mode loopback --passphrase-fd 0";
        let output = self.run(&format!("{common} {arguments}"), passphrase.as_bytes());
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(String::from_utf8_lossy(&output.stderr).into_owned())
        }
    }

    /// How often the user was asked for anything.
    fn questions(&self) -> usize {
        self.unlocked() + self.user.approved.lock().unwrap().len()
    }

    fn unlocked(&self) -> usize {
        self.user.unlocked.lock().unwrap().len()
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.client().stop();
        let _ = self.thread.take().map(JoinHandle::join);
        let mut remove = self.sandbox.command("gpgconf");
        let _ = remove.arg("--remove-socketdir").output();
    }
}

/// The real agent of `GnuPG`, which works only in the sandbox.
fn wrap(sandbox: &Sandbox) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let program = find_tool("gpg-agent").unwrap();
    let home = sandbox.path().display();
    let text = format!(
        "#!/bin/sh\nexport GNUPGHOME={home} HOME={home}\nunset DISPLAY WAYLAND_DISPLAY\n\
         exec {} \"$@\"\n",
        program.display()
    );
    let file = sandbox.write("gpg-agent", text);
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
    file
}

/// Talks to an agent without `gpg`.
struct Talk(BufReader<UnixStream>);

impl Talk {
    fn start(socket: &Path) -> Self {
        let stream = UnixStream::connect(socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut talk = Self(BufReader::new(stream));
        assert!(talk.line().starts_with("OK"));
        talk
    }

    /// Empty at the end.
    fn line(&mut self) -> String {
        let mut line = Vec::new();
        // A connection can also end with an error.
        let _ = self.0.read_until(b'\n', &mut line);
        String::from_utf8_lossy(&line).trim_end().to_owned()
    }

    fn send(&mut self, line: &[u8]) {
        let _ = self.0.get_mut().write_all(&[line, b"\n"].concat());
    }

    /// The same for a program that sends this passphrase when it has to.
    fn ask_with(&mut self, passphrase: &[u8], line: &str) -> String {
        self.send(line.as_bytes());
        loop {
            let line = self.line();
            if line == "INQUIRE PASSPHRASE" {
                self.send(&[b"D ", passphrase].concat());
                self.send(b"END");
            } else if line.is_empty() || line.starts_with("OK") || line.starts_with("ERR") {
                return line;
            }
        }
    }

    /// The last line of the answer.
    fn ask(&mut self, line: &str) -> String {
        self.send(line.as_bytes());
        loop {
            let line = self.line();
            if line.is_empty() || line.starts_with("OK") || line.starts_with("ERR") {
                return line;
            }
        }
    }
}

const TOOLS: [&str; 3] = ["gpg", "gpg-agent", "gpgconf"];
const SHA1_DIGEST: &str = "SETHASH 2 0000000000000000000000000000000000000000";
const DIGEST: &str = "SETHASH 8 0000000000000000000000000000000000000000000000000000000000000000";

fn keygrips(id: &str, agent: &Agent) -> [String; 2] {
    let store = KeyStore::new(agent.sandbox.path().join("openpgp"));
    let parts = km_pgp::raw::parts(&store.public_key(id).unwrap());
    let find = |wanted: fn(&km_pgp::raw::Part) -> bool| {
        let part = parts.iter().rev().find(|part| wanted(part)).unwrap();
        part.keygrip.clone()
    };
    [find(|part| part.signs), find(|part| part.decrypts)]
}

#[test]
fn gpg_uses_our_key_after_one_question() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let id = agent.generate();
    let listed = String::from_utf8(agent.gpg("--with-colons -K", b"")).unwrap();
    assert!(listed.contains(&id), "{listed}");
    assert_eq!(agent.unlocked(), 0);
    agent.decrypts(&id);
    agent.signs(&id);
    agent.signs(&id);
    let questions = agent.user.unlocked.lock().unwrap();
    assert_eq!(questions.len(), 1);
    assert_eq!(questions[0].purpose, Purpose::OpenPgpDecrypt);
    assert_eq!(questions[0].program.as_deref(), Some("gpg"));
}

#[test]
fn gpg_uses_old_kinds_of_keys_through_us() {
    if !have_tools(&TOOLS) {
        return;
    }
    // Made elsewhere, so that the agent of GnuPG has no secret here.
    let origin = Sandbox::new();
    let gpg = |arguments: &str| {
        let common = "--batch --yes --pinentry-mode loopback --passphrase secret";
        let arguments: Vec<_> = common.split(' ').chain(arguments.split(' ')).collect();
        origin.run_ok("gpg", &arguments, b"")
    };
    gpg("--quick-gen-key Me dsa2048 sign never");
    let listed = String::from_utf8(gpg("--with-colons -k")).unwrap();
    let id = listed.lines().find(|line| line.starts_with("fpr")).unwrap();
    let id = id.split(':').nth(9).unwrap();
    gpg(&format!("--quick-add-key {id} elg2048 encr never"));

    let agent = Agent::start();
    agent.import(&gpg("--export-secret-keys"), &gpg("--export"));
    agent.signs(id);
    agent.decrypts(id);
    assert_eq!(agent.unlocked(), 1);
}

#[test]
fn oldest_dsa_key_signs_with_sha1_after_a_warning() {
    if !have_tools(&TOOLS) {
        return;
    }
    let (agent, id) = Agent::with_old_dsa_key();
    let mut client = agent.client();
    let policy = Policy {
        approval: Approval::Remember(Duration::from_secs(600)),
        ..Policy::default()
    };
    client.add_pgp(&id, Some(&"secret".into()), policy).unwrap();
    // A better signature does not count as outdated, and needs its own answer.
    agent.gpg(&format!("-u {id} --digest-algo SHA256 -bs"), b"hello");
    assert!(!agent.is_told_of_sha1());
    for _ in 0..2 {
        agent.signs(&id);
    }
    let shown = agent.gpg("--list-packets signature", b"");
    let shown = String::from_utf8(shown).unwrap();
    assert!(shown.contains("digest algo 2"), "{shown}");
    assert!(agent.is_told_of_sha1());
    assert_eq!(agent.outdated(), 2);
    let asked = agent.user.approved.lock().unwrap();
    let warned: Vec<_> = asked.iter().map(|request| request.sha1).collect();
    assert_eq!(warned, [false, true]);
}

#[test]
fn question_for_the_passphrase_of_an_old_dsa_key_warns() {
    if !have_tools(&TOOLS) {
        return;
    }
    let (agent, id) = Agent::with_old_dsa_key();
    agent.user.refuses.store(true, Ordering::SeqCst);
    let refused = agent.run(&format!("-u {id} -bs"), b"hello");
    assert!(!refused.status.success(), "{refused:?}");
    assert_eq!(agent.outdated(), 0);
    let asked = agent.user.unlocked.lock().unwrap();
    assert!(asked.iter().all(|request| request.sha1) && !asked.is_empty());
}

#[test]
fn passphrase_of_a_script_allows_sha1_only_once() {
    if !have_tools(&TOOLS) {
        return;
    }
    let (agent, id) = Agent::with_old_dsa_key();
    agent.sandbox.write("message", "hello");
    let sign = format!("-u {id} -o signature -b message");
    for _ in 0..2 {
        agent.with_passphrase("secret", &sign).unwrap();
    }
    agent.gpg("--verify signature message", b"");
    assert_eq!((agent.questions(), agent.outdated()), (0, 2));
    // Nobody has seen a warning until now.
    agent.signs(&id);
    let asked = agent.user.approved.lock().unwrap();
    assert!(asked.len() == 1 && asked[0].sha1, "{asked:?}");
}

#[test]
fn weak_digests_are_refused_without_a_question() {
    if !have_tools(&TOOLS) {
        return;
    }
    let (agent, id) = Agent::with_old_dsa_key();
    let old = agent.keygrip(&id);
    let [other, _] = keygrips(&agent.generate(), &agent);
    let refusal = |socket: &Path, keygrip: &str, digest: &str| {
        let mut talk = Talk::start(socket);
        assert_eq!(talk.ask(&format!("SIGKEY {keygrip}")), "OK");
        assert_eq!(talk.ask(digest), "OK");
        talk.ask("PKSIGN")
    };
    let md5 = "SETHASH 1 00000000000000000000000000000000";
    let ripemd = SHA1_DIGEST.replace("SETHASH 2", "SETHASH 3");
    for (keygrip, digest) in [
        (&old, md5),
        (&old, &ripemd),
        (&other, md5),
        (&other, &ripemd),
        (&other, SHA1_DIGEST),
    ] {
        let answer = refusal(&agent.socket, keygrip, digest);
        assert!(answer.contains("Not supported"), "{digest}: {answer}");
    }
    // Our own programs never want a weak digest, so they get no exception.
    let part = agent.client().sign_pgp_digest(&id, &id, 2, &[0; 20]);
    assert!(part.unwrap_err().to_string().contains("not secure"));
    // Another computer must not get such a signature either.
    let answer = refusal(&agent.extra, &old, SHA1_DIGEST);
    assert!(answer.contains("Forbidden"), "{answer}");
    assert_eq!((agent.questions(), agent.outdated()), (0, 0));
    assert_eq!(refusal(&agent.socket, &old, SHA1_DIGEST), "OK");
    assert_eq!(agent.outdated(), 1);
}

#[test]
fn new_key_does_not_sign_with_sha1_for_gpg() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let id = agent.generate();
    let refused = agent.run(&format!("-u {id} --digest-algo SHA1 -bs"), b"hello");
    assert!(!refused.status.success(), "{refused:?}");
    assert_eq!((agent.questions(), agent.outdated()), (0, 0));
}

#[test]
fn new_subkeys_work_without_starting_the_agent_again() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let id = agent.generate();
    agent.decrypts(&id);
    let store = KeyStore::new(agent.sandbox.path().join("openpgp"));
    let passphrase = SecretString::from("secret");
    let add = |key: &mut _, password: &_| edit::add_encryption_subkey(key, password, None);
    store.edit(&id, Some(&passphrase), add).unwrap();
    let public = store.export_public(&id).unwrap();
    agent.gpg("--import", public.as_ref());
    // The agent looks at the files again after two seconds.
    std::thread::sleep(Duration::from_millis(2100));
    agent.decrypts(&id);
    assert_eq!(agent.unlocked(), 2);
    agent.decrypts(&id);
    agent.signs(&id);
    assert_eq!(agent.unlocked(), 2);
}

#[test]
fn gpg_uses_a_card_through_us() {
    if !have_tools(&TOOLS) {
        return;
    }
    let (agent, id) = Agent::with_card();
    agent.decrypts(&id);
    agent.signs(&id);
    assert_eq!(agent.unlocked(), 1);
}

#[test]
fn users_no_reaches_gpg() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let id = agent.generate();
    agent.user.refuses.store(true, Ordering::SeqCst);
    let output = agent.run(&format!("-u {id} -bs"), b"hello");
    assert!(!output.status.success());
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(message.contains("cancelled"), "{message}");
    // Without a question, the user has cancelled nothing.
    agent.user.fails.store(true, Ordering::SeqCst);
    let output = agent.run(&format!("-u {id} -bs"), b"hello");
    assert!(!output.status.success());
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(message.contains("No pinentry"), "{message}");
}

#[test]
fn keys_of_gnupg_still_work_behind_us() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let ours = agent.generate();
    let create = "--passphrase EMPTY --quick-gen-key other default default never";
    agent.gpg(create, b"");
    agent.signs("other");
    agent.decrypts("other");
    // Ends only the real agent, which comes back.
    let mut kill = agent.sandbox.command("gpgconf");
    assert!(
        kill.args(["--kill", "gpg-agent"])
            .status()
            .unwrap()
            .success()
    );
    agent.decrypts("other");
    agent.signs(&ours);
    let listed = agent.gpg("--with-colons -K", b"");
    let listed = String::from_utf8(listed).unwrap();
    assert_eq!(listed.matches("\nsec:").count() + 1, 2, "{listed}");
}

#[test]
fn removed_key_is_not_offered_again() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let id = agent.generate();
    agent.signs(&id);
    agent.client().remove(&id).unwrap();
    std::thread::sleep(Duration::from_millis(2100));
    assert!(
        !agent
            .run(&format!("-u {id} -bs"), b"hello")
            .status
            .success()
    );
    assert_eq!(
        agent.client().status().unwrap().keys,
        [] as [km_agent::client::HeldKey; 0]
    );
    // Until the user adds it.
    let passphrase = SecretString::from("secret");
    let mut client = agent.client();
    client
        .add_pgp(&id, Some(&passphrase), Policy::default())
        .unwrap();
    agent.signs(&id);
}

#[test]
fn other_computers_need_an_approval_each_time() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let [sign, _] = keygrips(&agent.generate(), &agent);
    let mut talk = Talk::start(&agent.extra);
    let mut signs = || {
        assert_eq!(talk.ask(&format!("SIGKEY {sign}")), "OK");
        assert_eq!(talk.ask(DIGEST), "OK");
        talk.ask("PKSIGN") == "OK"
    };
    assert!(signs() && signs());
    agent.user.refuses.store(true, Ordering::SeqCst);
    assert!(!signs());
    let asked = agent.user.approved.lock().unwrap();
    assert_eq!(asked.len(), 3);
    assert!(asked.iter().all(|request| request.forwarded));
    drop(asked);
    // The real agent refuses what is not for them.
    assert!(talk.ask("GENKEY").starts_with("ERR"));
}

#[test]
fn agent_of_gnupg_is_not_pushed_aside() {
    if !have_tools(&TOOLS) {
        return;
    }
    let first = Agent::start();
    let id = first.generate();
    let setup = Setup {
        socket: first.sandbox.path().join("run/second.sock"),
        passed: None,
        openpgp: PathBuf::new(),
        others: Vec::new(),
        offers: Box::new(Vec::new),
        files: Box::new(Vec::new),
        devices: None,
        cards: None,
        gnupg: Some(Ok(gnupg::Setup {
            socket: first.socket.clone(),
            extra: None,
            ssh: None,
            passed: [None, None],
            directory: first.sandbox.path().join("run/second"),
            program: PathBuf::from("/nonexistent"),
            home: None,
        })),
        approver: Arc::new(User::default()),
        preferences: Box::new(Preferences::default),
    };
    let socket = setup.socket.clone();
    let (sender, ready) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        server::run(setup, || sender.send(()).unwrap()).unwrap();
    });
    // It waits for the disk, which can take long while that is busy.
    ready.recv_timeout(Duration::from_secs(60)).unwrap();
    let mut second = Client::connect(&socket).unwrap();
    let status = second.status().unwrap().gnupg.unwrap();
    assert!(status.problem.is_some(), "{status:?}");
    second.stop().unwrap();
    thread.join().unwrap();
    first.signs(&id);
}

#[test]
fn gpg_works_although_the_socket_for_others_is_taken() {
    if !have_tools(&TOOLS) {
        return;
    }
    let mut other = None;
    let agent = Agent::launch(
        |_| None,
        |setup| {
            let extra = setup.extra.as_ref().unwrap();
            create_private_dir(extra.parent().unwrap()).unwrap();
            other = Some(UnixListener::bind(extra).unwrap());
            Ok(setup)
        },
    );
    agent.signs(&agent.generate());
    let status = agent.client().status().unwrap().gnupg.unwrap();
    assert_eq!(status.problem, None);
    assert!(status.extra_problem.is_some(), "{status:?}");
}

#[test]
fn programs_learn_that_the_agent_cannot_help() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::launch(
        |_| None,
        |setup| {
            let extra = setup.extra.unwrap();
            create_private_dir(extra.parent().unwrap()).unwrap();
            let passed = [&setup.socket, &extra].map(|path| UnixListener::bind(path).ok());
            let problem = "no\nGnuPG".to_owned();
            Err(gnupg::Broken { passed, problem })
        },
    );
    let status = agent.client().status().unwrap().gnupg.unwrap();
    assert_eq!(status.problem.as_deref(), Some("no\nGnuPG"));
    assert_eq!(status.socket, agent.socket);
    // Another computer does not learn the reason.
    for (socket, reason) in [
        (&agent.socket, "no GnuPG"),
        (&agent.extra, "this agent cannot serve GnuPG"),
    ] {
        let stream = UnixStream::connect(socket).unwrap();
        let patience = Some(Duration::from_secs(10));
        stream.set_read_timeout(patience).unwrap();
        let mut answer = String::new();
        BufReader::new(stream).read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("ERR ") && answer.ends_with(&format!("{reason}\n")));
    }
}

#[test]
fn ssh_keys_of_gnupg_are_reached_through_us() {
    if !have_tools(&TOOLS) || !have_tools(&["ssh-add", "ssh-keygen"]) {
        return;
    }
    let agent = Agent::start();
    let id = "--passphrase EMPTY --quick-generate-key Theirs ed25519 auth never";
    agent.gpg(id, b"");
    let grip = agent.gpg("--with-colons --with-keygrip -K Theirs", b"");
    let grip = String::from_utf8(grip).unwrap();
    let grip = grip.lines().find_map(|line| line.strip_prefix("grp:"));
    let grip = grip.unwrap().trim_matches(':').to_owned();
    agent.sandbox.write("sshcontrol", format!("{grip} 0\n"));
    let ssh = |tool: &str, arguments: &str| {
        let mut command = agent.sandbox.command(tool);
        command
            .env("SSH_AUTH_SOCK", agent.sandbox.path().join("run/agent.sock"))
            .args(arguments.split(' '))
            .stdin(std::process::Stdio::null());
        command.output().unwrap()
    };
    let listed = ssh("ssh-add", "-L");
    assert!(listed.status.success(), "{listed:?}");
    agent.sandbox.write("theirs.pub", &listed.stdout);
    agent.sandbox.write("message", "hello");
    let signed = ssh("ssh-keygen", "-Y sign -n git -f theirs.pub message");
    assert!(signed.status.success(), "{signed:?}");
    let status = agent.client().status().unwrap();
    assert_eq!(status.others[0].keys, Some(1));
    assert_eq!(
        Some(&status.others[0].socket),
        status.gnupg.unwrap().ssh.as_ref()
    );
}

#[test]
fn nonsense_does_no_harm() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let id = agent.generate();
    let [sign, decrypt] = keygrips(&id, &agent);
    let mut talk = Talk::start(&agent.socket);
    for line in [
        "PKSIGN",
        "SIGKEY",
        "SIGKEY zz",
        "HAVEKEY",
        "NOSUCHCOMMAND",
        "SETHASH",
    ] {
        assert!(talk.ask(line).starts_with("ERR"), "{line}");
    }
    assert_eq!(talk.ask(&format!("SIGKEY {sign}")), "OK");
    assert!(talk.ask("PKSIGN").starts_with("ERR"), "without a digest");
    for digest in ["8 00", "8 zz", "2 00", "--inquire", "--hash=md5 00", "8"] {
        let answer = talk.ask(&format!("SETHASH {digest}"));
        let answer = if answer == "OK" {
            talk.ask("PKSIGN")
        } else {
            answer
        };
        assert!(answer.starts_with("ERR"), "{digest}");
    }
    for data in [
        &b"D ("[..],
        b"D (7:enc-val)",
        b"D %",
        b"X",
        b"D (7:enc-val(4:ecdh(1:e1:%00)))",
    ] {
        assert_eq!(talk.ask(&format!("SETKEY {decrypt}")), "OK");
        talk.send(b"PKDECRYPT");
        while !talk.line().starts_with("INQUIRE") {}
        talk.send(data);
        assert!(talk.ask("END").starts_with("ERR"));
    }
    // Too long, so that the connection ends.
    talk.send(&vec![b'A'; 100_000]);
    assert_eq!(talk.ask("NOP"), "");
    agent.signs(&id);
}

#[test]
fn script_sends_the_passphrase_of_our_key() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let id = agent.generate();
    agent.user.absent.store(true, Ordering::SeqCst);
    agent.sandbox.write("message", "hello");
    let sealed = agent.gpg(&format!("-r {id} -e"), b"secret text");
    agent.sandbox.write("sealed", sealed);

    let sign = format!("-u {id} -o signature -b message");
    let refused = agent.with_passphrase("wrong", &sign).unwrap_err();
    assert!(refused.contains("Bad passphrase"), "{refused}");
    assert!(!refused.contains("cancel"), "{refused}");
    agent.with_passphrase("secret", &sign).unwrap();
    agent.gpg("--verify signature message", b"");
    // The key is unlocked now, but nobody has agreed to this use of it.
    let refused = agent.with_passphrase("wrong", "-d sealed").unwrap_err();
    assert!(refused.contains("Bad passphrase"), "{refused}");
    let opened = agent.with_passphrase("secret", "-d sealed").unwrap();
    assert_eq!(opened, b"secret text");
    // The first passphrase still counts as a yes.
    agent.gpg(&sign, b"");
    assert_eq!(agent.questions(), 0);
}

#[test]
fn script_opens_a_message_with_a_locked_key() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let id = agent.generate();
    let sealed = agent.gpg(&format!("-r {id} -e"), b"secret text");
    agent.sandbox.write("sealed", sealed);
    let refused = agent.with_passphrase("wrong", "-d sealed").unwrap_err();
    assert!(refused.contains("Bad passphrase"), "{refused}");
    let opened = agent.with_passphrase("secret", "-d sealed").unwrap();
    assert_eq!(opened, b"secret text");
    // Although someone is there to ask.
    assert_eq!(agent.questions(), 0);
}

#[test]
fn script_sends_the_passphrase_of_a_key_of_gnupg() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let create = "--quick-gen-key other default default never";
    agent.with_passphrase("theirs", create).unwrap();
    agent.sandbox.write("message", "hello");
    let forget = || {
        let mut kill = agent.sandbox.command("gpgconf");
        let killed = kill.args(["--kill", "gpg-agent"]).status().unwrap();
        assert!(killed.success());
    };
    // It remembers the passphrase of a new key.
    forget();
    let sign = "-u other -o signature -b message";
    let refused = agent.with_passphrase("wrong", sign).unwrap_err();
    assert!(refused.contains("Bad passphrase"), "{refused}");
    agent.with_passphrase("theirs", sign).unwrap();
    agent.gpg("--verify signature message", b"");
}

#[test]
fn passphrase_does_not_replace_the_approval_of_a_key_without_one() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let id = agent.generate_with(None);
    agent.sandbox.write("message", "hello");
    let sign = format!("-u {id} -o signature -b message");
    let refused = agent.with_passphrase("anything", &sign).unwrap_err();
    assert!(refused.contains("No pinentry"), "{refused}");
    assert_eq!(agent.questions(), 0);
    let mut client = agent.client();
    client.add_pgp(&id, None, Policy::default()).unwrap();
    agent.with_passphrase("anything", &sign).unwrap();
}

#[test]
fn way_to_ask_is_as_in_the_agent_of_gnupg() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let [sign, _] = keygrips(&agent.generate(), &agent);
    agent.user.absent.store(true, Ordering::SeqCst);
    let mut talk = Talk::start(&agent.socket);
    let has_key = format!("HAVEKEY {sign}");
    let choose = format!("SIGKEY {sign}");
    assert!(talk.ask(&has_key).starts_with("ERR"));
    assert!(talk.ask("OPTION pinentry-mode=bogus").starts_with("ERR"));
    assert_eq!(talk.ask("OPTION pinentry-mode=loopback"), "OK");
    // A program sends this between two uses of a key.
    assert_eq!(talk.ask("RESET"), "OK");
    assert_eq!(talk.ask(&has_key), "OK");
    let info = talk.ask(&format!("KEYINFO {sign}"));
    assert_eq!(info, "OK");
    assert_eq!(talk.ask(&choose), "OK");
    assert_eq!(talk.ask(DIGEST), "OK");
    for (passphrase, code) in [
        (&b"wrong"[..], "67108875"),
        (b"", "67109041"),
        (b"\xff", "67108875"),
        (&[b'x'; 256], "67109137"),
    ] {
        let answer = talk.ask_with(passphrase, "PKSIGN");
        assert!(answer.starts_with(&format!("ERR {code} ")), "{answer}");
    }
    // Written in several lines, and with a byte in another way.
    talk.send(b"PKSIGN");
    while talk.line() != "INQUIRE PASSPHRASE" {}
    talk.send(b"D sec");
    talk.send(b"D %72et");
    assert_eq!(talk.ask("END"), "OK");
    assert_eq!(agent.questions(), 0);
}

#[test]
fn program_can_forbid_every_question() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let [sign, _] = keygrips(&agent.generate(), &agent);
    let mut talk = Talk::start(&agent.socket);
    assert_eq!(talk.ask(&format!("SIGKEY {sign}")), "OK");
    assert_eq!(talk.ask(DIGEST), "OK");
    for (mode, code) in [("cancel", "67108963"), ("error", "67108949")] {
        assert_eq!(talk.ask(&format!("OPTION pinentry-mode={mode}")), "OK");
        let answer = talk.ask("PKSIGN");
        assert!(answer.starts_with(&format!("ERR {code} ")), "{answer}");
    }
    assert_eq!(agent.questions(), 0);
    assert_eq!(talk.ask("OPTION pinentry-mode=ask"), "OK");
    assert_eq!(talk.ask("PKSIGN"), "OK");
    assert_eq!(agent.unlocked(), 1);
}

#[test]
fn other_computers_cannot_send_a_passphrase() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let [sign, _] = keygrips(&agent.generate(), &agent);
    let mut talk = Talk::start(&agent.extra);
    let answer = talk.ask("OPTION pinentry-mode=loopback");
    assert!(answer.contains("Forbidden"), "{answer}");
    assert_eq!(talk.ask(&format!("SIGKEY {sign}")), "OK");
    assert_eq!(talk.ask(DIGEST), "OK");
    // The user is asked as always.
    assert_eq!(talk.ask("PKSIGN"), "OK");
    assert_eq!(agent.unlocked(), 1);
}

#[test]
fn script_cannot_send_the_pin_of_a_card() {
    if !have_tools(&TOOLS) {
        return;
    }
    let (agent, id) = Agent::with_card();
    agent.sandbox.write("message", "hello");
    let sign = format!("-u {id} -o signature -b message");
    let refused = agent.with_passphrase("123456", &sign).unwrap_err();
    assert!(refused.contains("No pinentry"), "{refused}");
    assert_eq!(agent.questions(), 0);
    agent.gpg(&sign, b"");
    // The card is unlocked, and this use of it was approved.
    agent.with_passphrase("wrong", &sign).unwrap();
}

/// Sends `ssh-add -x` or `-X` without its question.
fn lock(agent: &Agent, kind: u8, password: &str) {
    let length = |length: usize| u32::try_from(length).unwrap().to_be_bytes();
    let password = [&length(password.len())[..], password.as_bytes()].concat();
    let message = [&length(1 + password.len())[..], &[kind], &password].concat();
    let mut stream = UnixStream::connect(agent.sandbox.path().join("run/agent.sock")).unwrap();
    stream.write_all(&message).unwrap();
    let mut answer = [0; 5];
    stream.read_exact(&mut answer).unwrap();
    assert_eq!(answer, [0, 0, 0, 1, 6]);
}

#[test]
fn locked_agent_uses_no_key_of_gnupg() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let create = "--passphrase EMPTY --quick-gen-key other default default never";
    agent.gpg(create, b"");
    let listed = agent.gpg("--with-colons --with-keygrip -K other", b"");
    let listed = String::from_utf8(listed).unwrap();
    let grip = listed.lines().find_map(|line| line.strip_prefix("grp:"));
    let grip = grip.unwrap().trim_matches(':');
    // Chosen before, and in the middle of a request.
    let mut signs = Talk::start(&agent.socket);
    assert_eq!(signs.ask(&format!("SIGKEY {grip}")), "OK");
    assert_eq!(signs.ask(DIGEST), "OK");
    let mut decrypts = Talk::start(&agent.socket);
    assert_eq!(decrypts.ask(&format!("SETKEY {grip}")), "OK");
    decrypts.send(b"PKDECRYPT");
    while decrypts.line() != "INQUIRE CIPHERTEXT" {}
    lock(&agent, 22, "password");
    let missing = "67108881 No secret key";
    for command in [
        format!("HAVEKEY {grip}"),
        format!("KEYINFO {grip}"),
        "HAVEKEY --list".to_owned(),
        "KEYINFO --list".to_owned(),
        "PKSIGN".to_owned(),
        format!("SIGKEY {grip}"),
        format!("READKEY {grip}"),
    ] {
        let answer = signs.ask(&command);
        assert!(answer.contains(missing), "{command}: {answer}");
    }
    for command in [
        "GETINFO pid",
        "KILLAGENT",
        "CLEAR_PASSPHRASE x",
        "PUT_SECRET x",
        "nonsense",
    ] {
        let answer = signs.ask(command);
        assert!(answer.contains("Forbidden"), "{command}: {answer}");
    }
    for command in [
        "OPTION ttyname=/dev/null",
        "GETINFO version",
        "NOP",
        "RESET",
    ] {
        assert_eq!(signs.ask(command), "OK", "{command}");
    }
    decrypts.send(b"D 1");
    decrypts.send(b"END");
    // It ends without an answer from the real agent.
    assert_eq!(decrypts.line(), "");
    lock(&agent, 23, "password");
    assert_eq!(signs.ask(&format!("HAVEKEY {grip}")), "OK");
    agent.signs("other");
}

#[test]
fn other_computers_learn_as_little_as_from_gnupg() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    let [sign, _] = keygrips(&agent.generate(), &agent);
    let mut talk = Talk::start(&agent.extra);
    // The first one starts the agent of GnuPG, which stands behind ours.
    let mut real = Talk::start(&agent.sandbox.path().join("run/gnupg/S.extra"));
    for command in [
        "HAVEKEY --list",
        "HAVEKEY --list=1000",
        "GETINFO pid",
        "GETINFO socket_name",
        "READKEY 0000000000000000000000000000000000000000",
    ] {
        for talk in [&mut talk, &mut real] {
            let answer = talk.ask(command);
            assert!(answer.contains("Forbidden"), "{command}: {answer}");
        }
    }
    let answer = talk.ask(&format!("READKEY {sign}"));
    assert!(answer.contains("Forbidden"), "{answer}");
    for command in ["KEYINFO --list", "KEYINFO --ssh-list"] {
        for talk in [&mut talk, &mut real] {
            talk.send(command.as_bytes());
            assert_eq!(talk.line(), "OK", "{command}");
        }
    }
    // It must know the name of a key to use it.
    assert_eq!(talk.ask(&format!("HAVEKEY {sign}")), "OK");
    let mut greeting = String::new();
    BufReader::new(UnixStream::connect(&agent.extra).unwrap())
        .read_line(&mut greeting)
        .unwrap();
    assert_eq!(greeting, "OK Pleased to meet you\n");
}

/// How often parts of a secret are in the memory of this process. It is hidden, so that
/// it is not found itself.
#[cfg(target_os = "linux")]
fn copies(hidden: &[u8]) -> usize {
    use std::os::unix::fs::FileExt as _;
    // Encoded, some bytes of it look different.
    let parts = hidden.as_chunks::<8>().0;
    let parts: Vec<_> = parts.iter().map(|part| u64::from_be_bytes(*part)).collect();
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let memory = std::fs::File::open("/proc/self/mem").unwrap();
    let mut found = 0;
    for line in maps.lines().filter(|line| line.contains(" rw-p ")) {
        let (start, end) = line.split_once(' ').unwrap().0.split_once('-').unwrap();
        let [start, end] = [start, end].map(|n| u64::from_str_radix(n, 16).unwrap());
        let mut part = vec![0; usize::try_from(end - start).unwrap()];
        // Some parts cannot be read.
        if memory.read_exact_at(&mut part, start).is_ok() {
            let mut last = 0;
            for byte in &part {
                last = last << 8 | u64::from(*byte);
                found += usize::from(parts.contains(&!last));
            }
        }
        part.fill(0);
    }
    found
}

/// Opens a message with an RSA key, for which the agent gives the whole session
/// key to `gpg`.
#[cfg(target_os = "linux")]
#[test]
fn session_keys_are_erased() {
    if !have_tools(&TOOLS) {
        return;
    }
    let agent = Agent::start();
    // One key stays with the agent of GnuPG, the other one moves to us.
    agent.gpg(
        "--passphrase EMPTY --quick-gen-key Theirs rsa2048 encr never",
        b"",
    );
    let origin = Sandbox::new();
    let gpg = |arguments: &str| {
        let common = "--batch --yes --pinentry-mode loopback --passphrase secret";
        let arguments: Vec<_> = common.split(' ').chain(arguments.split(' ')).collect();
        origin.run_ok("gpg", &arguments, b"")
    };
    gpg("--quick-gen-key Ours rsa2048 sign never");
    let listed = String::from_utf8(gpg("--with-colons -k")).unwrap();
    let id = listed.lines().find(|line| line.starts_with("fpr")).unwrap();
    let id = id.split(':').nth(9).unwrap();
    gpg(&format!("--quick-add-key {id} rsa2048 encr never"));
    agent.import(&gpg("--export-secret-keys"), &gpg("--export"));
    for user in ["Theirs", "Ours"] {
        let mut left = 0;
        for _ in 0..3 {
            let sealed = agent.gpg(&format!("-r {user} -e"), b"text");
            let opened = agent.run("--show-session-key -d", &sealed);
            let shown = String::from_utf8(opened.stderr).unwrap();
            let key = shown.split_once("session key: '9:");
            let (_, key) = key.unwrap_or_else(|| panic!("{user}: {shown}"));
            let key = &key.as_bytes()[..64];
            let digit = |byte: u8| char::from(byte).to_digit(16).unwrap();
            let hidden: Vec<u8> = key
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[a, b]| !u8::try_from(digit(*a) << 4 | digit(*b)).unwrap())
                .collect();
            left += copies(&hidden);
        }
        assert_eq!(left, 0, "{user}");
    }
}
