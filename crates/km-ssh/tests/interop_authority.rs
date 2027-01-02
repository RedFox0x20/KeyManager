//! Certificates of our authorities, checked by OpenSSH, and a whole key
//! rotation, all with a throwaway server.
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
use km_platform::tools::{POST_QUANTUM_SSH_KEY, SshSupport, Support};
use km_ssh::authority::{Authorities, Certificate, Kind, Request, Status};
use km_ssh::login::{Commands, Login};
use km_ssh::rotation::{
    HostsWithKey, Identity, RotationError, Rotations, Step, hosts_with_key, remove_old_key, retire,
};
use km_ssh::session::{Client, HostKeyIssue, Outcome, TestReport};
use km_ssh::store::{KeyEntry, KeyStore, PrivatePart};
use km_testkit::{Sandbox, find_tool, have_recent_tools, have_tools, skip};
use secrecy::SecretString;
use std::io::Write as _;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TOOLS: [&str; 5] = ["ssh", "sshd", "ssh-keygen", "ssh-agent", "ssh-add"];
const HOUR: u64 = 60 * 60;

fn now() -> u64 {
    let time = SystemTime::now().duration_since(UNIX_EPOCH);
    time.unwrap().as_secs()
}

/// Kinds of authorities that OpenSSH accepts by itself, the best one first. Version
/// 10.6p1 knows post-quantum keys, but does not accept them for authorities.
fn accepted_algorithms() -> Vec<SshAlgorithm> {
    if SshSupport::ask().authority(POST_QUANTUM_SSH_KEY) == Support::Yes {
        return vec![SshAlgorithm::default(), SshAlgorithm::Ed25519];
    }
    let reason = "OpenSSH does not accept post-quantum authorities";
    let required = std::env::var("KM_REQUIRE_INTEROP").as_deref() == Ok("1");
    assert!(!required, "{reason}");
    skip(reason);
    vec![SshAlgorithm::Ed25519]
}

/// The account that runs the tests, since a server without special rights lets
/// in nobody else.
fn account() -> String {
    let output = std::process::Command::new("id").arg("-un").output();
    String::from_utf8(output.unwrap().stdout)
        .unwrap()
        .trim()
        .to_owned()
}

struct Server {
    process: Child,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Starts a server on the loopback interface. `command` replaces everything
/// that sessions want to run, since they run as the developer's own account.
fn serve(sandbox: &Sandbox, options: &str, command: &str) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let config = format!(
        "Port {port}\nListenAddress 127.0.0.1\nPidFile none\nStrictModes no\nUsePAM no\n\
         PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitUserRC no\n\
         PerSourcePenalties no\nForceCommand {command}\n{options}"
    );
    let config = sandbox.write(&format!("sshd_config_{port}"), config);
    let program = find_tool("sshd").unwrap().canonicalize().unwrap();
    let process = std::process::Command::new(program)
        .args(["-D", "-e", "-f"])
        .arg(config)
        .stderr(std::fs::File::create(sandbox.path().join("log")).unwrap())
        .spawn()
        .unwrap();
    let server = Server { process, port };
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "sshd did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    server
}

struct World {
    sandbox: Sandbox,
    authorities: Authorities,
    keys: KeyStore,
    host_key: KeyEntry,
}

impl World {
    fn new(algorithm: SshAlgorithm) -> Self {
        let sandbox = Sandbox::new();
        let authorities = Authorities::new(sandbox.path().join("ca"));
        authorities.create("test", algorithm, None).unwrap();
        let keys = KeyStore::new(sandbox.path().join("keys"));
        let host_key = keys.generate("host", algorithm, "", None).unwrap();
        keys.generate("id", algorithm, "me", None).unwrap();
        Self {
            sandbox,
            authorities,
            keys,
            host_key,
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.sandbox.path().join(name)
    }

    fn issue(&self, key: &str, request: &Request) -> Certificate {
        let public_key = self.keys.get(key).unwrap().public_key;
        let certificate = self
            .authorities
            .issue("test", None, &public_key, request)
            .unwrap();
        self.sandbox
            .write(&format!("keys/{key}-cert.pub"), &certificate.text);
        certificate
    }

    fn authority_file(&self) -> PathBuf {
        let key = self.authorities.get("test").unwrap().key.public_key;
        self.sandbox.write("ca.pub", key)
    }

    /// Lets the client know the server by the given line.
    fn client(&self, port: u16, known: &str) -> Client {
        self.sandbox.write("known", known);
        let dir = self.sandbox.path().display();
        let config = format!(
            "Host test\n  HostName 127.0.0.1\n  HostKeyAlias test.example.org\n  Port {port}\n  \
             IdentityFile {dir}/keys/id\n  IdentitiesOnly yes\n  IdentityAgent none\n  \
             UserKnownHostsFile {dir}/known\n  GlobalKnownHostsFile /dev/null\n"
        );
        Client::with_config(self.sandbox.write("config", config))
    }
}

fn user_request(principal: &str) -> Request {
    Request {
        kind: Kind::User,
        key_id: "me@laptop".to_owned(),
        principals: vec![principal.to_owned()],
        valid_after: now() - HOUR,
        valid_before: now() + HOUR,
        force_command: None,
        source_addresses: Vec::new(),
        extensions: vec!["permit-pty".to_owned()],
    }
}

fn host_request(name: &str) -> Request {
    Request {
        kind: Kind::Host,
        key_id: name.to_owned(),
        extensions: Vec::new(),
        ..user_request(name)
    }
}

#[test]
fn openssh_shows_what_we_put_into_a_certificate() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    for &algorithm in SshAlgorithm::ALL {
        let world = World::new(algorithm);
        let request = Request {
            principals: vec!["alice".to_owned(), "deploy".to_owned()],
            force_command: Some("/bin/backup --all".to_owned()),
            source_addresses: vec!["192.0.2.0/24".to_owned(), "2001:db8::/32".to_owned()],
            extensions: vec!["permit-user-rc".to_owned(), "permit-pty".to_owned()],
            ..user_request("alice")
        };
        let serial = world.issue("id", &request).serial;
        let serial = format!("Serial: {serial}\n");
        let shown = world
            .sandbox
            .run_ok("ssh-keygen", &["-L", "-f", "keys/id-cert.pub"], b"");
        let shown = String::from_utf8(shown).unwrap();
        for expected in [
            "user certificate",
            "Key ID: \"me@laptop\"",
            &serial,
            "alice\n",
            "deploy\n",
            "force-command /bin/backup --all\n",
            "source-address 192.0.2.0/24,2001:db8::/32\n",
            "permit-pty\n",
            "permit-user-rc\n",
        ] {
            assert!(shown.contains(expected), "{expected} is not in {shown}");
        }
    }
}

#[test]
fn we_read_certificates_made_by_openssh() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let world = World::new(SshAlgorithm::default());
    let arguments = "-q -s ca/test/authority -I someone -z 7 -n a,b -V +1h \
                     -O clear -O permit-pty -O force-command=ls keys/id.pub";
    let arguments: Vec<_> = arguments.split_whitespace().collect();
    world.sandbox.run_ok("ssh-keygen", &arguments, b"");
    let text = std::fs::read_to_string(world.file("keys/id-cert.pub")).unwrap();
    let certificate = Certificate::parse(&text).unwrap();
    assert!(certificate.intact);
    assert_eq!((certificate.serial, certificate.kind), (7, Kind::User));
    assert_eq!(certificate.principals, ["a", "b"]);
    assert_eq!(certificate.extensions, ["permit-pty"]);
    let limits = [("force-command".to_owned(), "ls".to_owned())];
    assert_eq!(certificate.critical_options, limits);
    assert_eq!(certificate.status(now()), Status::Valid);
    // It is not mistaken for a key of its own.
    assert_eq!(world.keys.list().unwrap().len(), 2);
}

#[test]
fn server_accepts_only_certificates_that_are_in_order() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    for algorithm in accepted_algorithms() {
        let world = World::new(algorithm);
        let me = account();
        let authority = world.authority_file();
        // Empty at first, and servers need the file nevertheless.
        let list = world.authorities.revocation_list("test").unwrap();
        let options = format!(
            "HostKey {}\nTrustedUserCAKeys {}\nRevokedKeys {}\nAuthorizedKeysFile none\n",
            world.host_key.path.display(),
            authority.display(),
            list.display()
        );
        let server = serve(&world.sandbox, &options, "true");
        let known = format!("test.example.org {}\n", world.host_key.public_key);
        let client = world.client(server.port, &known);
        let login = |request: &Request| {
            let certificate = world.issue("id", request);
            (certificate, client.test("test").unwrap())
        };
        let outcome = |report: &TestReport| report.outcome;

        let (first, report) = login(&user_request(&me));
        assert_eq!(outcome(&report), Outcome::Success, "{report:?}");
        world.authorities.revoke("test", first.serial).unwrap();
        let report = client.test("test").unwrap();
        assert_eq!(outcome(&report), Outcome::AuthenticationFailed);
        let states = world.authorities.issued("test").unwrap().certificates;
        assert!(states[0].revoked);

        // The list names certificates, so a new one for the same key works.
        let (_, report) = login(&user_request(&me));
        assert_eq!(outcome(&report), Outcome::Success, "{report:?}");
        let (_, report) = login(&Request {
            source_addresses: vec!["127.0.0.0/8".to_owned()],
            ..user_request(&me)
        });
        assert_eq!(outcome(&report), Outcome::Success, "{report:?}");

        let refused = [
            (user_request("someone-else"), "not a listed principal"),
            (
                Request {
                    valid_before: now() - 1,
                    ..user_request(&me)
                },
                "expired",
            ),
            (
                Request {
                    valid_after: now() + HOUR / 2,
                    ..user_request(&me)
                },
                "not yet valid",
            ),
            (
                Request {
                    source_addresses: vec!["192.0.2.0/24".to_owned()],
                    ..user_request(&me)
                },
                "not from a permitted source address",
            ),
            (host_request(&me), ""),
        ];
        for (request, reason) in refused {
            world.sandbox.write("log", "");
            let (_, report) = login(&request);
            let expected = Outcome::AuthenticationFailed;
            assert_eq!(outcome(&report), expected, "{request:?}");
            // The server decided this, not the client.
            let log = std::fs::read_to_string(world.file("log")).unwrap();
            assert!(log.contains(reason), "{reason}: {log}");
        }
    }
}

/// A certificate that this computer does not know, as after restoring an old
/// backup or with a second computer.
fn issue_elsewhere(world: &World, serial: &str) -> String {
    let me = account();
    let arguments = [
        "-q",
        "-s",
        "ca/test/authority",
        "-I",
        "me",
        "-z",
        serial,
        "-n",
        &me,
        "-V",
        "+1h",
        "keys/id.pub",
    ];
    world.sandbox.run_ok("ssh-keygen", &arguments, b"");
    std::fs::read_to_string(world.file("keys/id-cert.pub")).unwrap()
}

#[test]
fn server_refuses_unknown_certificates_after_revoking_them() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    for algorithm in accepted_algorithms() {
        for (serial, by_key) in [("7", false), ("0", false), ("8", true)] {
            let world = World::new(algorithm);
            let authority = world.authority_file();
            let list = world.authorities.revocation_list("test").unwrap();
            let options = format!(
                "HostKey {}\nTrustedUserCAKeys {}\nRevokedKeys {}\nAuthorizedKeysFile none\n",
                world.host_key.path.display(),
                authority.display(),
                list.display()
            );
            let server = serve(&world.sandbox, &options, "true");
            let known = format!("test.example.org {}\n", world.host_key.public_key);
            let client = world.client(server.port, &known);
            let text = issue_elsewhere(&world, serial);
            assert_eq!(client.test("test").unwrap().outcome, Outcome::Success);
            if by_key {
                let key = world.keys.get("id").unwrap().public_key;
                world.authorities.revoke_key("test", &key).unwrap();
            } else {
                world.authorities.revoke_certificate("test", &text).unwrap();
            }
            let outcome = client.test("test").unwrap().outcome;
            assert_eq!(outcome, Outcome::AuthenticationFailed, "{serial}");
        }
    }
}

#[test]
fn client_trusts_a_server_by_its_certificate() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let world = World::new(accepted_algorithms()[0]);
    let public_key = world.keys.get("id").unwrap().public_key;
    let authorized = world.sandbox.write("authorized", public_key);
    let authority = world.authorities.get("test").unwrap();
    let known = authority.setup("*.example.org").trust_hosts;
    let connect = |options_of_client: &str| {
        let options = format!(
            "HostKey {0}\nHostCertificate {0}-cert.pub\nAuthorizedKeysFile {1}\n",
            world.host_key.path.display(),
            authorized.display()
        );
        let server = serve(&world.sandbox, &options, "true");
        let client = world.client(server.port, &known);
        let mut config = std::fs::OpenOptions::new();
        let mut config = config.append(true).open(world.file("config")).unwrap();
        config.write_all(options_of_client.as_bytes()).unwrap();
        let report = client.test("test").unwrap();
        (report.outcome, report.host_key_issue)
    };
    let problem = |issue| (Outcome::HostKeyProblem, Some(issue));
    world.issue("host", &host_request("other.example.org"));
    assert_eq!(connect(""), problem(HostKeyIssue::New));

    let certificate = world.issue("host", &host_request("test.example.org"));
    let list = world.authorities.revocation_list("test").unwrap();
    let refuse = authority.setup("*").refuse_hosts;
    let refuse = refuse.replace("~/.ssh/test.krl", &list.display().to_string());
    assert_eq!(connect(&refuse), (Outcome::Success, None));
    world
        .authorities
        .revoke("test", certificate.serial)
        .unwrap();
    assert_eq!(connect(&refuse), problem(HostKeyIssue::Revoked));
}

#[test]
fn changed_key_of_a_server_is_told_apart_and_can_be_forgotten() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let world = World::new(SshAlgorithm::Ed25519);
    let id = world.keys.get("id").unwrap().public_key;
    let authorized = world.sandbox.write("authorized", &id);
    let host_key = &world.host_key;
    let options = format!(
        "HostKey {}\nAuthorizedKeysFile {}\n",
        host_key.path.display(),
        authorized.display()
    );
    let server = serve(&world.sandbox, &options, "true");
    // Any other key does.
    let known = format!("test.example.org {id}\n");
    let client = world.client(server.port, &known);
    // A second name, which goes through the first server.
    let config = std::fs::read_to_string(world.file("config")).unwrap();
    let jump = config
        .replace("Host test\n", "Host behind\n")
        .replace("test.example.org", "behind.example.org");
    let program = format!("ssh -v -F {} -W %h:%p test", world.file("config").display());
    let jump = format!("{config}{jump}  ProxyCommand {program}\n");
    world.sandbox.write("config", jump);
    let issue = |host: &str| {
        let report = client.test(host).unwrap();
        assert_eq!(report.host_key.as_ref(), Some(&host_key.fingerprint));
        (report.outcome, report.host_key_issue)
    };
    let problem = |issue| (Outcome::HostKeyProblem, Some(issue));
    assert_eq!(issue("test"), problem(HostKeyIssue::Changed));
    assert_eq!(issue("behind"), problem(HostKeyIssue::OnTheWay));

    let host = client.known_host("test").unwrap();
    assert_eq!(host.name, "test.example.org");
    let removed = host.forget().unwrap().removed;
    assert_eq!(removed[0].file, world.file("known"));
    assert_eq!(issue("test"), problem(HostKeyIssue::New));

    let line = |name: &str| format!("{name}.example.org {}\n", host_key.public_key.trim());
    world.sandbox.write("known", line("test"));
    assert_eq!(issue("test"), (Outcome::Success, None));
    assert_eq!(issue("behind"), problem(HostKeyIssue::New));
    let both = format!("{}@revoked {}", line("test"), line("behind"));
    world.sandbox.write("known", both);
    assert_eq!(issue("behind"), problem(HostKeyIssue::Revoked));
}

/// Runs the commands of the client in a home directory of its own.
fn command_in(home: &Path) -> String {
    format!("HOME={} sh -c \"$SSH_ORIGINAL_COMMAND\"", home.display())
}

#[test]
fn a_key_is_replaced_without_losing_access() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let world = World::new(SshAlgorithm::Ed25519);
    let old = world.keys.get("id").unwrap();
    let remote = world.file("remote");
    std::fs::create_dir_all(remote.join(".ssh")).unwrap();
    let list = remote.join(".ssh/authorized_keys");
    let other = format!("{} other\n", world.host_key.public_key.trim());
    std::fs::write(&list, format!("{other}{}\n", old.public_key)).unwrap();
    let options = format!(
        "HostKey {}\nAuthorizedKeysFile {}\n",
        world.host_key.path.display(),
        list.display()
    );
    let server = serve(&world.sandbox, &options, &command_in(&remote));
    let known = format!("test.example.org {}\n", world.host_key.public_key);
    let client = world.client(server.port, &known);

    let hosts = ["test".to_owned(), "elsewhere".to_owned()];
    assert_eq!(
        hosts_with_key(&client, &hosts, &old.path).unwrap(),
        HostsWithKey {
            found: vec!["test".to_owned()],
            failed: Vec::new(),
        }
    );

    let secret = SecretString::from("correct horse");
    let new = world
        .keys
        .generate("next", SshAlgorithm::default(), "me", Some(&secret))
        .unwrap();
    let rotations = Rotations::new(world.file("rotations"));
    rotations.start(&old, &new).unwrap();
    let rotation = rotations.update("id", |r| r.add_host("test")).unwrap();
    let unlocked = world.keys.load("next", Some(&secret)).unwrap();
    let identity = Identity::new(&new, Some(&unlocked)).unwrap();

    // The login itself succeeds with the old key, which must not count.
    let test = identity.test(&client, "test").unwrap();
    assert_eq!(test.report.outcome, Outcome::Success);
    assert!(!test.works);
    let before = std::fs::read_to_string(&list).unwrap();
    let login = Login::open(&client, "test").unwrap();
    assert_eq!(login.commands(), Commands::Allowed);
    let error = remove_old_key(&login, &rotation);
    assert!(
        matches!(error, Err(RotationError::NewKeyMissing)),
        "{error:?}"
    );
    assert_eq!(std::fs::read_to_string(&list).unwrap(), before);

    login.install_key(&new.public_key).unwrap();
    assert!(identity.test(&client, "test").unwrap().works);
    let rotation = rotations.update("id", |r| r.set_step("test", Step::Verified));
    let login = identity.log_in(&client, "test").unwrap();
    remove_old_key(&login, &rotation.unwrap()).unwrap();
    let left = std::fs::read_to_string(&list).unwrap();
    assert_eq!(left, format!("{other}{}\n", new.public_key));
    assert!(identity.test(&client, "test").unwrap().works);
    let with_old = client.test("test").unwrap();
    assert_eq!(with_old.outcome, Outcome::AuthenticationFailed);

    let retired = retire(&old).unwrap();
    assert!(retired.exists() && !old.path.exists());
}

#[test]
fn authority_with_a_key_in_an_old_format_works() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let authorities = Authorities::new(sandbox.path().join("ca"));
    authorities
        .create("work", SshAlgorithm::Ed25519, None)
        .unwrap();
    let key = authorities.get("work").unwrap().key;
    let made = "-q -t ecdsa -b 384 -m PEM -N secret -f made".split(' ');
    sandbox.run_ok("ssh-keygen", &made.collect::<Vec<_>>(), b"");
    for (from, to) in [("made", ""), ("made.pub", ".pub")] {
        let to = format!("{}{to}", key.path.display());
        std::fs::copy(sandbox.path().join(from), to).unwrap();
    }
    assert!(authorities.get("work").unwrap().key.private.is_old());
    let secret = SecretString::from("secret");
    let kept = authorities.change_passphrase("work", Some(&secret), Some(&secret));
    assert!(kept.unwrap().is_some());
    let key = authorities.get("work").unwrap().key;
    assert_eq!(key.private, PrivatePart::Encrypted);
}
