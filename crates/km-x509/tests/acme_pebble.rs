//! Orders certificates from a local Pebble server.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::CertAlgorithm;
use km_testkit::pebble::Pebble;
use km_testkit::{Sandbox, have_tools};
use km_x509::acme::{AcmeError, Client, DnsRecord, Method, Observer, Server, Settings};
use km_x509::inspect::{self, CertificateInfo};
use km_x509::issue::{Subject, Template, Usage, now};
use km_x509::manage::{self, NewKey, find};
use km_x509::store::{PrivatePart, Store};
use secrecy::SecretString;
use std::net::Ipv4Addr;

struct World {
    pebble: Pebble,
    server: Server,
    store: Store,
    client: Client,
    sandbox: Sandbox,
}

/// Plays the user, who adds the records if there is a server for them.
struct User<'a> {
    pebble: Option<&'a Pebble>,
    notes: Vec<String>,
}

impl Observer for User<'_> {
    fn note(&mut self, text: &str) {
        self.notes.push(text.to_owned());
    }

    fn add_records(&mut self, records: &[DnsRecord]) -> bool {
        for record in records {
            if let Some(pebble) = self.pebble {
                pebble.add_record(&record.name, &record.value);
            }
        }
        self.pebble.is_some()
    }
}

/// A user who does not answer.
const fn nobody() -> User<'static> {
    User {
        pebble: None,
        notes: Vec::new(),
    }
}

impl World {
    /// Returns nothing when Pebble is not installed.
    fn new() -> Option<Self> {
        if !have_tools(&["pebble", "pebble-challtestsrv"]) {
            return None;
        }
        let sandbox = Sandbox::new();
        let own = Store::new(sandbox.path().join("server"));
        let template = Template {
            names: vec!["127.0.0.1".parse().unwrap()],
            usages: vec![Usage::Server],
            not_after: now() + 24 * 60 * 60,
            ..Template::default()
        };
        let key = |name| NewKey {
            name,
            algorithm: CertAlgorithm::EcdsaP256,
            passphrase: None,
        };
        let root = Subject {
            common_name: "Pebble root".to_owned(),
            ..Subject::default()
        };
        let end = template.not_after;
        manage::create_authority(&own, &key("root"), None, &root, end, None).unwrap();
        let issuer = manage::open_authority(&own, "root", None).unwrap();
        manage::create_certificate(&own, &key("web"), Some(&issuer), &template).unwrap();
        let certificate = own.get("web").unwrap().chain;
        let secret = own.read("web", "key.pem").unwrap().unwrap();
        let pebble = Pebble::start(&sandbox, &certificate, &secret);
        let root = own.get("root").unwrap().chain;
        let store = Store::new(sandbox.path().join("store"));
        Some(Self {
            server: Server::custom(&pebble.url(), Some(root)).unwrap(),
            client: Client::new(sandbox.path().join("acme"), store.clone()),
            store,
            pebble,
            sandbox,
        })
    }

    fn with_account() -> Option<Self> {
        let world = Self::new()?;
        world
            .client
            .accept_terms(&world.server, "me@example.org")
            .unwrap();
        Some(world)
    }

    fn settings(&self, names: &[&str], method: Method) -> Settings {
        Settings {
            server: self.server.clone(),
            names: names.iter().map(|name| name.parse().unwrap()).collect(),
            algorithm: CertAlgorithm::EcdsaP256,
            method,
        }
    }

    const fn listen(&self) -> Method {
        Method::Listen {
            port: self.pebble.http_port,
            address: Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
        }
    }

    fn certificate(&self, name: &str) -> CertificateInfo {
        find(&self.store, name).unwrap().certificate.unwrap()
    }
}

#[test]
fn http_order_works_with_our_own_listener() {
    let Some(world) = World::with_account() else {
        return;
    };
    let settings = world.settings(
        &["a.example.org", "b.example.org", "127.0.0.1"],
        world.listen(),
    );
    world
        .client
        .obtain("web", &settings, None, &mut nobody())
        .unwrap();
    let info = world.certificate("web");
    assert_eq!(info.key.name, "ECDSA P-256");
    assert_eq!(info.names.len(), 3);
    let chain = world.store.get("web").unwrap().chain;
    assert_eq!(
        inspect::read_certificates(chain.as_bytes()).unwrap().len(),
        2
    );
    assert_eq!(find(&world.store, "web").unwrap().order, Some(settings));
}

#[test]
fn http_order_works_with_a_web_directory() {
    let Some(world) = World::with_account() else {
        return;
    };
    let root = world.sandbox.path().join("www");
    std::fs::create_dir(&root).unwrap();
    // The web server that runs already.
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, world.pebble.http_port));
    let served = root.clone();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for stream in listener.unwrap().incoming() {
            let mut stream = stream.unwrap();
            let mut request = [0; 4096];
            let length = stream.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..length]).into_owned();
            let path = request
                .split(' ')
                .nth(1)
                .unwrap_or_default()
                .trim_start_matches('/');
            let text = std::fs::read_to_string(served.join(path)).unwrap_or_default();
            let _ = write!(stream, "HTTP/1.0 200 OK\r\n\r\n{text}");
        }
    });
    let method = Method::Webroot {
        directory: root.clone(),
    };
    let settings = world.settings(&["a.example.org"], method);
    world
        .client
        .obtain("web", &settings, None, &mut nobody())
        .unwrap();
    let left = std::fs::read_dir(root.join(".well-known/acme-challenge")).unwrap();
    assert_eq!(left.count(), 0);
}

#[test]
fn dns_order_works_with_a_person() {
    let Some(world) = World::with_account() else {
        return;
    };
    let settings = world.settings(&["a.example.org", "*.b.example.org"], Method::DnsManual);
    let refused = world.client.obtain("web", &settings, None, &mut nobody());
    assert!(matches!(refused, Err(AcmeError::Cancelled)));
    let mut user = User {
        pebble: Some(&world.pebble),
        notes: Vec::new(),
    };
    world
        .client
        .obtain("web", &settings, None, &mut user)
        .unwrap();
    assert!(
        world
            .certificate("web")
            .names
            .contains(&"*.b.example.org".to_owned())
    );
    assert!(
        user.notes
            .iter()
            .any(|note| note.contains("remove the DNS records"))
    );
}

#[test]
fn dns_order_works_with_a_program() {
    let Some(world) = World::with_account() else {
        return;
    };
    if !have_tools(&["bash"]) {
        return;
    }
    let log = world.sandbox.path().join("log");
    let script = format!(
        r#"echo "$1 $2" >> '{}'
        [ "$1" = add ] && path=/set-txt || path=/clear-txt
        body="{{\"host\": \"$2.\", \"value\": \"$3\"}}"
        exec 3<>/dev/tcp/127.0.0.1/{}
        printf 'POST %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: %s\r\n\r\n%s' "$path" "${{#body}}" "$body" >&3
        read -r answer <&3; [[ "$answer" == *200* ]]"#,
        log.display(),
        world.pebble.dns_control()
    );
    let command = ["bash", "-c", &script, "hook"].map(str::to_owned).to_vec();
    let settings = world.settings(&["*.example.org"], Method::DnsHook { command, wait: 0 });
    let mut user = nobody();
    world
        .client
        .obtain("web", &settings, None, &mut user)
        .unwrap();
    let log = std::fs::read_to_string(log).unwrap();
    assert_eq!(
        log,
        "add _acme-challenge.example.org\nremove _acme-challenge.example.org\n"
    );
    assert!(
        !user.notes.iter().any(|note| note.contains("Cannot")),
        "{:?}",
        user.notes
    );
}

#[test]
fn wrong_answer_is_explained_and_stores_nothing() {
    let Some(world) = World::with_account() else {
        return;
    };
    let mut method = world.listen();
    if let Method::Listen { port, .. } = &mut method {
        // Nobody forwards the requests to this one.
        *port = 0;
    }
    let settings = world.settings(&["a.example.org"], method);
    let error = world
        .client
        .obtain("web", &settings, None, &mut nobody())
        .unwrap_err();
    assert!(matches!(&error, AcmeError::NotConfirmed { name, .. } if name == "a.example.org"));
    assert_eq!(
        manage::list(&world.store).unwrap(),
        [] as [km_x509::manage::Stored; 0]
    );
}

/// Takes the name of the certificate while it is being ordered.
struct Rival<'a>(&'a Store);

impl Observer for Rival<'_> {
    fn note(&mut self, _: &str) {
        if self.0.check_free("web").is_ok() {
            self.0.add("web", "other", None, None).unwrap();
        }
    }

    fn add_records(&mut self, _: &[DnsRecord]) -> bool {
        false
    }
}

#[test]
fn an_issued_certificate_is_not_lost_when_its_name_is_taken() {
    let Some(world) = World::with_account() else {
        return;
    };
    let settings = world.settings(&["a.example.org"], world.listen());
    let mut rival = Rival(&world.store);
    let error = world.client.obtain("web", &settings, None, &mut rival);
    let error = error.unwrap_err();
    assert!(
        matches!(&error, AcmeError::KeptElsewhere { kept, .. } if kept == "web-2"),
        "{error}"
    );
    assert_eq!(world.store.get("web").unwrap().chain, "other");
    assert_eq!(world.certificate("web-2").names, ["a.example.org"]);
    assert!(world.store.load_key("web-2", None).is_ok());
}

#[test]
fn renewal_uses_a_new_key_with_the_same_protection() {
    let Some(world) = World::with_account() else {
        return;
    };
    let settings = world.settings(&["a.example.org"], world.listen());
    let secret = SecretString::from("secret");
    world
        .client
        .obtain("web", &settings, Some(&secret), &mut nobody())
        .unwrap();
    let old = world.certificate("web");
    let old_key = world.store.load_key("web", Some(&secret)).unwrap();

    let wrong = SecretString::from("wrong");
    for passphrase in [None, Some(&wrong)] {
        assert!(
            world
                .client
                .renew("web", passphrase, &mut nobody())
                .is_err()
        );
    }
    assert_eq!(world.certificate("web"), old);
    world
        .client
        .renew("web", Some(&secret), &mut nobody())
        .unwrap();
    assert_ne!(world.certificate("web").serial, old.serial);
    assert_ne!(world.store.load_key("web", Some(&secret)).unwrap(), old_key);
    assert_eq!(
        world.store.get("web").unwrap().private,
        PrivatePart::Encrypted
    );
    assert_eq!(find(&world.store, "web").unwrap().order, Some(settings));
}

#[test]
fn account_needs_the_terms_and_is_kept_private() {
    let Some(world) = World::new() else { return };
    let terms = world.client.terms(&world.server).unwrap();
    assert!(terms.unwrap().starts_with("data:text/plain,"));
    let settings = world.settings(&["a.example.org"], world.listen());
    let early = world.client.obtain("web", &settings, None, &mut nobody());
    assert!(matches!(early, Err(AcmeError::NoAccount(_))));
    assert!(!world.client.has_account(&world.server));
    world.client.accept_terms(&world.server, "").unwrap();
    assert!(world.client.has_account(&world.server));
    #[cfg(unix)]
    for entry in std::fs::read_dir(world.sandbox.path().join("acme")).unwrap() {
        use std::os::unix::fs::PermissionsExt;
        let file = entry.unwrap().path().join("account.json");
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn server_with_an_unknown_certificate_is_refused() {
    let Some(world) = World::new() else { return };
    let own = Store::new(world.sandbox.path().join("other"));
    let key = NewKey {
        name: "root",
        algorithm: CertAlgorithm::EcdsaP256,
        passphrase: None,
    };
    let subject = Subject {
        common_name: "Pebble root".to_owned(),
        ..Subject::default()
    };
    manage::create_authority(&own, &key, None, &subject, now() + 86_400, None).unwrap();
    for root in [None, Some(own.get("root").unwrap().chain)] {
        let server = Server::custom(&world.pebble.url(), root).unwrap();
        assert!(world.client.terms(&server).is_err());
        assert!(world.client.accept_terms(&server, "").is_err());
    }
}
