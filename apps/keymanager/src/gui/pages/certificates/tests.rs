//! Uses the page the way a person does, without a window.

use super::super::{Page, Pages};
use crate::smime::authorities;
use egui::{Key, Modifiers, OutputCommand, Role};
use egui_kittest::kittest::{NodeT, Queryable};
use egui_kittest::{Harness, HarnessBuilder};
use km_core::algorithm::CertAlgorithm;
use km_core::settings::{ListView, Settings};
use km_platform::paths::Paths;
use km_testkit::pebble::Pebble;
use km_testkit::{Sandbox, have_tools};
use km_x509::chain::Certificate;
use km_x509::issue::{Issuer, Subject, Template, Usage, now, root};
use km_x509::manage::{self, NewKey, Stored};
use km_x509::revocation::Reason;
use km_x509::store::{KEY, PrivatePart, Store};

struct Window {
    harness: Harness<'static, Pages>,
    store: Store,
}

impl Window {
    fn new(sandbox: &Sandbox) -> Self {
        Self::with(Paths::below(sandbox.path()), Harness::builder())
    }

    fn with(paths: Paths, builder: HarnessBuilder<Pages>) -> Self {
        let store = Store::new(paths.certificates());
        let harness = builder
            .with_size([1100.0, 2000.0])
            .with_max_steps(200)
            .with_context_setup(crate::gui::theme::install_fonts)
            .build_ui_state(
                |ui, pages: &mut Pages| {
                    pages.collect();
                    pages.show(ui, Page::Certificates);
                    pages.shared.notices.show(ui);
                },
                Pages::new(paths, Settings::default()),
            );
        let mut window = Self { harness, store };
        window.wait_for_label("  New certificate");
        window
    }

    #[track_caller]
    fn wait(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        for _ in 0..3000 {
            self.harness.run_steps(1);
            if done(self) {
                // Lets the new contents find their places.
                self.harness.run_steps(3);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let nodes = self.harness.query_all_by(|node| node.value().is_some());
        let texts: Vec<_> = nodes.filter_map(|n| n.accesskit_node().value()).collect();
        panic!("this did not happen: {what}\n{}", texts.join("\n"));
    }

    #[track_caller]
    fn wait_for_label(&mut self, text: &str) {
        self.wait(text, |window| window.shows(text));
    }

    fn shows(&self, text: &str) -> bool {
        self.harness
            .query_all_by_label_contains(text)
            .next()
            .is_some()
    }

    fn has_entry(&self, name: &str) -> bool {
        let entry = self.harness.query_by_role_and_label(Role::Button, name);
        entry.is_some()
    }

    #[track_caller]
    fn wait_for_entry(&mut self, name: &str) {
        self.wait(name, |window| window.has_entry(name));
    }

    /// Presses the button whose text ends like this, after its symbol.
    #[track_caller]
    fn press(&mut self, label: &str) {
        let has_label = |node: &egui_kittest::Node<'_>| {
            let text = node.accesskit_node().label().unwrap_or_default();
            text.rsplit("  ").next() == Some(label)
        };
        // The last one is on top, in the dialog.
        self.harness
            .query_all_by_role(Role::Button)
            .rfind(has_label)
            .unwrap_or_else(|| panic!("no button {label}"))
            .click();
        self.harness.run_steps(3);
    }

    /// Replaces the text of a field.
    #[track_caller]
    fn fill(&mut self, label: &str, text: &str) {
        let field = |harness: &Harness<'static, Pages>, act: &dyn Fn(egui_kittest::Node<'_>)| {
            let mut nodes = harness.query_all_by_label(label);
            let is_field = |node: &egui_kittest::Node<'_>| {
                let role = node.accesskit_node().role();
                matches!(
                    role,
                    Role::TextInput | Role::MultilineTextInput | Role::PasswordInput
                )
            };
            act(nodes
                .rfind(is_field)
                .unwrap_or_else(|| panic!("no field {label}")));
        };
        field(&self.harness, &|node| node.focus());
        self.harness.run_steps(2);
        self.harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
        self.harness.run_steps(1);
        field(&self.harness, &|node| node.type_text(text));
        // A dialog needs some frames to fit its new contents.
        self.harness.run_steps(6);
    }

    /// Opens the dialog that inspects a certificate.
    fn inspect(&mut self) {
        self.press("Inspect");
        self.wait_for_label("Certificate to inspect");
    }

    fn choose(&mut self, label: &str) {
        self.harness.get_by_label(label).click();
        self.harness.run_steps(3);
    }

    fn stored(&self, name: &str) -> Option<Stored> {
        manage::find(&self.store, name).ok()
    }

    /// Creates a certificate and waits until it is there.
    fn create(&mut self, open: &str, submit: &str, name: &str, fields: &[(&str, &str)]) {
        self.press(open);
        self.wait_for_label("Name in this list");
        self.fill("Name in this list", name);
        for (label, text) in fields {
            self.fill(label, text);
        }
        self.press(submit);
        self.wait(name, |window| {
            window.has_entry(name) && window.stored(name).is_some()
        });
    }
}

fn key(name: &str) -> NewKey<'_> {
    NewKey {
        name,
        algorithm: CertAlgorithm::EcdsaP256,
        passphrase: None,
    }
}

fn template(name: &str) -> Template {
    Template {
        names: vec![name.parse().unwrap()],
        usages: vec![Usage::Server],
        not_after: now() + 86_400 * 30,
        ..Template::default()
    }
}

/// Creates an authority without a passphrase.
fn authority(store: &Store) -> Issuer {
    named_authority(store, "root")
}

/// All of these have the same name in their certificates.
fn named_authority(store: &Store, name: &str) -> Issuer {
    let subject = Subject {
        common_name: "Test root".to_owned(),
        ..Subject::default()
    };
    let end = now() + 86_400 * 365;
    manage::create_authority(store, &key(name), None, &subject, end, None).unwrap();
    manage::open_authority(store, name, None).unwrap()
}

#[test]
fn own_authority_issues_and_revokes_a_certificate() {
    let sandbox = Sandbox::new();
    let mut window = Window::new(&sandbox);
    let secret = [("Password", "one"), ("Repeat password", "one")];
    window.create("New authority", "Create authority", "home", &secret);
    let home = window.stored("home").unwrap();
    assert!(home.can_issue());
    assert_eq!(home.entry.private, PrivatePart::Encrypted);

    // The authority is suggested as the issuer, and its passphrase is needed.
    let fields = [
        ("Valid for", "www.example.org, 10.0.0.1"),
        ("Password of the authority", "one"),
        ("Password", "two"),
        ("Repeat password", "two"),
    ];
    window.create("New certificate", "Create certificate", "web", &fields);
    let web = window.stored("web").unwrap();
    let info = web.certificate.unwrap();
    assert_eq!(info.issuer, home.certificate.unwrap().subject);
    assert_eq!(info.names, ["www.example.org", "10.0.0.1"]);
    assert!(info.key.strength.unwrap().is_quantum_safe());

    window.press("web");
    window.press("Check");
    window.wait_for_label("Trusted by you.");
    window.press("Revoke");
    window.fill("Password of the authority", "wrong");
    window.press("Revoke");
    window.wait("the work ends", |w| {
        !w.harness.state().certificates.dialogs.is_working()
    });
    assert!(window.stored("web").unwrap().revoked.is_none());
    // The list is read again after the work.
    window.wait_for_entry("web");
    window.press("Revoke");
    window.fill("Password of the authority", "one");
    window.press("Revoke");
    window.wait("revoked", |w| w.stored("web").unwrap().revoked.is_some());
    window.wait_for_label("Revoked: ");
    let entry = window.harness.get_by_role_and_label(Role::Button, "web");
    let about = entry.accesskit_node().description().unwrap();
    assert!(about.contains("Revoked"), "{about}");
    window.press("Check");
    window.wait_for_label("NOT valid.");
}

#[test]
fn authorities_of_the_same_name_are_told_apart() {
    let sandbox = Sandbox::new();
    let store = Store::new(Paths::below(sandbox.path()).certificates());
    named_authority(&store, "first");
    let issuer = named_authority(&store, "second");
    manage::create_certificate(&store, &key("web"), Some(&issuer), &template("b.org")).unwrap();
    let mut window = Window::new(&sandbox);
    window.wait_for_entry("web");
    window.press("web");
    window.press("Revoke");
    window.press("Revoke");
    window.wait("the work ends", |w| {
        !w.harness.state().certificates.dialogs.is_working()
    });
    assert!(window.stored("web").unwrap().revoked.is_some());
}

#[test]
fn time_until_the_next_list_is_limited() {
    let sandbox = Sandbox::new();
    authority(&Store::new(Paths::below(sandbox.path()).certificates()));
    let mut window = Window::new(&sandbox);
    window.wait_for_entry("root");
    window.press("root");
    window.press("New revocation list");
    window.fill("Days until the next revocation list", "4294967295");
    assert!(window.shows("from 1 to 3650"));
    window.fill("Days until the next revocation list", "3650");
    assert!(!window.shows("from 1 to 3650"));
}

#[test]
fn deleting_a_key_needs_its_name() {
    let sandbox = Sandbox::new();
    authority(&Store::new(Paths::below(sandbox.path()).certificates()));
    let mut window = Window::new(&sandbox);
    window.wait_for_entry("root");
    window.press("root");
    window.press("Delete");
    window.press("Delete permanently");
    assert!(window.stored("root").is_some());
    window.fill("Type the name to confirm", "root");
    window.press("Delete permanently");
    window.wait("deleted", |w| w.stored("root").is_none());
}

#[test]
fn request_is_signed_and_its_certificate_added() {
    let sandbox = Sandbox::new();
    let theirs = Store::new(sandbox.path().join("theirs"));
    let mut asked = template("a.example.org");
    asked.subject.common_name = "Boss".to_owned();
    let request = manage::create_request(&theirs, &key("web"), &asked).unwrap();
    authority(&Store::new(Paths::below(sandbox.path()).certificates()));
    let mut window = Window::new(&sandbox);
    window.wait_for_entry("root");
    window.press("root");
    window.press("Sign request");
    window.fill("Request", &request);
    window.press("Continue");
    window.wait_for_label("The request holds this.");
    window.fill("Name in this list", "guest");
    window.fill("Valid for", "b.example.org");
    window.press("Sign");
    window.wait("signed", |w| w.stored("guest").is_some());
    let guest = window.stored("guest").unwrap();
    assert_eq!(guest.entry.private, PrivatePart::Missing);
    // The name in the request is not taken over silently with other names.
    let subject = &guest.certificate.as_ref().unwrap().subject;
    assert_eq!(subject, "CN=b.example.org");
    let certificates = km_x509::inspect::read_certificates(guest.entry.chain.as_bytes()).unwrap();
    manage::complete_request(&theirs, "web", certificates).unwrap();
}

#[test]
fn pasted_certificate_is_shown_and_checked() {
    let sandbox = Sandbox::new();
    let store = Store::new(Paths::below(sandbox.path()).certificates());
    let issuer = authority(&store);
    let made = manage::create_certificate(&store, &key("web"), Some(&issuer), &template("b.org"));
    let mut window = Window::new(&sandbox);
    window.inspect();
    window.fill("Certificate to inspect", &made.unwrap().chain);
    window.fill("Has to be valid for", "b.org");
    window.press("Inspect");
    window.wait_for_label("Trusted by you.");
    assert!(window.shows("ECDSA P-256"));
    // The result is not about the new name.
    window.fill("Has to be valid for", "c.org");
    assert!(!window.shows("Trusted by you."));
    window.press("Inspect");
    window.wait_for_label("NOT valid.");
}

#[test]
fn inspected_certificate_can_be_revoked() {
    let sandbox = Sandbox::new();
    let store = Store::new(Paths::below(sandbox.path()).certificates());
    let issuer = authority(&store);
    let made = manage::create_certificate(&store, &key("web"), Some(&issuer), &template("b.org"));
    let chain = made.unwrap().chain;
    // Only the person who got it still has it.
    store.delete("web").unwrap();
    let mut window = Window::new(&sandbox);
    window.wait_for_entry("root");
    window.inspect();
    window.fill("Certificate to inspect", &chain);
    window.press("Inspect");
    window.wait_for_label("Your authority root issued this certificate.");
    window.press("Revoke");
    window.wait_for_label("This cannot be undone.");
    window.press("Revoke");
    window.wait_for_label("Export the new revocation list of root.");
    window.press("Inspect");
    window.wait_for_label("NOT valid.");
    assert!(!window.shows("Your authority root issued this certificate."));
}

#[test]
fn inspected_certificate_is_checked_with_given_files() {
    let theirs = Sandbox::new();
    let store = Store::new(theirs.path().join("store"));
    let issuer = authority(&store);
    let made = manage::create_certificate(&store, &key("web"), Some(&issuer), &template("b.org"));
    let chain = made.unwrap().chain;
    theirs.write("root.pem", store.get("root").unwrap().chain);
    let der = km_x509::inspect::read_certificates(chain.as_bytes()).unwrap();
    let list = manage::revoke(&store, &issuer, &der[0], Reason::KeyCompromise, 30).unwrap();
    theirs.write("list.crl", list);
    let file = |name: &str| theirs.path().join(name).display().to_string();

    let sandbox = Sandbox::new();
    let mut window = Window::new(&sandbox);
    window.inspect();
    window.fill("Certificate to inspect", &chain);
    window.choose("More to check with");
    window.fill("Certificate of an authority to trust", &file("root.pem"));
    window.press("Inspect");
    window.wait_for_label("Trusted by you.");
    // Somebody else's authority cannot revoke it here.
    assert!(!window.shows("Your authority"));
    window.fill("Revocation list", &file("list.crl"));
    assert!(!window.shows("Trusted by you."));
    window.press("Inspect");
    window.wait_for_label("NOT valid.");
}

#[test]
fn sha1_is_accepted_only_for_the_next_check() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = Store::new(Paths::below(sandbox.path()).certificates());
    authority(&store);
    sandbox.write("root.pem", &store.get("root").unwrap().chain);
    sandbox.write("root.key", store.read("root", KEY).unwrap().unwrap());
    let openssl = |arguments: &str| {
        let arguments: Vec<_> = arguments.split(' ').collect();
        sandbox.run_ok("openssl", &arguments, b"")
    };
    openssl("genpkey -algorithm RSA -out old.key");
    openssl(
        "req -new -x509 -key old.key -subj /CN=old -CA root.pem -CAkey root.key -days 9 -sha1 \
         -addext basicConstraints=CA:FALSE -out old.pem",
    );
    let old = std::fs::read_to_string(sandbox.path().join("old.pem")).unwrap();
    let mut window = Window::new(&sandbox);
    window.inspect();
    window.fill("Certificate to inspect", &old);
    let choice = "Accept SHA-1 in the next check, because I know that this is genuine";
    for _ in 0..2 {
        window.press("Inspect");
        window.wait_for_label("NOT valid.");
        window.choose(choice);
        window.press("Inspect");
        window.wait_for_label("Trusted by you.");
        assert!(window.shows("WARNING: outdated and insecure."));
        assert!(!window.shows(choice));
    }
}

/// Starts Pebble and enters it as the server of a new order.
fn order(sandbox: &Sandbox, window: &mut Window, name: &str) -> Option<Pebble> {
    if !have_tools(&["pebble", "pebble-challtestsrv"]) {
        return None;
    }
    let pair = km_x509::ca::generate_key(CertAlgorithm::EcdsaP256).unwrap();
    let subject = Subject {
        common_name: "Pebble root".to_owned(),
        ..Subject::default()
    };
    let made = root(&subject, &pair, now() + 86_400 * 30, None).unwrap();
    let root = sandbox.write("root.pem", &made.chain);
    let issuer = Issuer::new("root", &made.chain, pair.serialized_der()).unwrap();
    let pair = km_x509::ca::generate_key(CertAlgorithm::EcdsaP256).unwrap();
    let server = issuer.issue(&template("127.0.0.1"), &pair).unwrap();
    let pebble = Pebble::start(sandbox, &server.chain, &pair.serialize_pem());
    window.press("Order");
    // Nobody is contacted before the user names a certificate.
    assert!(window.shows("Let's Encrypt staging"));
    window.choose("Another server");
    window.fill("Address of its directory", &pebble.url());
    window.fill("Root certificate", root.to_str().unwrap());
    window.fill("Name in this list", name);
    window.fill("Valid for", "a.example.org");
    window.choose("No password (less secure)");
    assert!(window.shows("The next step contacts 127.0.0.1"));
    Some(pebble)
}

/// Presses the button that names the server.
fn contact(window: &mut Window) {
    let button = window.harness.get_by_label_contains("Contact 127.0.0.1");
    button.click();
    window.harness.run_steps(3);
}

fn accept(window: &mut Window) {
    contact(window);
    window.wait_for_label("step 2 of 3");
    window.press("Order certificate");
    assert!(window.shows("step 2 of 3"), "the terms were not accepted");
    window.choose("I accept the terms of service");
    window.press("Order certificate");
}

#[test]
fn certificate_is_ordered_and_renewed_over_http() {
    let sandbox = Sandbox::new();
    let mut window = Window::new(&sandbox);
    let Some(pebble) = order(&sandbox, &mut window, "shop") else {
        return;
    };
    window.fill("Port", &pebble.http_port.to_string());
    window.fill("Listen only at", "127.0.0.1");
    accept(&mut window);
    window.wait("ordered", |w| {
        w.harness.state().certificates.order.is_none()
    });
    let serial = |window: &Window| window.stored("shop").unwrap().certificate.unwrap().serial;
    let old = serial(&window);
    let key = window.stored("shop").unwrap().certificate.unwrap().key;
    assert_eq!(key.name, "ECDSA P-384");
    window.wait_for_label("Ordered from 127.0.0.1");
    window.press("Renew");
    window.press("Renew now");
    window.wait("renewed", |w| {
        w.harness.state().certificates.order.is_none()
    });
    assert_ne!(serial(&window), old);
}

#[test]
fn dns_records_are_shown_and_awaited() {
    let sandbox = Sandbox::new();
    let mut window = Window::new(&sandbox);
    let Some(pebble) = order(&sandbox, &mut window, "shop") else {
        return;
    };
    window
        .harness
        .get_by_role_and_label(Role::ComboBox, "How to prove that the names are yours")
        .click();
    window.harness.run_steps(3);
    window.press("I add DNS records");
    accept(&mut window);
    window.wait_for_label("Add these TXT records");
    window.press("Cancel");
    window.wait_for_label("Cancelled");
    assert!(window.shows("step 1 of 3"));
    assert!(window.stored("shop").is_none());

    // There is an account now, so the terms are not shown again.
    contact(&mut window);
    window.wait_for_label("Add these TXT records");
    let mut copied = Vec::new();
    for label in ["Copy name", "Copy value"] {
        let button = window.harness.get_by_label_contains(label);
        button.click();
        for _ in 0..5 {
            window.harness.step();
            let commands = &window.harness.output().platform_output.commands;
            copied.extend(commands.iter().filter_map(|command| match command {
                OutputCommand::CopyText(text) => Some(text.clone()),
                _ => None,
            }));
        }
    }
    let [name, value] = &copied[..] else {
        panic!("{copied:?}");
    };
    pebble.add_record(name, value);
    window.press("The records are in place");
    window.wait("ordered", |w| {
        w.harness.state().certificates.order.is_none()
    });
    assert!(window.stored("shop").unwrap().order.is_some());
}

/// Chooses a program that changes the DNS records, and starts the order.
#[cfg(unix)]
fn order_with_hook(window: &mut Window, program: &str) {
    window
        .harness
        .get_by_role_and_label(Role::ComboBox, "How to prove that the names are yours")
        .click();
    window.harness.run_steps(3);
    window.press("A program adds DNS records");
    window.fill("Program", program);
    window.fill("Seconds until all name servers know the records", "600");
    accept(window);
}

#[cfg(unix)]
#[test]
fn running_order_can_be_cancelled() {
    let sandbox = Sandbox::new();
    let mut window = Window::new(&sandbox);
    let Some(_pebble) = order(&sandbox, &mut window, "shop") else {
        return;
    };
    let hook = sandbox.write("hook", "#!/bin/sh\necho \"$1\" >> \"$0.log\"\n");
    std::fs::set_permissions(&hook, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    order_with_hook(&mut window, hook.to_str().unwrap());
    window.wait_for_label("Waiting 600 seconds");
    window.press("Cancel");
    window.wait_for_label("Cancelled");
    assert!(window.shows("step 1 of 3"));
    // The record was removed again.
    let log = std::fs::read_to_string(sandbox.path().join("hook.log")).unwrap();
    assert_eq!(log, "add\nremove\n");
}

#[test]
fn order_ends_while_another_page_is_open() {
    let sandbox = Sandbox::new();
    let mut window = Window::new(&sandbox);
    let Some(pebble) = order(&sandbox, &mut window, "shop") else {
        return;
    };
    window.fill("Port", &pebble.http_port.to_string());
    window.fill("Listen only at", "127.0.0.1");
    accept(&mut window);
    window.wait("ordered", |w| {
        // Only the results are collected, as for a page that is not shown.
        w.stored("shop").is_some()
    });
    let pages = window.harness.state_mut();
    for _ in 0..500 {
        pages.collect();
        if pages.certificates.order.is_none() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("nobody noticed the end of the order");
}

#[test]
fn own_authority_renews_a_certificate() {
    let sandbox = Sandbox::new();
    let store = Store::new(Paths::below(sandbox.path()).certificates());
    let issuer = authority(&store);
    manage::create_certificate(&store, &key("web"), Some(&issuer), &template("b.org")).unwrap();
    let mut window = Window::new(&sandbox);
    window.wait_for_entry("web");
    let info = |window: &Window| window.stored("web").unwrap().certificate.unwrap();
    let old = info(&window);
    window.press("web");
    window.press("Renew");
    window.wait_for_label("Renew web");
    assert!(window.shows("b.org"));
    window.choose("No password (less secure)");
    window.press("Renew");
    window.wait_for_label("Renewed web.");
    let new = info(&window);
    assert_ne!(new.serial, old.serial);
    assert_eq!((new.names, new.key.name), (old.names, old.key.name));
    assert!(new.not_after > old.not_after);
}

#[test]
fn passphrase_of_a_key_is_changed_here() {
    let sandbox = Sandbox::new();
    authority(&Store::new(Paths::below(sandbox.path()).certificates()));
    let mut window = Window::new(&sandbox);
    window.wait_for_entry("root");
    window.press("root");
    window.press("Change password");
    window.fill("Password", "new");
    window.fill("Repeat password", "new");
    window.press("Change password");
    window.wait_for_label("Changed the password of root.");
    let root = window.stored("root").unwrap();
    assert_eq!(root.entry.private, PrivatePart::Encrypted);
}

#[test]
fn damaged_files_are_reported() {
    let sandbox = Sandbox::new();
    let paths = Paths::below(sandbox.path());
    let store = Store::new(paths.certificates());
    let issuer = authority(&store);
    manage::create_certificate(&store, &key("web"), Some(&issuer), &template("b.org")).unwrap();
    std::fs::write(paths.certificates().join("web").join("acme.json"), "{").unwrap();
    let damaged = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    std::fs::write(paths.data().join("trusted-authorities.pem"), damaged).unwrap();
    let mut window = Window::new(&sandbox);
    window.wait_for_label("Your list of trusted authorities is damaged.");
    window.press("web");
    window.wait_for_label("It cannot be renewed");
}

// Windows does not allow such a name, so no path there can contain one.
#[cfg(unix)]
#[test]
fn errors_are_shown_without_control_characters() {
    let sandbox = Sandbox::new();
    let paths = Paths::below(&sandbox.path().join("a\u{1b}[2Jb"));
    let certificates = paths.certificates();
    std::fs::create_dir_all(certificates.parent().unwrap()).unwrap();
    std::fs::write(&certificates, "not a directory").unwrap();
    // The fonts show the replacement character as a box.
    let mut window = Window::with(paths, Harness::builder().allow_missing_glyphs());
    window.wait_for_label("a\u{fffd}[2Jb");
    assert!(!window.shows("\u{1b}"));
}

#[test]
fn imported_root_is_trusted_only_after_a_question() {
    let theirs = Sandbox::new();
    let store = Store::new(theirs.path());
    let issuer = authority(&store);
    let made = manage::create_certificate(&store, &key("web"), Some(&issuer), &template("b.org"));
    let web = made.unwrap().chain;

    let sandbox = Sandbox::new();
    let trusted = authorities(&Paths::below(sandbox.path()));
    let mut window = Window::new(&sandbox);
    window.press("Import");
    window.fill("Name in this list", "root");
    window.fill("Certificate", &store.get("root").unwrap().chain);
    window.press("Import");
    window.wait_for_label("it is not trusted yet");
    window.wait_for_entry("root");

    window.inspect();
    window.fill("Certificate to inspect", &web);
    window.press("Inspect");
    window.wait_for_label("Not trusted.");
    window.press("Trust the root");
    let fingerprint = {
        let chain = store.get("root").unwrap().chain;
        Certificate::read_all(chain.as_bytes()).unwrap()[0].fingerprint()
    };
    assert!(window.shows(&fingerprint));
    window.press("Cancel");
    assert_eq!(trusted.list().unwrap().len(), 0);
    window.press("Trust the root");
    // Trust needs more than Enter.
    window.harness.key_press(Key::Enter);
    window.harness.run_steps(6);
    assert!(window.shows(&fingerprint));
    window.press("Trust");
    window.wait_for_label("is trusted now.");
    // The list is read again. The page moves when it is there.
    window.wait_for_entry("root");
    window.press("Inspect");
    window.wait_for_label("Trusted by you.");
    assert!(!window.shows("Not trusted."));

    window.press("Close");
    window.press("root");
    window.wait_for_label("You chose to trust it.");
    window.press("Stop trusting it");
    window.wait_for_label("is not trusted any more.");
    window.wait_for_label("you did not choose to trust it");
    assert_eq!(trusted.list().unwrap().len(), 0);
}

/// Ended on 2025-01-01. Nothing here issues a certificate that has ended already.
const EXPIRED: &str = "\
-----BEGIN CERTIFICATE-----
MIIBnzCCAUWgAwIBAgIUGHZu7oVoSfU03Grozm9jiQ+YKK8wCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPb2xkLmV4YW1wbGUub3JnMB4XDTI0MDEwMTAwMDAwMFoXDTI1
MDEwMTAwMDAwMFowGjEYMBYGA1UEAwwPb2xkLmV4YW1wbGUub3JnMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEKaCnD2WMNWnSXze7pRReVYlVVfrgQljsV/I+6xTu
WEabnsG2uj5+A+8TQK7bW0kqd1rxQJYfNo9sioKSOInrGKNpMGcwHQYDVR0OBBYE
FPAyiRFrl/+izMnuI93mCg7vJQSpMB8GA1UdIwQYMBaAFPAyiRFrl/+izMnuI93m
Cg7vJQSpMBoGA1UdEQQTMBGCD29sZC5leGFtcGxlLm9yZzAJBgNVHRMEAjAAMAoG
CCqGSM49BAMCA0gAMEUCIQDciVRPeUTBa98JQkDIVJj55AY0/6iNyEkSgHTSdnOO
kAIgYMYSVj1njMtABZxyMqJPUWBR/osJPXMO+UAy0oQzLiA=
-----END CERTIFICATE-----
";

/// Lists of the page, with an authority, a request and a certificate that ended.
fn listed(view: ListView) -> (Sandbox, Window) {
    let sandbox = Sandbox::new();
    let paths = Paths::below(sandbox.path());
    let store = Store::new(paths.certificates());
    let issuer = authority(&store);
    store.add("old", EXPIRED, None, None).unwrap();
    let mut soon = template("soon.example.org");
    soon.not_after = now() + 3600;
    manage::create_certificate(&store, &key("soon"), Some(&issuer), &soon).unwrap();
    manage::create_request(&store, &key("asked"), &template("c.example.org")).unwrap();
    let mut window = Window::new(&sandbox);
    window.harness.state_mut().shared.settings.lists.view = view;
    window.wait_for_entry("old");
    (sandbox, window)
}

#[test]
fn entries_say_what_needs_attention() {
    for view in [ListView::List, ListView::Grid] {
        let (_sandbox, window) = listed(view);
        let about = |name: &str| {
            let entry = window.harness.get_by_role_and_label(Role::Button, name);
            entry.accesskit_node().description().unwrap()
        };
        assert!(about("root").contains("Root"), "{}", about("root"));
        assert!(!about("root").contains("Expire"), "{}", about("root"));
        assert!(about("old").contains("Expired"), "{}", about("old"));
        assert!(about("old").contains("No private key"));
        assert!(about("soon").contains("soon.example.org"));
        assert!(about("asked").contains("c.example.org"));
        for title in [
            "Authorities (1)",
            "Certificates (2)",
            "Waiting requests (1)",
        ] {
            assert!(window.shows(title), "{title}");
        }
    }
}

#[test]
fn details_of_an_entry_tell_that_it_expired() {
    let (_sandbox, mut window) = listed(ListView::Grid);
    assert!(!window.shows("Its last day was"));
    // The middle of the card can be one of its buttons.
    let card = window.harness.get_by_role_and_label(Role::Button, "old");
    card.focus();
    window.harness.run_steps(2);
    window.harness.key_press(Key::Enter);
    window.wait_for_label("Expired. Its last day was");
    assert!(window.shows("Key and signature"));
    assert!(window.shows("SHA-256"));
    window.press("Close details");
    assert!(!window.shows("SHA-256"));
}

#[test]
fn search_leaves_only_what_matches() {
    let (_sandbox, mut window) = listed(ListView::List);
    window.fill("Search", "soon.example");
    assert!(window.has_entry("soon") && !window.has_entry("old"));
    window.fill("Search", "nothing like this");
    assert!(window.shows("No certificate matches the search."));
}
