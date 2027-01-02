//! Uses the page the way a person does, without a window.

use super::super::{Page, Pages};
use crate::smime::authorities;
use egui::Role;
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use km_core::settings::Settings;
use km_platform::paths::Paths;
use km_testkit::{Sandbox, have_tools};
use km_x509::chain::Certificate;

struct Window(Harness<'static, Pages>);

impl Window {
    fn new(sandbox: &Sandbox) -> Self {
        let harness = Harness::builder()
            .with_size([1100.0, 3000.0])
            .with_max_steps(200)
            .with_context_setup(crate::gui::theme::install_fonts)
            .build_ui_state(
                |ui, pages: &mut Pages| {
                    pages.collect();
                    pages.show(ui, Page::Smime);
                    pages.shared.notices.show(ui);
                },
                Pages::new(Paths::below(sandbox.path()), Settings::default()),
            );
        let mut window = Self(harness);
        window.wait_for("Message or signature to open");
        window
    }

    fn shows(&self, text: &str) -> bool {
        self.0.query_all_by_label_contains(text).next().is_some()
    }

    #[track_caller]
    fn wait_for(&mut self, text: &str) {
        for _ in 0..3000 {
            self.0.run_steps(1);
            if self.shows(text) {
                self.0.run_steps(3);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("this was never shown: {text}");
    }

    /// Waits for the button of a message. Its name is also the beginning of the
    /// name of another button, which is always there.
    #[track_caller]
    fn wait_for_check(&mut self) {
        for _ in 0..3000 {
            self.0.run_steps(1);
            if self.0.query_all_by_label("Check").next().is_some() {
                self.0.run_steps(3);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the message was never read");
    }

    #[track_caller]
    fn press(&mut self, label: &str) {
        let nodes = self.0.query_all_by_label(label);
        nodes.last().unwrap().click();
        self.0.run_steps(3);
    }

    fn enter_message(&mut self, text: &str) {
        let label = "Message or signature to open";
        let is_field = |node: &egui_kittest::Node<'_>| {
            node.accesskit_node().role() == Role::MultilineTextInput
        };
        let field = |harness: &Harness<'static, Pages>, act: &dyn Fn(egui_kittest::Node<'_>)| {
            act(harness.query_all_by_label(label).find(is_field).unwrap());
        };
        field(&self.0, &|node| node.focus());
        self.0.run_steps(2);
        field(&self.0, &|node| node.type_text(text));
        self.0.run_steps(3);
    }
}

/// An authority, and a person whom it knows. Her RSA key has this many bits.
fn people(sandbox: &Sandbox, bits: u32) {
    let run = |arguments: &str| {
        let arguments: Vec<_> = arguments.split_whitespace().collect();
        sandbox.run_ok("openssl", &arguments, b"");
    };
    for (name, bits) in [("root", 2048), ("alice", bits)] {
        run(&format!(
            "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:{bits} -out {name}.key"
        ));
    }
    run(
        "req -x509 -new -key root.key -subj /CN=Root -days 90 -out root.pem -addext \
         keyUsage=critical,keyCertSign,cRLSign",
    );
    run(
        "req -x509 -new -key alice.key -subj /CN=alice -CA root.pem -CAkey root.key -days 9 \
         -addext basicConstraints=CA:FALSE -out alice.pem",
    );
    sandbox.write("letter", "Dear Bob\n");
    run(
        "cms -sign -nodetach -binary -in letter -signer alice.pem -inkey alice.key -md sha1 \
         -outform PEM -out signed.pem",
    );
}

fn read(sandbox: &Sandbox, name: &str) -> String {
    std::fs::read_to_string(sandbox.path().join(name)).unwrap()
}

#[test]
fn message_with_sha1_is_shown_only_after_the_user_accepts_it() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    people(&sandbox, 2048);
    let root = Certificate::read_all(read(&sandbox, "root.pem").as_bytes()).unwrap();
    let list = authorities(&Paths::below(sandbox.path()));
    list.add(&root[0]).unwrap();
    let mut window = Window::new(&sandbox);
    window.enter_message(&read(&sandbox, "signed.pem"));
    window.wait_for_check();
    let choice = "Accept SHA-1 in the next check, because I know that this is genuine";
    for _ in 0..2 {
        window.press("Check");
        window.wait_for("NOT VALID");
        assert!(!window.shows("Contents of the message"));
        window.press(choice);
        window.press("Check");
        window.wait_for("Valid signature by alice.");
        assert!(window.shows("WARNING: outdated and insecure."));
        assert!(window.shows("Contents of the message"));
    }
}

#[test]
fn every_weakness_of_a_message_has_its_own_choice() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    people(&sandbox, 1024);
    let root = Certificate::read_all(read(&sandbox, "root.pem").as_bytes()).unwrap();
    let list = authorities(&Paths::below(sandbox.path()));
    list.add(&root[0]).unwrap();
    let mut window = Window::new(&sandbox);
    window.enter_message(&read(&sandbox, "signed.pem"));
    window.wait_for_check();
    window.press("Check");
    window.wait_for("NOT VALID");
    let sha1 = "Accept SHA-1 in the next check, because I know that this is genuine";
    let short = "Accept short RSA keys in the next check, because I know that this is genuine";
    window.press(sha1);
    window.press("Check");
    // One choice is not enough, and it counted only once.
    window.wait_for("NOT VALID: it was made with the RSA key of alice");
    assert!(!window.shows("Contents of the message"));
    window.press(sha1);
    window.press(short);
    window.press("Check");
    window.wait_for("Valid signature by alice.");
    assert!(window.shows("only 1024 bits"));
    assert!(window.shows("Contents of the message"));
}

#[test]
fn authority_of_the_system_can_be_excluded_and_trusted_again() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    people(&sandbox, 2048);
    let folder = sandbox.path().join("system-authorities");
    std::fs::create_dir(&folder).unwrap();
    std::fs::copy(sandbox.path().join("root.pem"), folder.join("root.pem")).unwrap();
    let mut window = Window::new(&sandbox);
    window.wait_for("Trusted by this system (1)");
    window.press("Trusted by this system (1)");
    window.wait_for("Stop trusting");
    window.press("Stop trusting");
    window.wait_for("Root is not trusted any more.");
    window.wait_for("Not trusted by you (1)");
    assert!(!window.shows("Trusted by this system"));
    window.press("Not trusted by you (1)");
    window.wait_for("Trust again");
    window.press("Trust again");
    window.wait_for("Trust this authority?");
    window.press("Trust");
    window.wait_for("Root is trusted now.");
    window.wait_for("Trusted by this system (1)");
    // It is not one that the user chose.
    let list = authorities(&Paths::below(sandbox.path()));
    assert_eq!(
        (list.list().unwrap(), list.distrusted().unwrap()),
        (vec![], vec![])
    );
}

/// The page, with the authority of [`people`] and a message in a file that is chosen.
/// The arguments go to `openssl cms -sign`.
fn with_file(sandbox: &Sandbox, name: &str, arguments: &str) -> Window {
    people(sandbox, 2048);
    let root = Certificate::read_all(read(sandbox, "root.pem").as_bytes()).unwrap();
    let list = authorities(&Paths::below(sandbox.path()));
    list.add(&root[0]).unwrap();
    let arguments = format!(
        "cms -sign -binary -in letter -signer alice.pem -inkey alice.key -outform DER -out {name} \
         {arguments}"
    );
    let arguments: Vec<_> = arguments.split_whitespace().collect();
    sandbox.run_ok("openssl", &arguments, b"");
    let mut window = Window::new(sandbox);
    let file = sandbox.path().join(name);
    window.0.state_mut().smime.open.choose(&file);
    window.wait_for_check();
    window
}

#[test]
fn file_beside_a_message_with_other_contents_is_noticed() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let mut window = with_file(&sandbox, "letter.p7s", "-nodetach");
    window.press("Check");
    window.wait_for("Valid signature by alice.");
    sandbox.write("letter", "Dear Eve\n");
    window.press("Check");
    window.wait_for("the message contains something else than the file letter");
}

#[test]
fn contents_of_a_message_can_be_saved_and_cleared() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    // The name says nothing about another file.
    let mut window = with_file(&sandbox, "message", "-nodetach");
    window.press("Check");
    window.wait_for("Contents of the message");
    let target = sandbox.path().join("saved");
    let field = |window: &Window, act: &dyn Fn(egui_kittest::Node<'_>)| {
        let label = "Save the contents as";
        act(window.0.get_by_role_and_label(Role::TextInput, label));
    };
    field(&window, &|node| node.focus());
    window.0.run_steps(2);
    field(&window, &|node| node.type_text(target.to_str().unwrap()));
    window.0.run_steps(3);
    window.press("Save");
    window.wait_for("Saved ");
    assert_eq!(read(&sandbox, "saved"), "Dear Bob\n");
    window.press("Clear");
    assert!(!window.shows("Contents of the message"));
}

#[test]
fn revocation_list_in_a_file_counts() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let mut window = with_file(&sandbox, "message", "-nodetach");
    window.press("Check");
    window.wait_for("Valid signature by alice.");
    // The authority revokes her certificate.
    sandbox.write("index.txt", "");
    sandbox.write("number", "01\n");
    let settings = "[ca]\ndefault_ca=own\n[own]\ndatabase=index.txt\ncrlnumber=number\n\
                    default_md=sha256\ndefault_crl_days=9\n";
    sandbox.write("ca.conf", settings);
    for arguments in ["-revoke alice.pem", "-gencrl -out list.pem"] {
        let arguments = format!("ca -config ca.conf -cert root.pem -keyfile root.key {arguments}");
        let arguments: Vec<_> = arguments.split_whitespace().collect();
        sandbox.run_ok("openssl", &arguments, b"");
    }
    window.press("More to check with");
    let list = sandbox.path().join("list.pem").display().to_string();
    window.0.state_mut().smime.open.set_list(&list);
    window.0.run_steps(3);
    // The result was about a check without the list.
    assert!(!window.shows("Valid signature by alice."));
    window.press("Check");
    window.wait_for("NOT VALID");
}
