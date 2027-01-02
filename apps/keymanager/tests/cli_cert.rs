//! Manages certificates from scripts.
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
use km_testkit::pebble::Pebble;
use km_testkit::{Sandbox, have_tools, isolated};
use serde_json::Value;
use std::process::Output;

struct Home(Sandbox);

impl Home {
    fn new() -> Self {
        let sandbox = Sandbox::new();
        sandbox.write("pw", "secret\n");
        sandbox.write("bad", "wrong\n");
        Self(sandbox)
    }

    fn run_with(&self, arguments: &str, input: &[u8]) -> Output {
        Command::from_std(isolated(env!("CARGO_BIN_EXE_keymanager"), self.0.path()))
            .arg("cert")
            .args(arguments.split_whitespace())
            .write_stdin(input)
            .output()
            .unwrap()
    }

    fn run(&self, arguments: &str) -> Output {
        self.run_with(arguments, b"")
    }

    fn code(&self, arguments: &str) -> Option<i32> {
        self.run(arguments).status.code()
    }

    fn ok(&self, arguments: &str) -> String {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn json(&self, arguments: &str) -> Value {
        let text = self.ok(&format!("{arguments} --json"));
        serde_json::from_str::<Value>(&text).unwrap()["data"].take()
    }

    /// A root and an authority below it, both without passphrases.
    fn with_authorities() -> Self {
        let home = Self::new();
        home.ok("authority generate root --no-passphrase");
        home.ok("authority generate ca --issuer root --no-passphrase");
        home
    }
}

const WEB: &str = "issue web --issuer ca --for www.example.org --no-passphrase";

#[test]
fn authority_is_post_quantum_and_protected_by_default() {
    let home = Home::new();
    let output = home.run("authority generate root");
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    let root = home.json("authority generate root --passphrase-file pw");
    assert_eq!(root["kind"], "authority");
    assert_eq!(root["private_key"], "encrypted");
    assert_eq!(root["certificate"]["strength"], "post-quantum");
    let issue = "issue web --issuer root --for example.org --no-passphrase";
    assert_eq!(home.code(issue), Some(5));
    assert_eq!(
        home.code(&format!("{issue} --issuer-passphrase-file bad")),
        Some(5)
    );
    home.ok(&format!("{issue} --issuer-passphrase-file pw"));
}

#[test]
fn verify_has_a_code_for_each_result() {
    let home = Home::with_authorities();
    home.ok(WEB);
    assert_eq!(home.json("verify --stored web")["outcome"], "valid");
    let chain = home.ok("export web");
    home.0.write("web.pem", &chain);
    assert_eq!(
        home.code("verify web.pem --for www.example.org --usage server"),
        Some(0)
    );
    assert_eq!(home.code("verify web.pem --for example.org"), Some(3));

    let stranger = Home::new();
    stranger.0.write("web.pem", &chain);
    stranger.0.write("root.pem", home.ok("export root"));
    assert_eq!(stranger.code("verify web.pem"), Some(4));
    assert_eq!(stranger.code("verify web.pem --ca root.pem"), Some(0));
    assert_eq!(stranger.code("verify missing.pem"), Some(1));
    assert_eq!(stranger.code("verify"), Some(2));
}

#[test]
fn revoke_needs_confirmation_and_prints_a_list() {
    let home = Home::with_authorities();
    home.ok(WEB);
    assert_eq!(home.code("revoke web"), Some(1));
    assert_eq!(home.code("verify --stored web"), Some(0));
    let list = home.ok("revoke web --reason key-compromise --yes");
    assert!(list.starts_with("-----BEGIN X509 CRL-----"));
    assert_eq!(home.code("verify --stored web"), Some(3));
    assert_eq!(home.ok("crl ca --latest"), list);
    let info = home.0.write("list.pem", home.ok("crl ca"));
    let info = home.json(&format!("inspect {}", info.display()));
    assert_eq!(info[0]["type"], "revocation-list");
    // Higher than that of any list that an old backup does not know.
    let number: u64 = info[0]["number"].as_str().unwrap().parse().unwrap();
    assert!(number > 1_700_000_000, "{number}");
    assert_eq!(info[0]["revoked"].as_array().unwrap().len(), 1);
}

#[test]
fn request_travels_to_an_authority_and_back() {
    let (ours, theirs) = (Home::with_authorities(), Home::new());
    let request = theirs.ok("request web --for www.example.org --no-passphrase");
    let command = "sign-request theirs - --issuer ca --usage client";
    let answer = ours.run_with(command, request.as_bytes());
    assert!(answer.status.success(), "{answer:?}");
    assert!(String::from_utf8_lossy(&answer.stderr).contains("www.example.org"));
    theirs.0.write("answer.pem", &answer.stdout);
    let info = theirs.json("import web answer.pem");
    assert_eq!(info["kind"], "certificate");
    assert_eq!(info["private_key"], "unencrypted");
    let kept = ours.json("show theirs");
    assert_eq!(kept["private_key"], "missing");

    let mut damaged = request.into_bytes();
    let at = damaged.len() / 2;
    damaged[at] = if damaged[at] == b'A' { b'B' } else { b'A' };
    let command = "sign-request other - --issuer ca";
    assert_eq!(ours.run_with(command, &damaged).status.code(), Some(1));
}

#[test]
fn an_unexpected_name_in_a_request_is_not_taken_over() {
    let (ours, theirs) = (Home::with_authorities(), Home::new());
    let request =
        theirs.ok("request web --subject Boss --for m@example.org --usage email --no-passphrase");
    let sign = |options: &str| {
        let command = format!("sign-request {options} - --issuer ca --usage email");
        let answer = ours.run_with(&command, request.as_bytes());
        assert!(answer.status.success(), "{answer:?}");
        String::from_utf8(answer.stderr).unwrap()
    };
    let chosen = sign("chosen --for mallory@example.org");
    assert!(
        chosen.contains("Subject: CN=mallory@example.org"),
        "{chosen}"
    );
    let taken = sign("taken");
    assert!(taken.contains("Subject: CN=Boss"), "{taken}");
}

#[test]
fn import_asks_for_the_passphrase_of_the_key() {
    let home = Home::with_authorities();
    home.ok("issue web --issuer ca --for a.example.org --passphrase-file pw");
    home.0.write("web.pem", home.ok("export web"));
    home.0.write("web.key", home.ok("export web --secret"));
    let import = "import copy web.pem --key web.key --passphrase-file";
    assert_eq!(home.code(&format!("{import} bad")), Some(5));
    assert_eq!(
        home.json(&format!("{import} pw"))["private_key"],
        "encrypted"
    );
    assert_eq!(
        home.code(&format!("{import} pw")),
        Some(1),
        "the name is taken"
    );
    assert_eq!(
        home.code("import x web.pem --key web.pem --no-passphrase"),
        Some(1)
    );
}

#[test]
fn delete_and_list_agree() {
    let home = Home::with_authorities();
    assert_eq!(home.code("delete ca"), Some(1));
    home.ok("delete ca --yes");
    let names: Vec<_> = home
        .json("list")
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].clone())
        .collect();
    assert_eq!(names, ["root"]);
    assert_eq!(home.code("show ca"), Some(1));
    assert_eq!(home.code("show ../root"), Some(1));
}

#[test]
fn shortened_lifetime_is_mentioned() {
    let home = Home::new();
    home.ok("authority generate root --expires 30d --no-passphrase");
    let output = home.run("issue web --issuer root --for example.org --no-passphrase");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("because its authority does"));
}

#[test]
fn a_request_is_exported_in_both_forms_or_not_at_all() {
    let home = Home::new();
    let request = home.ok("request web --for www.example.org --no-passphrase");
    assert_eq!(home.ok("export web"), request);
    let binary = home.run("export web --der").stdout;
    assert_eq!(binary.first(), Some(&0x30), "{binary:?}");
    home.0.write("web.der", binary);
    assert_eq!(home.json("inspect web.der")[0]["type"], "request");
    std::fs::remove_file(home.0.path().join("data/certificates/web/request.pem")).unwrap();
    let output = home.run("export web");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
}

#[test]
fn options_without_an_effect_are_refused() {
    let home = Home::new();
    let own = "self-signed web --for example.org --no-passphrase";
    assert_eq!(
        home.code(&format!("{own} --crl-url http://example.org/crl")),
        Some(2)
    );
    home.ok(own);
    let order = "acme issue site --for example.org --server https://127.0.0.1:1/dir";
    assert_eq!(home.code(&format!("{order} --http-port 0")), Some(2));
}

/// Starts Pebble with a certificate from our own authority.
fn pebble(home: &Home) -> Option<(Pebble, String)> {
    if !have_tools(&["pebble", "pebble-challtestsrv"]) {
        return None;
    }
    let own = Home::new();
    own.ok("authority generate root --algorithm ecdsa-p256 --no-passphrase");
    own.ok("issue acme --issuer root --for 127.0.0.1 --algorithm ecdsa-p256 --no-passphrase");
    home.0.write("root.pem", own.ok("export root"));
    let pebble = Pebble::start(
        &home.0,
        &own.ok("export acme"),
        &own.ok("export acme --secret"),
    );
    let options = format!(
        "--server {} --server-root root.pem --http-port {} --http-address 127.0.0.1",
        pebble.url(),
        pebble.http_port
    );
    Some((pebble, options))
}

#[test]
fn acme_order_is_renewed_without_questions() {
    let home = Home::new();
    let Some((server, options)) = pebble(&home) else {
        return;
    };
    let order = |name: &str| format!("acme issue {name} --for a.example.org {options}");
    let early = home.run(&format!("{} --no-passphrase", order("web")));
    assert_eq!(early.status.code(), Some(1));
    let messages = String::from_utf8_lossy(&early.stderr).into_owned();
    assert!(messages.contains("Contacting 127.0.0.1") && messages.contains("--agree-terms"));

    let web = home.json(&format!("{} --no-passphrase --agree-terms", order("web")));
    assert_eq!(web["certificate"]["algorithm"], "ECDSA P-256");
    assert_eq!(web["renewal_due"], false);
    assert!(
        web["acme"]["server"]
            .as_str()
            .unwrap()
            .contains("127.0.0.1")
    );
    home.ok(&format!("{} --passphrase-file pw", order("locked")));

    let serial = |name: &str| home.json(&format!("show {name}"))["certificate"]["serial"].clone();
    let (web, locked) = (serial("web"), serial("locked"));
    let rows = home.json("acme renew --batch");
    assert_eq!(rows[0]["outcome"], "not-due");
    assert_eq!(serial("web"), web);

    // One that needs a passphrase fails, and the other one is renewed.
    let output = home.run("acme renew --batch --early --json");
    assert_eq!(output.status.code(), Some(5));
    let rows: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(rows["data"][0]["outcome"], "failed");
    assert_eq!(rows["data"][1]["outcome"], "renewed");
    assert_ne!(serial("web"), web);
    assert_eq!(serial("locked"), locked);
    assert_eq!(home.code("acme renew locked --batch --early"), Some(5));
    home.ok("acme renew locked --early --passphrase-file pw");
    assert_ne!(serial("locked"), locked);

    drop(server);
    assert_eq!(home.code("acme renew web --early"), Some(6));
    // For several reasons.
    assert_eq!(home.code("acme renew --batch --early"), Some(1));
}

#[test]
fn acme_refuses_what_cannot_work_before_contacting_anyone() {
    let home = Home::new();
    let order = "acme issue web --no-passphrase --agree-terms";
    // Nobody outside is contacted even if a check fails to work.
    let nobody = "--server https://127.0.0.1:1/dir";
    let program = home.0.path().join("missing").display().to_string();
    let output = home.run(&format!(
        "{order} {nobody} --for example.org --dns-hook ./missing"
    ));
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains(&program), "{message}");
    assert!(!message.contains("Contacting"), "{message}");
    for wrong in [
        "--for *.example.org",
        "--for example.org --algorithm mldsa65",
        "--for example.org --webroot missing",
        "--for 10.0.0.1 --dns",
    ] {
        let output = home.run(&format!("{order} {nobody} {wrong}"));
        assert_eq!(output.status.code(), Some(1), "{wrong}");
        let messages = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(!messages.contains("Contacting"), "{wrong}: {messages}");
    }
    let insecure = "--for example.org --server http://127.0.0.1:1/dir";
    assert_eq!(home.code(&format!("{order} {insecure}")), Some(1));
    let both = "--for example.org --production --server https://127.0.0.1:1/dir";
    assert_eq!(home.code(&format!("{order} {both}")), Some(2));
}

#[test]
fn imported_root_is_trusted_only_if_the_user_wants_it() {
    let theirs = Home::with_authorities();
    theirs.ok(WEB);
    let ours = Home::new();
    ours.0.write("web.pem", theirs.ok("export web"));
    ours.0.write("root.pem", theirs.ok("export root"));

    let messages = |arguments: &str| {
        let output = ours.run(arguments);
        (
            output.status.code(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let how = "`keymanager cert trust root`";
    let (code, hint) = messages("import root root.pem");
    assert_eq!(code, Some(0));
    assert!(hint.contains(how), "{hint}");
    let (code, hint) = messages("verify web.pem");
    assert_eq!(code, Some(4));
    assert!(hint.contains(how), "{hint}");
    assert_eq!(ours.code("verify --stored root"), Some(4));

    // Nothing is trusted without an answer.
    assert_eq!(ours.code("trust root --batch"), Some(1));
    assert_eq!(ours.code("verify web.pem"), Some(4));
    ours.ok("trust root --yes");
    assert_eq!(ours.code("verify web.pem"), Some(0));
    assert_eq!(ours.code("verify --stored root"), Some(0));
    assert_eq!(ours.json("trusted").as_array().unwrap().len(), 1);
    ours.ok("distrust root");
    assert_eq!(ours.code("verify web.pem"), Some(4));

    // A file that is not stored can be trusted too.
    ours.ok("delete root --yes");
    let (code, hint) = messages("verify root.pem");
    assert_eq!(code, Some(4));
    assert!(hint.contains("`keymanager cert trust root.pem`"), "{hint}");
    ours.ok("trust root.pem --yes");
    assert_eq!(ours.code("verify web.pem"), Some(0));
    assert_eq!(ours.code("trust nothing --yes"), Some(1));
}

#[test]
fn root_with_its_private_key_is_trusted() {
    let theirs = Home::with_authorities();
    theirs.ok(WEB);
    assert_eq!(theirs.code("verify --stored web"), Some(0));
    let ours = Home::new();
    for (file, export) in [
        ("web.pem", "export web"),
        ("root.pem", "export root"),
        ("root.key", "export root --secret"),
    ] {
        ours.0.write(file, theirs.ok(export));
    }
    ours.ok("import root root.pem --key root.key --no-passphrase");
    assert_eq!(ours.code("verify web.pem"), Some(0));
}

#[test]
fn key_in_an_old_format_is_imported_with_a_warning() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    let openssl = |arguments: &str| {
        let arguments: Vec<_> = arguments.split_whitespace().collect();
        home.0.run_ok("openssl", &arguments, b"");
    };
    openssl("genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out new.key");
    openssl("pkey -in new.key -traditional -des3 -passout pass:secret -out old.key");
    openssl("req -x509 -new -key new.key -subj /CN=Old -days 9 -out old.pem");
    assert_eq!(
        home.code("import web old.pem --key old.key --batch"),
        Some(5)
    );
    let output = home.run("import web old.pem --key old.key --passphrase-file pw");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{messages}");
    assert!(messages.contains("WARNING: outdated"), "{messages}");
    assert!(messages.contains("old.key"), "{messages}");
    let stored = home.ok("export web --secret");
    assert!(stored.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));

    let output = home.run("import plain old.pem --key new.key --no-passphrase");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(!messages.contains("WARNING"), "{messages}");
}

#[test]
fn the_passphrase_of_a_key_can_be_changed() {
    let home = Home::with_authorities();
    home.0.write("new", "another\n");
    home.ok("issue web --issuer ca --for www.example.org --passphrase-file pw");
    let before = home.ok("export web --secret");
    // Without the old or the new passphrase, nobody is there to ask.
    assert_eq!(home.code("passwd web --new-passphrase-file new"), Some(5));
    assert_eq!(home.code("passwd web --passphrase-file pw"), Some(5));
    let change = "passwd web --new-passphrase-file new --passphrase-file";
    assert_eq!(home.code(&format!("{change} bad")), Some(5));
    assert_eq!(home.ok("export web --secret"), before);

    home.ok(&format!("{change} pw"));
    assert_eq!(home.json("show web")["private_key"], "encrypted");
    assert_eq!(home.code(&format!("{change} pw")), Some(5));
    home.ok("passwd web --passphrase-file new --no-passphrase");
    assert_eq!(home.json("show web")["private_key"], "unencrypted");
    // An authority still signs afterwards.
    home.ok("passwd ca --new-passphrase-file new");
    let issue = "issue mail --issuer ca --for a@example.org --usage email --no-passphrase";
    assert_eq!(home.code(issue), Some(5));
    home.ok(&format!("{issue} --issuer-passphrase-file new"));

    home.0.write("mail.pem", home.ok("export mail"));
    home.ok("import copy mail.pem");
    let output = home.run("passwd copy --no-passphrase");
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("no private key"), "{text}");
}

#[test]
fn an_order_that_cannot_be_read_is_a_failure() {
    let home = Home::new();
    for name in ["web", "other", "plain"] {
        home.ok(&format!(
            "self-signed {name} --for a.example --no-passphrase"
        ));
    }
    let store = home.0.path().join("data/certificates");
    let order = r#"{"server": {"url": "https://127.0.0.1:1/dir"}, "names": ["a.example"],
        "algorithm": "ecdsa-p256", "method": {"type": "dns-manual"}}"#;
    let write = |name: &str, file: &str, text: &str| {
        std::fs::write(store.join(name).join(file), text).unwrap();
    };
    write("web", "acme.json", order);
    let renew = |arguments: &str| {
        let output = home.run(&format!("acme renew --batch --json {arguments}"));
        let rows: Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code().unwrap(), rows["data"].clone())
    };
    let (code, rows) = renew("");
    assert_eq!(
        (code, &rows[0]["outcome"]),
        (0, &"not-due".into()),
        "{rows}"
    );

    write("other", "acme.json", "{\"server\": ");
    for names in ["", "other"] {
        let (code, rows) = renew(names);
        assert_eq!((code, &rows[0]["outcome"]), (1, &"failed".into()), "{rows}");
        assert_eq!(rows[0]["name"], "other");
        let error = rows[0]["error"].as_str().unwrap();
        assert!(error.contains("acme.json"), "{error}");
    }
    assert_eq!(home.json("acme list").as_array().unwrap().len(), 2);
    assert!(home.ok("show other").contains("cannot be renewed"));
    // It has no number, so this is version 1. The next one is not known here.
    let newer = order.replacen('{', "{\"version\": 2, ", 1);
    write("other", "acme.json", &newer);
    let (code, rows) = renew("other --early");
    let error = rows[0]["error"].as_str().unwrap();
    assert!(code == 1 && error.contains("newer version"), "{error}");
    let kept = std::fs::read_to_string(store.join("other/acme.json")).unwrap();
    assert_eq!(kept, newer);

    // A damaged certificate is not good for another month either.
    write("web", "certificate.pem", "nothing");
    let (code, rows) = renew("web");
    assert_eq!((code, &rows[0]["outcome"]), (1, &"failed".into()), "{rows}");
    assert_eq!(home.code("acme renew plain"), Some(1));
}

#[test]
fn a_certificate_is_renewed_by_our_own_authority() {
    let home = Home::with_authorities();
    home.ok(
        "issue web --issuer ca --for www.example.org --for 192.0.2.7 --organization Firm \
         --country DE --usage server --usage client --algorithm ecdsa-p384 --expires 30d \
         --crl-url http://a.example/crl --passphrase-file pw",
    );
    let old = home.json("show web")["certificate"].take();
    let keep = |renewed: &Value, changed: &[&str]| {
        for part in ["subject", "names", "usages", "revocation_lists", "issuer"] {
            let same = renewed[part] == old[part];
            assert_eq!(same, !changed.contains(&part), "{part}: {renewed}");
        }
        assert_eq!(renewed["algorithm"], "ECDSA P-384");
    };
    assert_eq!(
        home.code("issue web --issuer ca --for a.example --no-passphrase"),
        Some(1)
    );
    // Nobody is there to choose a passphrase.
    assert_eq!(home.code("issue web --replace"), Some(5));
    assert_eq!(home.json("show web")["certificate"], old);
    let shown = home.json("issue web --replace --no-passphrase");
    assert_eq!(shown["private_key"], "unencrypted");
    let new = &shown["certificate"];
    keep(new, &[]);
    assert_ne!(new["serial"], old["serial"]);
    assert!(new["expires"].as_u64() > old["expires"].as_u64());
    assert_eq!(
        home.code("verify --stored web --for www.example.org"),
        Some(0)
    );

    let replace = "issue web --replace --no-passphrase --for shop.example.org";
    let shown = home.json(replace);
    keep(&shown["certificate"], &["subject", "names"]);
    let subject = shown["certificate"]["subject"].as_str().unwrap();
    assert!(subject.contains("Firm") && subject.contains("shop.example.org"));
    assert_eq!(home.json("list").as_array().unwrap().len(), 3);

    // Without its old key, nobody could open old messages.
    home.ok("issue me --issuer ca --for me@example.org --usage email --no-passphrase --expires 9d");
    let old_key = home.ok("export me --secret");
    let output = home.run("issue me --replace --passphrase-file pw");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("stored as me-old"), "{messages}");
    assert_eq!(home.ok("export me-old --secret"), old_key);
    assert_eq!(home.json("show me")["private_key"], "encrypted");
    home.0.write("letter", "Dear Bob\n");
    let sign = "smime sign letter --certificate me@example.org --passphrase-file pw";
    let mut command = isolated(env!("CARGO_BIN_EXE_keymanager"), home.0.path());
    let output = command.args(sign.split(' ')).output().unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn only_our_own_certificates_can_be_replaced() {
    let home = Home::with_authorities();
    home.ok("request waiting --for a.example --no-passphrase");
    home.ok("self-signed alone --for a.example --no-passphrase");
    home.ok(WEB);
    home.0.write("web.pem", home.ok("export web"));
    home.ok("import copy web.pem");
    let refuses = |name: &str, words: &str| {
        let output = home.run(&format!("issue {name} --replace --no-passphrase"));
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(text.contains(words), "{name}: {text}");
    };
    refuses("ca", "it is an authority");
    refuses("waiting", "waits for its certificate");
    refuses("copy", "private key is not here");
    refuses("alone", "--issuer");
    refuses("missing", "no certificate named");
    home.ok("issue alone --replace --issuer ca --no-passphrase");
    assert_eq!(home.code("verify --stored alone"), Some(0));
    assert_eq!(
        home.code("issue web --for a.example --no-passphrase"),
        Some(2)
    );
    std::fs::write(
        home.0.path().join("data/certificates/web/acme.json"),
        "damaged",
    )
    .unwrap();
    refuses("web", "acme renew");
}

#[test]
fn a_request_that_waits_is_no_damaged_certificate() {
    let home = Home::new();
    home.ok("request web --for www.example.org --no-passphrase");
    for command in ["verify --stored web", "revoke web --yes"] {
        let output = home.run(command);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(message.contains("no certificate for it yet"), "{message}");
    }
    // Bytes would be no JSON.
    let output = home.run("export web --der --json");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
}
