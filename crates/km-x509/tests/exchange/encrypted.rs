use crate::authority::{Authority, ENCRYPTION, SIGNING};
use km_testkit::{have_recent_tools, skip};
use km_x509::chain::Certificate;
use km_x509::cms::{Cipher, CmsError, Envelope, Recipient, Signer, encrypt, mail};

const MESSAGE: &[u8] = b"The password is swordfish\n";
const CLASSIC: &[&str] = &["P-256", "P-384", "RSA"];
const ML_KEM: &[&str] = &["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

/// OpenSSL encrypts messages with ML-KEM only since version 3.6.
fn openssl_knows_ml_kem(authority: &Authority) -> bool {
    let version = String::from_utf8(authority.openssl("version")).unwrap();
    let number = version.split_whitespace().nth(1).unwrap();
    let mut parts = number
        .split('.')
        .map(|part| part.parse::<u32>().unwrap_or(0));
    let is_new = (parts.next().unwrap(), parts.next().unwrap()) >= (3, 6);
    if !is_new {
        skip(&format!("ML-KEM, since OpenSSL {number} is older than 3.6"));
    }
    is_new
}

fn recipient(authority: &Authority, name: &str) -> Recipient {
    Recipient::new(authority.certificate(name)).unwrap()
}

#[test]
fn openssl_opens_what_we_encrypt() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    let mut names = CLASSIC.to_vec();
    if openssl_knows_ml_kem(&authority) {
        names.extend(ML_KEM);
    }
    for name in &names {
        authority.issue(name, name, ENCRYPTION);
    }
    let recipients: Vec<_> = names
        .iter()
        .map(|name| recipient(&authority, name))
        .collect();
    for cipher in [Cipher::Authenticated, Cipher::Older] {
        let message = encrypt(&recipients, MESSAGE, cipher).unwrap();
        authority.sandbox.write("encrypted", &message);
        authority
            .sandbox
            .write("mail", mail::write(&message).unwrap());
        for name in &names {
            let open = format!("cms -decrypt -inkey {name}.key -recip {name}.pem -in");
            let output = authority.openssl(&format!("{open} encrypted -inform DER"));
            assert_eq!(output, MESSAGE, "{name} {cipher:?}");
            let output = authority.openssl(&format!("{open} mail"));
            assert_eq!(output, MESSAGE, "mail for {name} {cipher:?}");
        }
    }
}

#[test]
fn we_open_what_openssl_encrypts() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write("message", MESSAGE);
    let mut cases = vec![
        ("P-256", "-aes-256-gcm", ""),
        ("P-256", "-aes-256-cbc", "-keyopt ecdh_kdf_md:sha256"),
        ("P-256", "-aes-128-gcm", "-keyid"),
        ("P-384", "-aes-256-cbc", "-stream"),
        ("P-256", "-aes-192-cbc", ""),
        ("P-256", "-aes-192-gcm", "-keyopt ecdh_kdf_md:sha384"),
        ("P-384", "-aes-192-gcm", ""),
        ("RSA", "-aes-192-cbc", ""),
        ("RSA", "-aes-192-gcm", "-keyopt rsa_padding_mode:oaep"),
        ("RSA", "-aes-128-cbc", ""),
        ("RSA", "-aes-256-gcm", "-keyopt rsa_padding_mode:oaep"),
        (
            "RSA",
            "-aes-256-gcm",
            "-keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256",
        ),
    ];
    if openssl_knows_ml_kem(&authority) {
        cases.extend(ML_KEM.iter().map(|name| (*name, "-aes-256-gcm", "")));
        cases.push(("ML-KEM-768", "-aes-256-cbc", ""));
    }
    for (name, cipher, options) in cases {
        authority.issue(name, name, ENCRYPTION);
        let message = authority.openssl(&format!(
            "cms -encrypt -binary -in message -outform DER {cipher} -recip {name}.pem {options}"
        ));
        let label = format!("{name} {cipher} {options}");
        let envelope = Envelope::read(&message).unwrap();
        assert_eq!(
            envelope.is_authenticated(),
            cipher.ends_with("gcm"),
            "{label}"
        );
        let certificate = authority.certificate(name);
        assert!(envelope.is_for(&certificate), "{label}");
        let opened = envelope.open(&certificate, &authority.key(name));
        assert_eq!(opened.expect(&label).as_slice(), MESSAGE, "{label}");
        assert!(envelope.outdated(&certificate).is_empty(), "{label}");
    }
}

/// The number of AES-192 key wrap in DER format.
const AES192_WRAP: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x19];

#[test]
fn damaged_messages_with_aes_192_are_not_opened() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write("message", MESSAGE);
    authority.issue("P-256", "P-256", ENCRYPTION);
    let (certificate, key) = (authority.certificate("P-256"), authority.key("P-256"));
    for cipher in ["-aes-192-gcm", "-aes-192-cbc"] {
        let message = authority.openssl(&format!(
            "cms -encrypt -binary -in message -outform DER {cipher} -recip P-256.pem"
        ));
        let find = |wanted: &[u8]| message.windows(wanted.len()).position(|w| w == wanted);
        // The wrapped key is the last thing before the contents.
        let wrap = find(AES192_WRAP).unwrap();
        let contents = wrap + find_after(&message[wrap..], &[0x2a, 0x86, 0x48, 0x86, 0xf7]);
        let mut bad = message.clone();
        bad[contents - 10] ^= 1;
        let opened = Envelope::read(&bad).unwrap().open(&certificate, &key);
        assert!(matches!(opened, Err(CmsError::CannotOpen)), "{cipher}");
        authority.issue("other", "P-256", ENCRYPTION);
        let envelope = Envelope::read(&message).unwrap();
        let opened = envelope.open(&certificate, &authority.key("other"));
        assert!(matches!(opened, Err(CmsError::CannotOpen)), "{cipher}");
    }
}

fn find_after(data: &[u8], wanted: &[u8]) -> usize {
    let mut windows = data.windows(wanted.len());
    windows.position(|window| window == wanted).unwrap()
}

#[test]
fn short_rsa_keys_only_open_old_messages() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write("message", MESSAGE);
    for bits in [1024, 1536, 2047] {
        let algorithm = format!("RSA -pkeyopt rsa_keygen_bits:{bits}");
        authority.issue("old", &algorithm, ENCRYPTION);
        let (certificate, key) = (authority.certificate("old"), authority.key("old"));
        assert_eq!(certificate.rsa_bits(), Some(bits));
        for command in [
            "cms -encrypt -aes-256-cbc -recip old.pem",
            "cms -encrypt -aes-192-gcm -recip old.pem",
            "cms -encrypt -aes-128-cbc -recip old.pem -keyopt rsa_padding_mode:oaep",
            "cms -encrypt -aes-256-gcm -recip old.pem -keyopt rsa_padding_mode:oaep \
             -keyopt rsa_oaep_md:sha256",
            "smime -encrypt -des3 old.pem",
        ] {
            let (program, options) = command.split_once(' ').unwrap();
            let message = authority.openssl(&format!(
                "{program} -binary -in message -outform DER {options}"
            ));
            let label = format!("{bits} {command}");
            let envelope = Envelope::read(&message).unwrap();
            assert!(envelope.is_for(&certificate), "{label}");
            let opened = envelope.open(&certificate, &key).expect(&label);
            assert_eq!(opened.as_slice(), MESSAGE, "{label}");
            let warnings = envelope.outdated(&certificate);
            let short = format!("only {bits} bits");
            assert!(
                warnings.iter().any(|found| found.what.contains(&short)),
                "{label}"
            );
            assert_eq!(warnings.len(), 1 + usize::from(command.contains("des3")));
        }
        let refused = Recipient::new(certificate).unwrap_err();
        assert!(matches!(refused, CmsError::ShortKey { .. }), "{refused}");
        assert!(refused.to_string().contains("new certificate"), "{refused}");
        let chain = String::from_utf8(authority.read("old.pem")).unwrap();
        let refused = Signer::new(&chain, &key).err().unwrap();
        assert!(matches!(refused, CmsError::ShortKey { .. }), "{refused}");
    }
}

#[test]
fn every_failure_with_a_short_rsa_key_looks_the_same() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write("message", MESSAGE);
    let algorithm = "RSA -pkeyopt rsa_keygen_bits:1024";
    authority.issue("other", algorithm, ENCRYPTION);
    authority.issue("old", algorithm, ENCRYPTION);
    let (certificate, key) = (authority.certificate("old"), authority.key("old"));
    let modulus = 128;
    for options in ["", "-keyopt rsa_padding_mode:oaep"] {
        let message = authority.openssl(&format!(
            "cms -encrypt -binary -in message -outform DER -aes-256-gcm -recip old.pem {options}"
        ));
        let envelope = Envelope::read(&message).unwrap();
        // The encrypted key is a string of as many bytes as the modulus.
        let start = 3 + find_after(&message, &[0x04, 0x81, modulus]);
        let mut errors = vec![
            envelope
                .open(&certificate, &authority.key("other"))
                .unwrap_err()
                .to_string(),
        ];
        for position in 0..usize::from(modulus) {
            let mut bad = message.clone();
            bad[start + position] ^= 1;
            let opened = Envelope::read(&bad).unwrap().open(&certificate, &key);
            errors.push(opened.unwrap_err().to_string());
        }
        errors.dedup();
        assert_eq!(errors, [CmsError::CannotOpen.to_string()], "{options}");
    }
}

#[test]
fn what_is_wrong_with_the_contents_does_not_depend_on_the_key() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write("message", MESSAGE);
    for algorithm in ["RSA", "RSA -pkeyopt rsa_keygen_bits:1024"] {
        for name in ["other", "own"] {
            authority.issue(name, algorithm, ENCRYPTION);
        }
        let mut message = authority
            .openssl("cms -encrypt -binary -in message -outform DER -aes-256-cbc -recip own.pem");
        // Another cipher, which nobody knows.
        let number = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
        let cipher = find_after(&message, &number);
        message[cipher + 8] = 0x7f;
        let envelope = Envelope::read(&message).unwrap();
        let errors = ["own", "other"].map(|name| {
            let opened = envelope.open(&authority.certificate("own"), &authority.key(name));
            opened.unwrap_err().to_string()
        });
        assert_eq!(errors[0], errors[1]);
        assert!(errors[0].contains("the cipher"), "{}", errors[0]);
    }
}

#[test]
fn rsa_keys_below_1024_bits_open_nothing() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write("message", MESSAGE);
    authority.issue("tiny", "RSA -pkeyopt rsa_keygen_bits:768", ENCRYPTION);
    let message = authority
        .openssl("cms -encrypt -binary -in message -outform DER -aes-256-cbc -recip tiny.pem");
    let opened = Envelope::read(&message)
        .unwrap()
        .open(&authority.certificate("tiny"), &authority.key("tiny"));
    let error = opened.unwrap_err().to_string();
    assert!(error.contains("only 768 bits"), "{error}");
}

#[test]
fn messages_with_triple_des_are_opened_with_a_warning() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write("message", MESSAGE);
    for (name, command) in [
        ("RSA", "cms"),
        ("P-256", "cms"),
        ("P-384", "cms"),
        ("RSA", "smime"),
    ] {
        authority.issue(name, name, ENCRYPTION);
        // The older command wants the certificate at the end.
        let recipient = match command {
            "cms" => format!("-recip {name}.pem"),
            _ => format!("{name}.pem"),
        };
        let message = authority.openssl(&format!(
            "{command} -encrypt -binary -in message -outform DER -des3 {recipient}"
        ));
        let label = format!("{name} {command}");
        let (certificate, key) = (authority.certificate(name), authority.key(name));
        let envelope = Envelope::read(&message).unwrap();
        assert!(!envelope.is_authenticated(), "{label}");
        let warnings = envelope.outdated(&certificate);
        assert_eq!(warnings.len(), 1, "{label}");
        let warning = warnings[0].to_string();
        assert!(warning.contains("3DES"), "{warning}");
        let opened = envelope.open(&certificate, &key).expect(&label);
        assert_eq!(opened.as_slice(), MESSAGE, "{label}");

        // Wrong padding and a wrong key must look alike.
        let mut errors = Vec::new();
        for last in 0..=u8::MAX {
            let mut bad = message.clone();
            *bad.last_mut().unwrap() = last;
            let opened = Envelope::read(&bad).unwrap().open(&certificate, &key);
            errors.extend(opened.err().map(|error| error.to_string()));
        }
        authority.issue("other", name, ENCRYPTION);
        let opened = envelope.open(&certificate, &authority.key("other"));
        errors.push(opened.unwrap_err().to_string());
        errors.dedup();
        assert_eq!(errors, [CmsError::CannotOpen.to_string()], "{label}");
    }
    // What we write never needs the warning.
    for cipher in [Cipher::Authenticated, Cipher::Older] {
        let recipient = recipient(&authority, "RSA");
        let certificate = recipient.certificate().clone();
        let message = encrypt(&[recipient], MESSAGE, cipher).unwrap();
        let envelope = Envelope::read(&message).unwrap();
        assert_eq!(envelope.outdated(&certificate), []);
    }
}

#[test]
fn the_example_of_the_standard_for_ml_kem_can_be_opened() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write(
        "example.key",
        include_bytes!("vectors/rfc9936-ml-kem-512.key"),
    );
    let extensions = "subjectKeyIdentifier=599788C37AED400EE405D1B2A3366AB17D824A51\n";
    authority.certify("example", "root", extensions, "-days 30");
    let message = mail::read(include_bytes!("vectors/rfc9936-ml-kem-512.pem")).unwrap();
    let envelope = Envelope::read(&message.message).unwrap();
    let key = authority.key("example");
    let opened = envelope
        .open(&authority.certificate("example"), &key)
        .unwrap();
    assert_eq!(opened.as_slice(), b"Hello, world!");
}

#[test]
fn every_kind_of_key_opens_a_message_and_a_wrong_key_does_not() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    let open = |message: &[u8], certificate: &Certificate, key: &[u8]| {
        Envelope::read(message).unwrap().open(certificate, key)
    };
    for name in CLASSIC.iter().chain(ML_KEM) {
        authority.issue(name, name, ENCRYPTION);
        let certificate = authority.certificate(name);
        let key = authority.key(name);
        let message = encrypt(
            &[recipient(&authority, name)],
            MESSAGE,
            Cipher::Authenticated,
        );
        let message = message.unwrap();
        assert_eq!(
            open(&message, &certificate, &key).unwrap().as_slice(),
            MESSAGE
        );
        for position in [message.len() - 1, message.len() - 20, message.len() / 2] {
            let mut bad = message.clone();
            bad[position] ^= 1;
            let opened = Envelope::read(&bad).and_then(|e| e.open(&certificate, &key));
            assert!(opened.is_err(), "{name} byte {position}");
        }
        authority.issue("other", name, ENCRYPTION);
        let other = authority.certificate("other");
        assert!(!Envelope::read(&message).unwrap().is_for(&other), "{name}");
        assert!(open(&message, &other, &authority.key("other")).is_err());
        assert!(open(&message, &certificate, &authority.key("other")).is_err());
    }
}

#[test]
fn keys_that_only_sign_are_refused_as_recipients() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    for name in ["ML-DSA-65", "ED25519"] {
        authority.issue(name, name, SIGNING);
        let result = Recipient::new(authority.certificate(name));
        assert!(
            matches!(result, Err(CmsError::CannotEncrypt { .. })),
            "{name}"
        );
    }
    authority.issue("P-256", "P-256", SIGNING);
    assert!(!recipient(&authority, "P-256").is_meant_for_encryption());
}
