//! Signs, encrypts and checks messages, and compares with GnuPG and Sequoia.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::PgpProfile;
use km_pgp::edit::{self, Reason};
use km_pgp::key::{KeyError, generate};
use km_pgp::message::{
    Checked, Kind, MessageError, Opener, Options, Recipient, Sealed, Signer, Verdict, detect,
    encrypt, sign, sign_text, verify, verify_text,
};
use km_pgp::{Password, SecretKey};
use km_testkit::{Sandbox, have_tools};
use pgp::composed::{ArmorOptions, Deserializable, SignedPublicSubKey, SignedSecretKey};
use pgp::packet::{PubKeyInner, PublicSubkey};
use pgp::types::KeyDetails as _;
use secrecy::SecretString;

const OLD: PgpProfile = PgpProfile::GnupgCompatible;
const NEW: PgpProfile = PgpProfile::MlDsa65MlKem768;
const TEXT: &str = "- dashes\n-----BEGIN nothing\n\ntrailing  \nÜmläut\n";

fn key(profile: PgpProfile, name: &str) -> SecretKey {
    generate(profile, name, None).unwrap()
}

fn signer(key: &SecretKey) -> Signer {
    Signer::new(key.clone(), None).unwrap()
}

fn recipient(key: &SecretKey) -> Recipient {
    Recipient::new(&key.to_public_key()).unwrap()
}

fn to(keys: &[&SecretKey]) -> Options {
    Options {
        recipients: keys.iter().map(|key| recipient(key)).collect(),
        ..Options::default()
    }
}

fn data(size: usize) -> Vec<u8> {
    (0..size)
        .map(|i| u8::try_from(i * 31 % 251).unwrap())
        .collect()
}

fn seal(options: &Options, data: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    encrypt(options, data, &mut output).unwrap();
    output
}

type Opened = Result<(Vec<u8>, Vec<Checked>), MessageError>;

fn open(message: &[u8], key: Option<&SecretKey>, password: &str, known: &[&SecretKey]) -> Opened {
    let known: Vec<_> = known.iter().map(|key| key.to_public_key()).collect();
    let openers: Vec<_> = key
        .map(|key| Opener::new(key.clone(), None).unwrap())
        .into_iter()
        .collect();
    let passwords = [SecretString::from(password)];
    let mut output = Vec::new();
    let checked = Sealed::read(message)?.open(&openers, &passwords, &known, &mut output)?;
    Ok((output, checked))
}

fn verdicts(checked: &[Checked]) -> Vec<Verdict> {
    checked.iter().map(|c| c.verdict.clone()).collect()
}

fn check(signature: &str, data: &[u8], known: &SecretKey) -> Verdict {
    let known = [known.to_public_key()];
    let checked = verify(signature.as_bytes(), || Ok(data), &known).unwrap();
    checked[0].verdict.clone()
}

#[test]
fn every_recipient_and_password_opens_the_message() {
    let (a, b) = (key(NEW, "A"), key(PgpProfile::MlDsa87MlKem1024, "B"));
    let mut options = to(&[&a, &b]);
    options.passwords.push(SecretString::from("sesame"));
    let message = seal(&options, b"hello");
    for (key, password) in [(Some(&a), ""), (Some(&b), ""), (None, "sesame")] {
        assert_eq!(open(&message, key, password, &[]).unwrap().0, b"hello");
    }
}

#[test]
fn others_cannot_open_the_message() {
    let (a, b) = (key(NEW, "A"), key(NEW, "B"));
    let mut options = to(&[&a]);
    let error = open(&seal(&options, b"hello"), Some(&b), "", &[]).unwrap_err();
    assert!(matches!(error, MessageError::CannotOpen), "{error}");
    options.passwords.push(SecretString::from("sesame"));
    for for_gnupg in [false, true] {
        options.for_gnupg = for_gnupg;
        let result = open(&seal(&options, b"hello"), None, "wrong", &[]);
        assert!(result.is_err());
    }
}

#[test]
fn message_without_recipient_or_with_an_empty_password_is_refused() {
    let error = encrypt(&Options::default(), &b""[..], Vec::new()).unwrap_err();
    assert!(matches!(error, MessageError::NoRecipient), "{error}");
    let options = Options {
        passwords: vec![SecretString::from("")],
        ..Options::default()
    };
    let error = encrypt(&options, &b""[..], Vec::new()).unwrap_err();
    assert!(
        matches!(error, MessageError::Key(KeyError::EmptyPassphrase)),
        "{error}"
    );
}

#[test]
fn signature_inside_an_encrypted_message_is_checked() {
    for profile in [NEW, OLD] {
        let (a, b) = (key(profile, "A"), key(profile, "B"));
        let mut options = to(&[&b]);
        options.signer = Some(signer(&a));
        let message = seal(&options, &data(200_000));
        let (text, checked) = open(&message, Some(&b), "", &[&b, &a]).unwrap();
        assert_eq!(text, data(200_000));
        assert_eq!(verdicts(&checked), [Verdict::Valid]);
        assert_eq!(checked[0].signer.as_ref().unwrap().name(), "A");
        let (_, checked) = open(&message, Some(&b), "", &[&b]).unwrap();
        assert_eq!(verdicts(&checked), [Verdict::UnknownKey]);
    }
}

#[test]
fn changed_or_shortened_messages_are_rejected() {
    for profile in [NEW, OLD] {
        let me = key(profile, "Me");
        let mut options = to(&[&me]);
        options.signer = Some(signer(&me));
        let message = seal(&options, &data(200_000));
        for position in [message.len() / 3, message.len() - 30, message.len() - 1] {
            let mut changed = message.clone();
            changed[position] ^= 1;
            assert!(open(&changed, Some(&me), "", &[]).is_err(), "{position}");
            let shortened = &message[..position];
            assert!(open(shortened, Some(&me), "", &[]).is_err(), "{position}");
        }
    }
}

#[test]
fn separate_signature_covers_exactly_the_data() {
    let (a, b) = (key(NEW, "A"), key(NEW, "B"));
    let signature = sign(&signer(&a), &b"hello"[..]).unwrap();
    assert_eq!(detect(signature.as_bytes()), Some(Kind::Signature));
    assert_eq!(check(&signature, b"hello", &a), Verdict::Valid);
    assert_eq!(check(&signature, b"hello\n", &a), Verdict::Invalid);
    assert_eq!(check(&signature, b"hello", &b), Verdict::UnknownKey);
}

#[test]
fn unreadable_data_is_not_reported_as_a_wrong_signature() {
    struct Broken;
    impl std::io::Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk failure"))
        }
    }
    let me = key(NEW, "Me");
    let signature = sign(&signer(&me), &b"hello"[..]).unwrap();
    let result = verify(signature.as_bytes(), || Ok(Broken), &[me.to_public_key()]);
    assert!(matches!(result, Err(MessageError::Io(_))), "{result:?}");
}

#[test]
fn signature_of_a_revoked_key_is_marked() {
    let mut me = key(NEW, "Me");
    let signature = sign(&signer(&me), &b"hello"[..]).unwrap();
    edit::revoke(&mut me, &Password::empty(), Reason::Compromised, "").unwrap();
    assert_eq!(check(&signature, b"hello", &me), Verdict::Revoked);
    let error = Signer::new(me.clone(), None).unwrap_err();
    assert!(matches!(error, MessageError::KeyNotValid(_)), "{error}");
    let error = Recipient::new(&me.to_public_key()).unwrap_err();
    assert!(matches!(error, MessageError::KeyNotValid(_)), "{error}");
}

/// Anyone can list a key of someone else as a subkey of their own.
#[test]
fn signature_counts_for_its_owner_and_not_for_who_claims_the_key() {
    let (owner, other) = (key(NEW, "Owner"), key(NEW, "Other"));
    let part = &owner.primary_key;
    let (algorithm, created) = (part.algorithm(), part.created_at());
    let public = part.public_params().clone();
    let inner = PubKeyInner::new(part.version(), algorithm, created, None, public).unwrap();
    let mut thief = other.to_public_key();
    thief.public_subkeys.push(SignedPublicSubKey {
        key: PublicSubkey::from_inner(inner).unwrap(),
        signatures: Vec::new(),
    });
    let signature = sign(&signer(&owner), &b"hello"[..]).unwrap();
    let check = |keys: &[_]| {
        let checked = verify(signature.as_bytes(), || Ok(&b"hello"[..]), keys).unwrap();
        let name = checked[0].signer.as_ref().unwrap().name().to_owned();
        (checked[0].verdict.clone(), name)
    };
    let owner = owner.to_public_key();
    let expected = (Verdict::Valid, "Owner".to_owned());
    assert_eq!(check(&[thief.clone(), owner.clone()]), expected);
    assert_eq!(check(&[owner, thief.clone()]), expected);
    assert_eq!(check(&[thief]).0, Verdict::Invalid);
}

#[test]
fn signed_text_is_returned_as_it_was_signed() {
    for profile in [NEW, OLD] {
        let me = key(profile, "Me");
        let message = sign_text(&signer(&me), TEXT).unwrap();
        assert_eq!(detect(message.as_bytes()), Some(Kind::SignedText));
        let known = [me.to_public_key()];
        let (checked, text) = verify_text(&message, &known).unwrap();
        assert_eq!(verdicts(&checked), [Verdict::Valid]);
        // The format does not protect spaces at the end of a line.
        assert_eq!(
            text.trim_end(),
            TEXT.replace("trailing  ", "trailing").trim_end()
        );
        let changed = message.replace("Ümläut", "Umlaut");
        let (checked, _) = verify_text(&changed, &known).unwrap();
        assert_eq!(verdicts(&checked), [Verdict::Invalid]);
    }
}

#[test]
fn locked_key_needs_its_passphrase() {
    let passphrase = SecretString::from("sesame");
    let key = generate(NEW, "Me", Some(&passphrase)).unwrap();
    let error = Signer::new(key.clone(), None).unwrap_err();
    assert!(
        matches!(error, MessageError::Key(KeyError::PassphraseNeeded)),
        "{error}"
    );
    let signer = Signer::new(key.clone(), Some(&passphrase)).unwrap();
    let signature = sign(&signer, &b"hello"[..]).unwrap();
    assert_eq!(check(&signature, b"hello", &key), Verdict::Valid);
    let message = seal(&to(&[&key]), b"hello");
    let opener = Opener::new(key, Some(&passphrase)).unwrap();
    let mut output = Vec::new();
    let sealed = Sealed::read(&message[..]).unwrap();
    sealed.open(&[opener], &[], &[], &mut output).unwrap();
    assert_eq!(output, b"hello");
}

#[test]
fn sealed_message_tells_who_can_open_it() {
    let (a, b) = (key(NEW, "A"), key(NEW, "B"));
    let mut options = to(&[&a]);
    let message = seal(&options, b"");
    let sealed = Sealed::read(&message[..]).unwrap();
    assert!(sealed.is_encrypted() && sealed.is_for(&a));
    assert!(!sealed.is_for(&b) && !sealed.accepts_password());
    options.passwords.push(SecretString::from("sesame"));
    let message = seal(&options, b"");
    assert!(Sealed::read(&message[..]).unwrap().accepts_password());
}

fn write_keys(sandbox: &Sandbox, name: &str, key: &SecretKey) {
    let options = ArmorOptions::default;
    let secret = key.to_armored_string(options()).unwrap();
    sandbox.write(&format!("{name}.key"), secret);
    let public = key.to_public_key().to_armored_string(options()).unwrap();
    sandbox.write(&format!("{name}.pub"), public);
}

const GPG: [&str; 9] = [
    "--batch",
    "--yes",
    "--trust-model",
    "always",
    "--pinentry-mode",
    "loopback",
    "--passphrase",
    "sesame",
    "--quiet",
];

fn gpg(sandbox: &Sandbox, args: &[&str], input: &[u8]) -> Vec<u8> {
    sandbox.run_ok("gpg", &[&GPG[..], args].concat(), input)
}

#[test]
fn gnupg_reads_our_messages_and_signatures() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    // A post-quantum recipient must not get in the way of the other one.
    let (me, modern) = (key(OLD, "Me"), key(NEW, "Modern"));
    write_keys(&sandbox, "me", &me);
    gpg(&sandbox, &["--import", "me.key"], b"");
    let mut options = to(&[&me, &modern]);
    options.signer = Some(signer(&me));
    options.armor = true;
    for size in [0, 1, 100_000] {
        let message = seal(&options, &data(size));
        let args = ["--status-fd", "2", "--decrypt"];
        let output = sandbox.run("gpg", &[&GPG[..], &args].concat(), &message);
        let status = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{status}");
        assert!(output.stdout == data(size), "{size} bytes");
        assert!(status.contains("GOODSIG"), "{status}");
        assert_eq!(
            open(&message, Some(&modern), "", &[]).unwrap().0,
            data(size)
        );
    }
    let text = sign_text(&signer(&me), TEXT).unwrap();
    gpg(&sandbox, &["--verify"], text.as_bytes());
    let password = Options {
        passwords: vec![SecretString::from("sesame")],
        for_gnupg: true,
        ..Options::default()
    };
    let message = seal(&password, b"hello");
    assert_eq!(gpg(&sandbox, &["--decrypt"], &message), b"hello");
}

#[test]
fn we_read_messages_and_signatures_from_gnupg() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    // GnuPG marks its own keys as able to read its own encryption format.
    let make = ["--quick-generate-key", "Gpg", "default", "default", "never"];
    gpg(&sandbox, &make, b"");
    let armored = gpg(&sandbox, &["--armor", "--export-secret-keys"], b"");
    let (theirs, _) = SignedSecretKey::from_armor_single(&armored[..]).unwrap();
    let passphrase = SecretString::from("sesame");
    let known = [theirs.to_public_key()];
    for extra in [&["--rfc4880"][..], &["--compress-algo", "zlib"], &[]] {
        let args = [extra, &["--sign", "--encrypt", "-r", "Gpg"]].concat();
        let message = gpg(&sandbox, &args, &data(100_000));
        let read = |message: &[u8]| -> Opened {
            let opener = Opener::new(theirs.clone(), Some(&passphrase))?;
            let mut output = Vec::new();
            let sealed = Sealed::read(message)?;
            assert!(sealed.is_for(&theirs));
            let checked = sealed.open(&[opener], &[], &known, &mut output)?;
            Ok((output, checked))
        };
        let (text, checked) = read(&message).unwrap();
        assert!(text == data(100_000), "{extra:?}");
        assert_eq!(verdicts(&checked), [Verdict::Valid]);
        // The checksum of the older format is at the very end.
        for position in [message.len() / 2, message.len() - 1] {
            let mut changed = message.clone();
            changed[position] ^= 1;
            assert!(read(&changed).is_err(), "{extra:?}, byte {position}");
        }
    }
    let message = gpg(&sandbox, &["--symmetric"], b"hello");
    assert_eq!(open(&message, None, "sesame", &[]).unwrap().0, b"hello");
    for wrong in ["a", "b", "c", "d"] {
        let error = open(&message, None, wrong, &[]).unwrap_err();
        assert!(matches!(error, MessageError::WrongPassword), "{error}");
    }
    let other = key(OLD, "Other");
    let args = ["--encrypt", "--hidden-recipient", "Gpg"];
    let message = gpg(&sandbox, &args, b"hello");
    let sealed = Sealed::read(&message[..]).unwrap();
    assert!(sealed.is_for(&other) && !sealed.names(&other) && !sealed.names(&theirs));
    assert!(!sealed.opens_with(&Opener::new(other, None).unwrap()));
    let opener = Opener::new(theirs, Some(&passphrase)).unwrap();
    assert!(sealed.opens_with(&opener));
    let signed = gpg(&sandbox, &["--sign"], b"hello");
    let (text, checked) = open(&signed, None, "", &[]).unwrap();
    assert_eq!(
        (text, verdicts(&checked)),
        (b"hello".to_vec(), vec![Verdict::UnknownKey])
    );
    let signed = gpg(&sandbox, &["--clear-sign"], TEXT.as_bytes());
    let (checked, _) = verify_text(std::str::from_utf8(&signed).unwrap(), &known).unwrap();
    assert_eq!(verdicts(&checked), [Verdict::Valid]);
    let signature = gpg(&sandbox, &["--detach-sign"], b"hello");
    let checked = verify(&signature, || Ok(&b"hello"[..]), &known).unwrap();
    assert_eq!(verdicts(&checked), [Verdict::Valid]);
}

#[test]
fn sequoia_reads_our_messages_and_signatures() {
    if !have_tools(&["sq"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let (a, b) = (key(NEW, "A"), key(PgpProfile::MlDsa87MlKem1024, "B"));
    write_keys(&sandbox, "a", &a);
    write_keys(&sandbox, "b", &b);
    let mut options = to(&[&a, &b]);
    options.signer = Some(signer(&a));
    options.armor = true;
    options.passwords.push(SecretString::from("sesame"));
    let mut message = seal(&options, &data(200_000));
    let decrypt = |by: [&str; 2], message: &[u8]| {
        let args = ["decrypt", "--signer-file", "a.pub", by[0], by[1]];
        sandbox.run("sq", &args, message)
    };
    sandbox.write("password", "sesame");
    let ways = [
        ["--recipient-file", "a.key"],
        ["--recipient-file", "b.key"],
        ["--password-file", "password"],
    ];
    for by in ways {
        let output = decrypt(by, &message);
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{by:?}: {log}");
        assert!(output.stdout == data(200_000), "{by:?}");
    }
    let middle = message.len() / 2;
    message[middle] = if message[middle] == b'A' { b'B' } else { b'A' };
    assert!(!decrypt(ways[0], &message).status.success());

    let text = sign_text(&signer(&a), TEXT).unwrap();
    let args = ["verify", "--signer-file", "a.pub", "--cleartext", "-"];
    sandbox.run_ok("sq", &args, text.as_bytes());
}

#[test]
fn we_read_messages_and_signatures_from_sequoia() {
    if !have_tools(&["sq"]) {
        return;
    }
    let sandbox = Sandbox::new();
    // This key signs with a subkey, unlike our own ones.
    let args = "key generate --own-key --without-password --userid Test --profile rfc9580 \
                --cipher-suite mldsa65-ed25519 --output a.key --rev-cert a.rev";
    let args: Vec<_> = args.split_whitespace().collect();
    sandbox.run_ok("sq", &args, b"");
    let armored = std::fs::read_to_string(sandbox.path().join("a.key")).unwrap();
    let (theirs, _) = SignedSecretKey::from_string(&armored).unwrap();
    write_keys(&sandbox, "a", &theirs);
    let args = "encrypt --for-file a.pub --signer-file a.key";
    let args: Vec<_> = args.split_whitespace().collect();
    let message = sandbox.run_ok("sq", &args, &data(200_000));
    let (text, checked) = open(&message, Some(&theirs), "", &[&theirs]).unwrap();
    assert_eq!(text, data(200_000));
    assert_eq!(verdicts(&checked), [Verdict::Valid]);

    sandbox.write("password", "sesame");
    let args = [
        "encrypt",
        "--without-signature",
        "--with-password-file",
        "password",
    ];
    let message = sandbox.run_ok("sq", &args, b"hello");
    assert_eq!(open(&message, None, "sesame", &[]).unwrap().0, b"hello");

    // And the other way round: we sign with that subkey.
    let signature = sign(&signer(&theirs), &b"hello"[..]).unwrap();
    assert_eq!(check(&signature, b"hello", &theirs), Verdict::Valid);
    sandbox.write("sig", signature);
    let args = [
        "verify",
        "--signer-file",
        "a.pub",
        "--signature-file",
        "sig",
        "-",
    ];
    sandbox.run_ok("sq", &args, b"hello");
}
