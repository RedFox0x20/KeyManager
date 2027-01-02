//! Exchanges files with the Go program `age`, `minisign` and `sha256sum`.
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed step should fail the test")]

use km_files::age::{Algorithm, Audience, Opener, Sealed, encrypt};
use km_files::folder;
use km_files::identities::Identities;
use km_files::minisign::{self, Keys, Signature};
use km_files::progress::Progress;
use km_files::release::{MANIFEST, Manifest, State};
use km_platform::fs::Existing;
use km_testkit::{Sandbox, have_recent_tools, have_tools, sha256sum_escapes_names, skip};
use secrecy::SecretString;
use std::io::Cursor;

/// Sizes around the chunks of 64 KiB.
const SIZES: [usize; 5] = [0, 1, 65_536, 65_537, 300_000];

/// Read by the plugin that lets age take a password without a terminal.
const PASSWORD: &str = "correct horse";

fn changed(file: &[u8], place: usize) -> Vec<u8> {
    let mut file = file.to_vec();
    file[place] ^= 1;
    file
}

/// Runs age on files, since pipes could block with this much data. Returns its
/// output, or nothing when it fails.
fn age(sandbox: &Sandbox, arguments: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    let (input, output) = (
        sandbox.write("age-in", input),
        sandbox.path().join("age-out"),
    );
    let _ = std::fs::remove_file(&output);
    let mut command = sandbox.command("age");
    command
        .env("AGE_PASSPHRASE", PASSWORD)
        .arg("-o")
        .arg(&output)
        .args(arguments)
        .arg(input);
    let done = command.output().unwrap().status.success();
    done.then(|| std::fs::read(output).unwrap())
}

#[test]
fn age_reads_our_files_and_we_read_its_files() {
    if !have_tools(&["age", "age-keygen"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = Identities::new(sandbox.path().join("keys"));
    for (algorithm, option) in [(Algorithm::Hybrid, "-pq"), (Algorithm::X25519, "-pq=false")] {
        // One key from each side.
        let own = format!("own-{}", algorithm.id());
        store.generate(&own, algorithm, None).unwrap();
        let own_file = sandbox.write("own.txt", store.export_private(&own).unwrap().as_bytes());
        let own_file = own_file.to_str().unwrap();
        sandbox.run_ok("age-keygen", &[option, "-o", "theirs.txt"], b"");
        let theirs_text = std::fs::read_to_string(sandbox.path().join("theirs.txt")).unwrap();
        std::fs::remove_file(sandbox.path().join("theirs.txt")).unwrap();
        let theirs = format!("theirs-{}", algorithm.id());
        let entry = store.import(&theirs, &theirs_text, None).unwrap();
        assert_eq!(entry.algorithm(), algorithm);
        let theirs_file = sandbox.write("theirs-key.txt", &theirs_text);
        let theirs_file = theirs_file.to_str().unwrap();
        // The program derives the same public key as we do.
        let public = sandbox.run_ok("age-keygen", &["-y", own_file], b"");
        let recipients = [&own, &theirs].map(|name| store.get(name).unwrap().recipient);
        assert_eq!(
            String::from_utf8(public).unwrap().trim(),
            recipients[0].to_string()
        );

        for size in SIZES {
            let data: Vec<u8> = (0..251).cycle().take(size).collect();
            let armor = size % 2 == 0;
            let audience = Audience::Recipients(recipients.to_vec());
            let mut file = Vec::new();
            encrypt(&audience, armor, &data[..], &mut file).unwrap();
            for key in [own_file, theirs_file] {
                let opened = age(&sandbox, &["-d", "-i", key], &file).unwrap();
                assert!(opened == data, "{algorithm:?} {size}");
                for place in [30, file.len() / 2, file.len() - 5] {
                    let output = age(&sandbox, &["-d", "-i", key], &changed(&file, place));
                    assert!(output.is_none(), "{algorithm:?} {size} {place}");
                }
            }

            let recipients = recipients.each_ref().map(ToString::to_string);
            let mut arguments = vec!["-r", &recipients[0], "-r", &recipients[1]];
            if armor {
                arguments.push("-a");
            }
            let file = age(&sandbox, &arguments, &data).unwrap();
            for name in [&own, &theirs] {
                let opener = Opener::Identity(store.load(name, None).unwrap());
                let open = |file: &[u8]| {
                    let mut output = Vec::new();
                    Sealed::read(file)?.open(&opener, &mut output)?;
                    Ok::<_, km_files::Error>(output)
                };
                assert!(open(&file).unwrap() == data, "{algorithm:?} {size}");
                for place in [30, file.len() / 2, file.len() - 5] {
                    assert!(open(&changed(&file, place)).is_err(), "{size} {place}");
                }
            }
        }
    }
}

#[test]
fn password_works_in_both_directions() {
    if !have_tools(&["age", "age-plugin-batchpass"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let decrypt = ["-d", "-j", "batchpass"];
    let seal = |password: &str| {
        let mut file = Vec::new();
        let audience = Audience::Password(SecretString::from(password));
        encrypt(&audience, true, &b"hello"[..], &mut file).unwrap();
        file
    };
    assert_eq!(age(&sandbox, &decrypt, &seal(PASSWORD)).unwrap(), b"hello");
    assert!(age(&sandbox, &decrypt, &seal("another")).is_none());

    let file = age(&sandbox, &["-e", "-j", "batchpass"], b"hello").unwrap();
    let open = |password: &str| {
        let sealed = Sealed::read(&file[..]).unwrap();
        assert!(sealed.needs_password());
        let mut output = Vec::new();
        sealed.open(&Opener::Password(SecretString::from(password)), &mut output)?;
        Ok::<_, km_files::Error>(output)
    };
    assert_eq!(open(PASSWORD).unwrap(), b"hello");
    assert!(open("another").unwrap_err().is_passphrase());

    // A key file that the program protected, and one of ours.
    let store = Identities::new(sandbox.path().join("keys"));
    let key = sandbox.run_ok("age-keygen", &["-pq"], b"");
    let protected = age(&sandbox, &["-e", "-a", "-j", "batchpass"], &key).unwrap();
    let protected = String::from_utf8(protected).unwrap();
    let password = SecretString::from(PASSWORD);
    store.import("theirs", &protected, Some(&password)).unwrap();
    store.load("theirs", Some(&password)).unwrap();
    let ours = age(
        &sandbox,
        &decrypt,
        store.export_private("theirs").unwrap().as_bytes(),
    );
    assert!(
        String::from_utf8(ours.unwrap())
            .unwrap()
            .contains("AGE-SECRET-KEY-PQ-1")
    );
}

#[test]
fn age_unpacks_a_folder_with_tar() {
    if !have_tools(&["age", "tar"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let source = sandbox.path().join("photos");
    std::fs::create_dir_all(source.join("sub")).unwrap();
    std::fs::write(source.join("sub/a"), "hello").unwrap();
    let store = Identities::new(sandbox.path().join("keys"));
    let recipient = store
        .generate("me", Algorithm::Hybrid, None)
        .unwrap()
        .recipient;
    let key = sandbox.write("key.txt", store.export_private("me").unwrap().as_bytes());
    let mut file = Vec::new();
    let audience = Audience::Recipients(vec![recipient.clone()]);
    folder::encrypt(&source, &audience, false, &mut file, &Progress::default()).unwrap();
    let archive = sandbox.run_ok("age", &["-d", "-i", key.to_str().unwrap()], &file);
    std::fs::create_dir(sandbox.path().join("a")).unwrap();
    sandbox.run_ok("tar", &["-x", "-C", "a"], &archive);
    assert_eq!(
        std::fs::read(sandbox.path().join("a/photos/sub/a")).unwrap(),
        b"hello"
    );

    let archive = sandbox.run_ok("tar", &["-c", "photos"], b"");
    let file = sandbox.run_ok("age", &["-r", &recipient.to_string()], &archive);
    let target = sandbox.path().join("b");
    std::fs::create_dir(&target).unwrap();
    let opener = Opener::Identity(store.load("me", None).unwrap());
    let sealed = Sealed::read(&file[..]).unwrap();
    folder::decrypt(sealed, &opener, &target, Existing::Keep).unwrap();
    assert_eq!(
        std::fs::read(target.join("photos/sub/a")).unwrap(),
        b"hello"
    );
}

#[test]
fn minisign_accepts_our_signatures_and_we_accept_its_ones() {
    if !have_recent_tools(&["minisign"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let keys = Keys::new(sandbox.path().join("keys"));
    sandbox.write("data", "hello");
    let ours = keys
        .generate("ours", minisign::Algorithm::Ed25519, None)
        .unwrap();
    sandbox.run_ok(
        "minisign",
        &["-G", "-E", "-W", "-p", "theirs.pub", "-s", "theirs.key"],
        b"",
    );
    let text = std::fs::read_to_string(sandbox.path().join("theirs.key")).unwrap();
    let theirs = keys.import("theirs", &text, None).unwrap();
    let public = std::fs::read_to_string(sandbox.path().join("theirs.pub")).unwrap();
    assert_eq!(public.lines().last().unwrap(), theirs.key.line());
    sandbox.write("ours.key", keys.export_private("ours").unwrap().as_bytes());

    for (name, entry) in [("ours", &ours), ("theirs", &theirs)] {
        let key = keys.load(name, None).unwrap();
        let text = key.sign(&b"hello"[..], Some("data"), None).unwrap();
        sandbox.write("data.minisig", &text);
        let line = entry.key.line();
        let verify = ["-V", "-m", "data", "-P", &line];
        let output = sandbox.run_ok("minisign", &verify, b"");
        assert!(String::from_utf8_lossy(&output).contains("file:data"));
        sandbox.write("data.minisig", text.replace("file:data", "file:date"));
        assert!(!sandbox.run("minisign", &verify, b"").status.success());

        let file = format!("{name}.key");
        let sign = ["-S", "-W", "-s", &file, "-m", "data", "-t", "a comment"];
        std::fs::remove_file(sandbox.path().join("data.minisig")).unwrap();
        for legacy in [false, true] {
            let mut sign = sign.to_vec();
            if legacy {
                sign.push("-l");
            }
            sandbox.run_ok("minisign", &sign, b"");
            let text = std::fs::read_to_string(sandbox.path().join("data.minisig")).unwrap();
            let signature = Signature::parse(&text).unwrap();
            assert_eq!(signature.trusted_comment(), "a comment");
            assert!(signature.verify(&entry.key, Cursor::new(b"hello")).unwrap());
            assert!(!signature.verify(&entry.key, Cursor::new(b"hellO")).unwrap());
        }
    }
}

#[test]
fn minisign_opens_our_protected_key() {
    if !have_tools(&["minisign"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let keys = Keys::new(sandbox.path().join("keys"));
    let passphrase = SecretString::from("secret");
    let entry = keys
        .generate("me", minisign::Algorithm::Ed25519, Some(&passphrase))
        .unwrap();
    sandbox.write("me.key", keys.export_private("me").unwrap().as_bytes());
    sandbox.write("data", "hello");
    // Without a terminal, minisign reads the password from standard input.
    let sign = ["-S", "-s", "me.key", "-m", "data"];
    assert!(!sandbox.run("minisign", &sign, b"wrong\n").status.success());
    sandbox.run_ok("minisign", &sign, b"secret\n");
    let line = entry.key.line();
    sandbox.run_ok("minisign", &["-V", "-m", "data", "-P", &line], b"");
}

#[test]
fn others_open_our_keys_after_their_passphrase_was_changed() {
    let (old, new) = (SecretString::from("old"), SecretString::from(PASSWORD));
    if have_tools(&["minisign"]) {
        let sandbox = Sandbox::new();
        let keys = Keys::new(sandbox.path().join("keys"));
        let entry = keys
            .generate("me", minisign::Algorithm::Ed25519, Some(&old))
            .unwrap();
        let line = entry.key.line();
        sandbox.write("data", "hello");
        let sign = |options: &[&str], input: &str| {
            sandbox.write("me.key", keys.export_private("me").unwrap().as_bytes());
            let _ = std::fs::remove_file(sandbox.path().join("data.minisig"));
            let arguments = [&["-S", "-s", "me.key", "-m", "data"], options].concat();
            let signed = sandbox.run("minisign", &arguments, input.as_bytes());
            let verify = ["-V", "-m", "data", "-P", &line];
            signed.status.success() && sandbox.run("minisign", &verify, b"").status.success()
        };
        keys.change_passphrase("me", Some(&old), Some(&new))
            .unwrap();
        assert!(sign(&[], "correct horse\n"));
        assert!(!sign(&[], "old\n"));
        keys.change_passphrase("me", Some(&new), None).unwrap();
        assert!(sign(&[], ""));
    }
    if have_tools(&["age", "age-plugin-batchpass"]) {
        let sandbox = Sandbox::new();
        let store = Identities::new(sandbox.path().join("keys"));
        store
            .generate("me", Algorithm::default(), Some(&old))
            .unwrap();
        let options = ["-d", "-j", "batchpass"];
        let protected = |name| store.export_private(name).unwrap();
        assert!(age(&sandbox, &options, protected("me").as_bytes()).is_none());
        store
            .change_passphrase("me", Some(&old), Some(&new))
            .unwrap();
        let opened = age(&sandbox, &options, protected("me").as_bytes()).unwrap();
        let identity = store.load("me", Some(&new)).unwrap();
        let line = format!("# public key: {}", identity.recipient());
        assert!(String::from_utf8(opened).unwrap().contains(&line));
    }
}

/// Both kinds of keys and signatures travel in both directions.
#[test]
fn minisign_understands_both_kinds_of_keys() {
    if !have_recent_tools(&["minisign"]) {
        return;
    }
    for algorithm in minisign::Algorithm::ALL {
        let sandbox = Sandbox::new();
        let keys = Keys::new(sandbox.path().join("keys"));
        let passphrase = SecretString::from("secret");
        let ours = keys
            .generate("ours", *algorithm, Some(&passphrase))
            .unwrap();
        sandbox.write("ours.key", keys.export_private("ours").unwrap().as_bytes());
        sandbox.write("data", "hello");
        let mut generate = vec!["-G", "-p", "theirs.pub", "-s", "theirs.key"];
        if *algorithm == minisign::Algorithm::Ed25519 {
            generate.push("-E");
        }
        sandbox.run_ok("minisign", &generate, b"secret\nsecret\n");
        let text = std::fs::read_to_string(sandbox.path().join("theirs.key")).unwrap();
        assert!(minisign::is_protected(&text));
        let theirs = keys.import("theirs", &text, Some(&passphrase)).unwrap();
        assert_eq!(theirs.key.algorithm(), *algorithm);
        let public = std::fs::read_to_string(sandbox.path().join("theirs.pub")).unwrap();
        assert_eq!(public.lines().last().unwrap(), theirs.key.line());

        let file = format!("data.{}", algorithm.extension());
        for (name, entry) in [("ours", &ours), ("theirs", &theirs)] {
            // Ours for them.
            let key = keys.load(name, Some(&passphrase)).unwrap();
            let text = key.sign(&b"hello"[..], Some("data"), None).unwrap();
            let line = entry.key.line();
            let verify = ["-V", "-m", "data", "-P", &line];
            sandbox.write(&file, &text);
            let output = sandbox.run_ok("minisign", &verify, b"");
            assert!(String::from_utf8_lossy(&output).contains("file:data"));
            sandbox.write(&file, text.replace("file:data", "file:date"));
            assert!(!sandbox.run("minisign", &verify, b"").status.success());
            sandbox.write(&file, &text);
            sandbox.write("data", "hellO");
            assert!(!sandbox.run("minisign", &verify, b"").status.success());
            sandbox.write("data", "hello");
            std::fs::remove_file(sandbox.path().join(&file)).unwrap();

            // Theirs for us.
            let secret = format!("{name}.key");
            let sign = ["-S", "-s", &secret, "-m", "data", "-t", "a comment"];
            sandbox.run_ok("minisign", &sign, b"secret\n");
            // Also shows that both sides choose the same extension.
            let text = std::fs::read_to_string(sandbox.path().join(&file)).unwrap();
            let signature = Signature::parse(&text).unwrap();
            assert_eq!(signature.trusted_comment(), "a comment");
            assert!(signature.verify(&entry.key, Cursor::new(b"hello")).unwrap());
            assert!(!signature.verify(&entry.key, Cursor::new(b"hellO")).unwrap());
            std::fs::remove_file(sandbox.path().join(&file)).unwrap();
        }
    }
}

#[test]
fn sha256sum_agrees_with_our_list() {
    if !have_tools(&["sha256sum"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let base = sandbox.path().join("release");
    std::fs::create_dir_all(base.join("sub")).unwrap();
    std::fs::write(base.join("app"), "app").unwrap();
    std::fs::write(base.join("sub/with space"), "x").unwrap();
    let mut names = vec!["app", "sub/with space"];
    if cfg!(unix) && sha256sum_escapes_names() {
        names.push("odd\\name\n");
        std::fs::write(base.join("odd\\name\n"), "y").unwrap();
    } else {
        skip("sha256sum cannot check names with special characters");
    }
    let progress = Progress::default();
    let list = Manifest::create(&base, std::slice::from_ref(&base), MANIFEST, &progress).unwrap();
    std::fs::write(base.join(MANIFEST), list.to_string()).unwrap();
    let run = |arguments: &[&str]| {
        let mut command = sandbox.command("sha256sum");
        command.current_dir(&base).args(arguments);
        command.output().unwrap()
    };
    let output = run(&["--strict", "-c", MANIFEST]);
    assert!(output.status.success(), "{output:?}");
    let theirs = run(&names).stdout;
    let theirs = Manifest::parse(std::str::from_utf8(&theirs).unwrap()).unwrap();
    assert_eq!(theirs, list);
    std::fs::write(base.join("app"), "changed").unwrap();
    assert!(!run(&["-c", MANIFEST]).status.success());
    let checked = list.check(&base, MANIFEST, &progress).unwrap();
    let changed = checked.iter().filter(|file| file.state == State::Changed);
    assert_eq!(changed.count(), 1);
}

/// Git writes the commit into a header about the whole archive.
#[test]
fn archive_of_git_is_unpacked() {
    if !have_tools(&["git"]) {
        return;
    }
    let sandbox = Sandbox::new();
    sandbox.write("readme", "hello");
    let long = format!("{}.txt", "n".repeat(120));
    sandbox.write(&long, "long");
    let git = |arguments: &[&str]| {
        let mut all = vec!["-c", "user.name=Me", "-c", "user.email=me@example.org"];
        all.extend(["-c", "commit.gpgsign=false"]);
        all.extend(arguments);
        sandbox.run_ok("git", &all, b"")
    };
    git(&["init", "--quiet"]);
    git(&["add", "readme", &long]);
    git(&["commit", "--quiet", "-m", "first"]);
    let archive = git(&["archive", "--format=tar", "--prefix=project/", "HEAD"]);
    let marker = b"pax_global_header";
    assert!(archive.starts_with(marker), "git writes no such header");
    let target = tempfile::tempdir().unwrap();
    let created = folder::unpack(&archive[..], target.path(), Existing::Keep).unwrap();
    assert_eq!(created, [target.path().join("project")]);
    let read = |name: &str| std::fs::read(created[0].join(name)).unwrap();
    assert_eq!(read("readme"), b"hello");
    assert_eq!(read(&long), b"long");
}
