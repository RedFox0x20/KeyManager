use super::*;

const SCRIPT: Script = Script {
    name: "do-it.sh",
    text: "echo 1\necho 2\n",
};

fn line(program: &str, arguments: &[&str]) -> String {
    Command::new(program).args(arguments).logged().line()
}

#[test]
fn values_of_secret_options_are_hidden() {
    for (arguments, expected) in [
        (&["--passphrase", "s3cret"][..], "--passphrase [hidden]"),
        (&["--passphrase=s3cret"], "--passphrase=[hidden]"),
        (&["--Db-Password", "s3cret"], "--Db-Password [hidden]"),
        (&["--passwd", "s3cret"], "--passwd [hidden]"),
        (&["-pass", "s3cret"], "-pass [hidden]"),
        (&["-passin", "pass:s3cret"], "-passin [hidden]"),
        (&["--pin", "s3cret"], "--pin [hidden]"),
        (&["--client-secret", "s3cret"], "--client-secret [hidden]"),
        (&["--auth_token=s3cret"], "--auth_token=[hidden]"),
        (&["-o", "Password=s3cret"], "-o Password=[hidden]"),
        (&["-oPassword=s3cret"], "-oPassword=[hidden]"),
        // The value looks like an option.
        (
            &["--passphrase", "--s3cret", "-v"],
            "--passphrase [hidden] -v",
        ),
        (&["--password=s3cret=s3cret&s3cret"], "--password=[hidden]"),
        // GnuPG also takes the beginning of a name.
        (&["--passph", "s3cret"], "--passph [hidden]"),
        (&["--passph=s3cret"], "--passph=[hidden]"),
        (
            &["--override-session-key", "9:s3cret"],
            "--override-session-key [hidden]",
        ),
        // These become a part of the message.
        (&["--comment", "s3cret"], "--comment [hidden]"),
        (&["--set-notation", "a@b=s3cret"], "--set-notation [hidden]"),
        (&["-N", "a@b=s3cret"], "-N [hidden]"),
    ] {
        assert_eq!(line("gpg", arguments), format!("gpg {expected}"));
    }
}

#[test]
fn passphrases_of_ssh_keygen_are_hidden() {
    let arguments = ["-p", "-P", "s3cret", "-N", "s3cret", "-f", "key"];
    for program in ["ssh-keygen", "/usr/bin/ssh-keygen", r"C:\ssh-keygen.exe"] {
        let shown = line(program, &arguments);
        assert!(
            shown.ends_with(" -p -P [hidden] -N [hidden] -f key"),
            "{shown}"
        );
    }
    assert_eq!(line("ssh-keygen", &["-Ns3cret"]), "ssh-keygen -N[hidden]");
    assert_eq!(line("ssh-keygen", &["-N", ""]), "ssh-keygen -N ''");
    // Something else there.
    assert_eq!(line("ssh", &["-N", "host"]), "ssh -N host");
}

#[test]
fn what_only_sounds_like_a_secret_stays_readable() {
    for arguments in [
        "--passphrase-fd 0 --pinentry-mode loopback",
        "--passphrase-file /a/b",
        "--passphrase-file=/a/b --password-file x",
        "--with-secret --list-keys",
        "--export-secret-keys ABCD",
        "--list-secret-keys ABCD",
        "--no-passphrase id",
        "-o PasswordAuthentication=yes -o PreferredAuthentications=password,publickey",
        "--status-fd=2 -bsau ABCD",
        "-- git@host:folder",
        "ssh://git@host/folder",
        "SHA256:abc",
    ] {
        let words: Vec<_> = arguments.split(' ').collect();
        assert_eq!(line("gpg", &words), format!("gpg {arguments}"));
    }
}

#[test]
fn password_in_an_address_is_hidden() {
    for (address, expected) in [
        ("https://me:s3cret@host/a", "https://me:[hidden]@host/a"),
        ("https://me:s3@cr/et@host", "https://me:[hidden]@host"),
        (
            "--proxy=http://me:s3cret@host",
            "--proxy=http://me:[hidden]@host",
        ),
        ("https://s3cret@host/a", "https://[hidden]@host/a"),
        ("me:s3cret@host", "me:[hidden]@host"),
        (
            "https://host/?a=b&token=s3cret",
            "'https://host/?a=b&token='[hidden]",
        ),
    ] {
        assert_eq!(line("curl", &[address]), format!("curl {expected}"));
    }
}

#[test]
fn a_shell_reads_the_same_arguments() {
    let arguments = [
        "",
        "a b",
        "it's",
        "$HOME `x` \\",
        "two\nlines",
        "~",
        "é",
        "[hidden]",
    ];
    let shown = line("printf", &[&["%s|"], &arguments[..]].concat());
    assert!(shown.contains("'two\nlines'"), "{shown}");
    assert!(shown.ends_with("'[hidden]'"), "{shown}");
    #[cfg(unix)]
    {
        let output = Command::new("sh").args(["-c", &shown]).output().unwrap();
        let expected = arguments.map(|argument| format!("{argument}|")).concat();
        assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
    }
    assert_eq!(line("a=b", &[]), "'a=b'");
}

#[cfg(unix)]
#[test]
fn bytes_that_are_no_text_are_visible() {
    use std::os::unix::ffi::OsStrExt as _;
    let argument = std::ffi::OsStr::from_bytes(b"a\xffb");
    assert_eq!(
        Command::new("x").arg(argument).logged().line(),
        "x 'a\u{fffd}b'"
    );
}

#[test]
fn scripts_appear_by_name() {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", SCRIPT.text, "program"]);
    let shown = command.logged().script(SCRIPT).line();
    assert_eq!(shown, "/bin/sh -c do-it.sh program");
}

#[test]
fn input_is_mentioned_but_not_shown() {
    for (input, expected) in [
        (Input::of(b""), "x"),
        (Input::of(b"s3cret"), "x  # input: data"),
        (Input::script(SCRIPT, b""), "x  # input: do-it.sh"),
        (
            Input::script(SCRIPT, b"s3cret"),
            "x  # input: do-it.sh and data",
        ),
    ] {
        assert_eq!(Command::new("x").logged().input(input).line(), expected);
    }
}

#[test]
fn only_known_variables_are_shown() {
    let mut command = Command::new("x");
    command
        .env("GNUPGHOME", "/a b")
        .env("KEY_PIN", "s3cret")
        .env_remove("SSH_AUTH_SOCK");
    assert_eq!(
        command.logged().line(),
        "GNUPGHOME='/a b' KEY_PIN=[hidden] x"
    );
}

#[test]
fn arguments_that_nobody_knows_are_hidden() {
    let mut command = Command::new("x");
    command.args(["s3cret", "-s3cret", "add", "name"]);
    let shown = command.logged().hide(0..2).line();
    assert_eq!(shown, "x [hidden] [hidden] add name");
}

#[test]
fn text_from_another_program_is_hidden() {
    let mut command = Command::new("gpg");
    command.args(["--sign", "Dear Bob,\ns3cret"]);
    assert_eq!(command.logged().foreign().line(), "gpg --sign [hidden]");
}

#[test]
fn unmarked_command_is_no_discovery() {
    let mut command = Command::new("x");
    assert_eq!(command.logged().purpose, Purpose::Action);
    assert_eq!(command.logged().discovery().purpose, Purpose::Discovery);
}
