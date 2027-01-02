//! Checks keys, replaces an old one on a throwaway server, and keeps a log.
#![cfg(unix)]
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
use km_testkit::{find_tool, have_recent_tools, have_tools, isolated};
use std::fmt::Write as _;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Output};
use std::time::{Duration, Instant};

struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        let home = Self(tempfile::tempdir().unwrap());
        // Otherwise the kind of new keys depends on the OpenSSH of this computer.
        let settings = "[defaults]\nssh = \"mldsa44-ed25519\"\n";
        home.write("config/settings.toml", settings);
        home
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        let file = self.file(name);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.file(name)).unwrap()
    }

    fn run(&self, arguments: &str) -> Output {
        let words: Vec<_> = arguments.split_whitespace().collect();
        self.run_words(&words)
    }

    fn run_words(&self, arguments: &[&str]) -> Output {
        Command::from_std(isolated(env!("CARGO_BIN_EXE_keymanager"), self.0.path()))
            .args(arguments)
            .output()
            .unwrap()
    }

    fn ok(&self, arguments: &str) -> String {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// The exit code and the messages.
    fn fail(&self, arguments: &str) -> (i32, String) {
        let output = self.run(arguments);
        assert!(!output.status.success(), "{arguments}: {output:?}");
        let messages = String::from_utf8(output.stderr).unwrap();
        (output.status.code().unwrap(), messages)
    }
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

/// Starts a server on the loopback interface, whose sessions use a home
/// directory of their own. The first value of a setting counts, so that `settings`
/// can replace the usual ones. `DIR` in them stands for the test directory.
fn serve(home: &Home, settings: &str) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let dir = home.0.path().display();
    let settings = settings.replace("DIR", &dir.to_string());
    home.write(
        "sshd_config",
        &format!(
            "{settings}\nPort {port}\nListenAddress 127.0.0.1\nPidFile none\nStrictModes no\nUsePAM no\n\
             PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitUserRC no\n\
             PerSourcePenalties no\nHostKey {dir}/host/ssh/host\n\
             AuthorizedKeysFile {dir}/remote/.ssh/authorized_keys\n\
             ExposeAuthInfo yes\nForceCommand sh {dir}/session\n"
        ),
    );
    // Sessions run as the developer's own account, so nothing may run in the
    // real home, or depend on the settings of the real server. A command in the list of keys is only noted.
    // The server gives them a search path of its own, where an older ssh-keygen
    // may come first.
    let keygen = find_tool("ssh-keygen").unwrap();
    let tools = keygen.parent().unwrap().display();
    home.write(
        "session",
        &format!(
            "export HOME={dir}/remote PATH=\"{tools}:$PATH\"\nread -r _ _ key < \"$SSH_USER_AUTH\"\n\
             case $(grep -F -- \"$key\" \"$HOME/.ssh/authorized_keys\") in\n\
             *command=*) touch \"$HOME/ran\";;\n\
             *) exec sh -c \"$(printf %s \"$SSH_ORIGINAL_COMMAND\" | \
             sed \"s,2>/dev/null,& | sed s:/etc/:{dir}/remote/etc/:g,\")\";;\nesac\n"
        ),
    );
    let program = find_tool("sshd").unwrap().canonicalize().unwrap();
    let process = std::process::Command::new(program)
        .args(["-D", "-e", "-f"])
        .arg(home.file("sshd_config"))
        .stderr(std::fs::File::create(home.file("log")).unwrap())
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

/// A home with the key `id`, and a server that accepts it with the given
/// options. The key `admin` is accepted without any, but only used when the
/// configuration names it.
fn world(options: &str, keys: &[&str]) -> (Home, Server) {
    world_with("", options, keys)
}

/// The same with more settings for the server.
fn world_with(settings: &str, options: &str, keys: &[&str]) -> (Home, Server) {
    let home = Home::new();
    home.ok("ssh generate id --algorithm ed25519 --no-passphrase");
    home.ok("ssh generate admin --algorithm ed25519 --no-passphrase");
    // The host key lives in a home of its own.
    let host_key = Command::from_std(isolated(
        env!("CARGO_BIN_EXE_keymanager"),
        &home.file("host"),
    ))
    .current_dir(home.0.path())
    .args(["ssh", "generate", "host", "--no-passphrase"])
    .output()
    .unwrap();
    assert!(host_key.status.success(), "{host_key:?}");
    let list = format!(
        "{}{options}{}",
        home.ok("ssh export admin"),
        home.ok("ssh export id")
    );
    home.write("remote/.ssh/authorized_keys", &list);
    let server = serve(&home, settings);
    let dir = home.0.path().display();
    let host_key = home.read("host/ssh/host.pub");
    home.write("known", &format!("test {host_key}"));
    let mut files = String::new();
    for key in keys {
        writeln!(files, "  IdentityFile {dir}/ssh/{key}").unwrap();
    }
    home.write(
        "ssh/config",
        &format!(
            "Host test\n  HostName 127.0.0.1\n  HostKeyAlias test\n  Port {}\n{files}  \
             IdentitiesOnly yes\n  IdentityAgent none\n  UserKnownHostsFile {dir}/known\n  \
             GlobalKnownHostsFile /dev/null\n",
            server.port
        ),
    );
    home.write("pass", "correct horse\n");
    (home, server)
}

const TOOLS: [&str; 5] = ["ssh", "sshd", "ssh-agent", "ssh-add", "ssh-keygen"];
const LIST: &str = "remote/.ssh/authorized_keys";

#[test]
fn restrictions_of_the_old_key_are_carried_over() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let options = r#"restrict,from="127.0.0.1,!192.0.2.1",environment="A=\"b, c\\n\"" "#;
    let (home, _server) = world(options, &["id"]);
    let before = home.read(LIST);
    let admin = before.lines().next().unwrap();
    home.ok("keys rotate id --to next --no-passphrase --yes");
    let new = home.ok("ssh export next");
    assert_eq!(home.read(LIST), format!("{before}{options}{new}"));
    home.ok("keys rotate id --yes --finish");
    assert_eq!(home.read(LIST), format!("{admin}\n{options}{new}"));
}

const FINISH: &str = "keys rotate id --to next --no-passphrase --yes --finish";
/// A second list, which only settings that we can read lead to.
const TWO_LISTS: &str = "AuthorizedKeysFile DIR/remote/.ssh/authorized_keys DIR/remote/etc/keys";

/// Checks that the old key was not given up, and returns the messages.
fn old_key_stays(home: &Home) -> String {
    let (code, messages) = home.fail(FINISH);
    assert_eq!(code, 1, "{messages}");
    assert!(home.file("ssh/id").exists(), "{messages}");
    // The usual list was changed, so only this server is left to do.
    let old = home.ok("ssh export id");
    assert!(!home.read(LIST).contains(&old), "{messages}");
    let state = home.ok("keys rotations");
    assert!(state.contains("works with the new key"), "{state}");
    messages
}

#[test]
fn old_key_in_a_second_list_is_not_gone() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    // From another address the key would work, which asking the server cannot tell.
    for options in ["", "from=\"192.0.2.1\"\t"] {
        let (home, _server) = world_with(TWO_LISTS, "", &["id"]);
        let dir = home.0.path().display().to_string();
        let settings = TWO_LISTS.replace("DIR", &dir);
        home.write("remote/etc/ssh/sshd_config", &settings);
        let line = format!("{options}{}", home.ok("ssh export id"));
        home.write("remote/etc/keys", &line);
        let messages = old_key_stays(&home);
        let expected = format!("still in {dir}/remote/etc/keys on the server");
        assert!(messages.contains(&expected), "{messages}");

        // Continues once the user has removed it.
        home.write("remote/etc/keys", "");
        home.ok("keys rotate id --yes --finish");
        assert!(home.file("ssh/retired/id").exists());
    }
}

#[test]
fn old_key_that_the_server_still_accepts_is_not_gone() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    // Nothing on the server tells about the second list.
    let (home, _server) = world_with(TWO_LISTS, "", &["id"]);
    home.write("remote/etc/keys", &home.ok("ssh export id"));
    let messages = old_key_stays(&home);
    assert!(messages.contains("still accepts the old key"), "{messages}");
    // A passphrase that nobody told us does not matter for the question.
    let args = ["-q", "-p", "-P", "", "-N", "secret", "-f"];
    let mut keygen = isolated("ssh-keygen", home.0.path());
    let changed = keygen.args(args).arg(home.file("ssh/id")).status();
    assert!(changed.unwrap().success());
    let messages = old_key_stays(&home);
    assert!(messages.contains("still accepts the old key"), "{messages}");
}

#[test]
fn old_key_with_a_certificate_is_not_gone() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let (home, _server) = world_with("TrustedUserCAKeys DIR/ssh/admin.pub", "", &["id"]);
    let output = std::process::Command::new("id").arg("-un").output();
    let me = String::from_utf8(output.unwrap().stdout).unwrap();
    let args = format!("-q -s ssh/admin -I me -V +1h -n {} ssh/id.pub", me.trim());
    let mut keygen = isolated("ssh-keygen", home.0.path());
    let signed = keygen.args(args.split(' ')).status();
    assert!(signed.unwrap().success());
    let messages = old_key_stays(&home);
    assert!(messages.contains("still accepts the old key"), "{messages}");
    std::fs::remove_file(home.file("ssh/id-cert.pub")).unwrap();
    home.ok("keys rotate id --yes --finish");
}

#[test]
fn list_that_cannot_be_read_leaves_the_old_key_uncertain() {
    use std::os::unix::fs::PermissionsExt as _;
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let (home, _server) = world_with(TWO_LISTS, "", &["id"]);
    let dir = home.0.path().display().to_string();
    home.write(
        "remote/etc/ssh/sshd_config",
        &TWO_LISTS.replace("DIR", &dir),
    );
    home.write("remote/etc/keys", "");
    let closed = std::fs::Permissions::from_mode(0o000);
    std::fs::set_permissions(home.file("remote/etc/keys"), closed).unwrap();
    if std::fs::read(home.file("remote/etc/keys")).is_ok() {
        // An administrator can read everything.
        return;
    }
    let messages = old_key_stays(&home);
    assert!(messages.contains("not certain"), "{messages}");
    assert!(messages.contains("--skip test"), "{messages}");
}

#[test]
fn restriction_that_shuts_us_out_keeps_the_old_key() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    // The configured administrator can log in, but neither of the others.
    let (home, _server) = world("from=\"192.0.2.1\" ", &["admin", "id"]);
    let rotate = "keys rotate id --to next --no-passphrase --yes --finish";
    let (code, messages) = home.fail(rotate);
    assert_eq!(code, 1);
    assert!(messages.contains("does not accept"), "{messages}");
    assert_eq!(home.read(LIST).matches("from=\"192.0.2.1\" ").count(), 2);
    assert!(home.file("ssh/id").exists());
}

#[test]
fn key_for_one_command_is_replaced_through_another_login() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let options = "command=\"backup --all\",no-pty ";
    let (home, _server) = world(options, &["admin", "id"]);
    let admin = home.ok("ssh export admin");
    home.ok("keys rotate id --to next --no-passphrase --yes --finish");
    let new = home.ok("ssh export next");
    assert_eq!(home.read(LIST), format!("{admin}{options}{new}"));
    // Testing the new key must not start a backup.
    assert!(!home.file("remote/ran").exists());
    assert!(home.file("ssh/retired/id").exists());
}

#[test]
fn unreadable_restrictions_stop_the_work_on_a_host() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let rotate = "keys rotate id --to next --no-passphrase --yes --finish";
    // Its only login runs the forced command, which ends without an error.
    let (home, _server) = world("command=\"backup\" ", &["id"]);
    let before = home.read(LIST);
    let (code, messages) = home.fail(rotate);
    assert_eq!(code, 1);
    assert!(messages.contains("only one command"), "{messages}");
    let new = home.ok("ssh export next");
    assert!(messages.contains(new.trim()), "{messages}");
    assert_eq!(home.read(LIST), before);
    assert!(home.file("ssh/id").exists());
    // Not even once.
    assert!(!home.file("remote/ran").exists());

    // Added by hand, but without the restriction.
    let (home, _server) = world("no-pty ", &["id"]);
    home.ok("ssh generate next --no-passphrase");
    let before = home.read(LIST) + &home.ok("ssh export next");
    home.write(LIST, &before);
    let (_, messages) = home.fail(rotate.replace(" --no-passphrase", "").as_str());
    assert!(messages.contains("restrictions differ"), "{messages}");
    assert_eq!(home.read(LIST), before);
    assert!(home.file("ssh/id").exists());
}

#[test]
fn several_lines_of_the_old_key_are_shown_as_lines() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let (home, _server) = world("no-pty ", &["id"]);
    home.ok("ssh generate next --no-passphrase");
    let new = home.ok("ssh export next");
    let more = format!("no-user-rc {}{new}", home.ok("ssh export id"));
    home.write(LIST, &(home.read(LIST) + &more));
    let messages = home.fail("keys rotate id --to next --yes").1;
    let expected = format!("\nno-pty {new}no-user-rc {}\n", new.trim_end());
    assert!(messages.contains(&expected), "{messages}");
}

#[test]
fn key_without_known_hosts_is_retired_only_on_request() {
    if !have_tools(&["ssh"]) {
        return;
    }
    let home = Home::new();
    home.ok("ssh generate id --algorithm ed25519 --no-passphrase");
    let dir = home.0.path().display().to_string();
    home.write(
        "ssh/config",
        &format!("Host *\n  IdentityFile {dir}/ssh/id\n"),
    );
    let rotate = "keys rotate id --to next --no-passphrase --yes --finish";
    let (code, messages) = home.fail(rotate);
    assert_eq!(code, 1);
    assert!(messages.contains("--no-hosts"), "{messages}");
    assert!(home.file("ssh/id").exists());
    assert!(home.ok("keys rotations").contains("id -> next"));
    assert_eq!(home.fail("keys rotate id --no-hosts --host web --yes").0, 2);

    // Other hosts may need it, which is a question of its own.
    let (_, messages) = home.fail("keys rotate id --no-hosts --yes --finish");
    assert!(messages.contains("`Host *`"), "{messages}");
    assert!(messages.contains("--accept-unresolved"), "{messages}");
    assert!(home.read("ssh/config").contains("/ssh/id\n"));
    assert!(home.file("ssh/id").exists());

    home.ok("keys rotate id --no-hosts --accept-unresolved --yes --finish");
    assert!(home.file("ssh/retired/id").exists());
    assert!(home.read("ssh/config").contains("/ssh/next\n"));

    home.write(
        "ssh/config",
        &format!("Host web\n  IdentityFile {dir}/ssh/next\n"),
    );
    let (_, messages) =
        home.fail("keys rotate next --to third --no-passphrase --no-hosts --yes --finish");
    assert!(messages.contains("web"), "{messages}");
    assert!(home.file("ssh/next").exists());
}

#[test]
fn commands_never_run_with_a_key_for_one_command() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let (home, _server) = world("command=\"backup\" ", &["id"]);
    home.ok("ssh generate next --no-passphrase");
    let before = home.read(LIST);
    home.ok("ssh host test test --yes");
    let (code, messages) = home.fail("ssh host deploy-key test --key next --yes");
    assert_eq!(code, 1);
    assert!(messages.contains("only one command"), "{messages}");
    assert_eq!(home.read(LIST), before);
    assert!(!home.file("remote/ran").exists());
}

#[test]
fn hosts_in_included_files_keep_their_key() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    let dir = home.0.path().display().to_string();
    // Nothing listens there.
    home.write(
        "ssh/conf.d/hidden.conf",
        &format!("Host hidden\n  HostName 127.0.0.1\n  Port 1\n  IdentityFile {dir}/ssh/id\n"),
    );
    let config = home.read("ssh/config");
    home.write(
        "ssh/config",
        &format!("Include {dir}/ssh/conf.d/*\n{config}"),
    );
    assert!(home.ok("ssh host list").contains("hidden"));
    let (code, messages) = home.fail("keys rotate id --to next --no-passphrase --yes --finish");
    assert_eq!(code, 1);
    assert!(messages.contains("hidden: "), "{messages}");
    assert!(home.file("ssh/id").exists());
    assert!(home.read("ssh/conf.d/hidden.conf").contains("/ssh/id\n"));

    // Without that host, everything is replaced, also in the included file.
    home.ok("keys rotate id --skip hidden --yes --finish");
    assert!(home.file("ssh/retired/id").exists());
    assert!(home.read("ssh/conf.d/hidden.conf").contains("/ssh/next\n"));
}

#[test]
fn unresolved_parts_of_the_configuration_keep_the_key() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    for (part, name) in [
        ("Host *.corp\n  IdentityFile KEY\n", "`Host *.corp`"),
        (
            "Match user deploy\n  IdentityFile KEY\n",
            "`Match user deploy`",
        ),
        ("Host x\n  Include DIR/%h.conf\n", "`Include"),
    ] {
        let (home, _server) = world("", &["id"]);
        let dir = home.0.path().display().to_string();
        let part = part.replace("KEY", &format!("{dir}/ssh/id"));
        let config = home.read("ssh/config") + &part.replace("DIR", &dir);
        home.write("ssh/config", &config);
        let (code, messages) = home.fail("keys rotate id --to next --no-passphrase --yes --finish");
        assert_eq!(code, 1);
        assert!(messages.contains(name), "{messages}");
        assert!(home.file("ssh/id").exists());
        // Hosts that only accept the old key can still be reached.
        assert!(
            home.read("ssh/config")
                .ends_with(&config[config.len() - part.len()..])
        );

        home.ok("keys rotate id --accept-unresolved --yes --finish");
        assert!(home.file("ssh/retired/id").exists());
    }
}

#[test]
fn hosts_that_openssh_cannot_check_keep_the_key() {
    if !have_tools(&["ssh"]) {
        return;
    }
    let home = Home::new();
    home.ok("ssh generate id --algorithm ed25519 --no-passphrase");
    let host = "Host web\n  User me\n";
    home.write("ssh/config", &format!("FutureOption yes\n{host}"));
    let (code, messages) =
        home.fail("keys rotate id --to next --no-passphrase --no-hosts --yes --finish");
    assert_eq!(code, 1);
    assert!(messages.contains("`web`"), "{messages}");
    assert!(
        messages.contains("Bad configuration option: futureoption"),
        "{messages}"
    );
    assert!(home.file("ssh/id").exists());

    // The same without OpenSSH.
    let output = Command::from_std(isolated(env!("CARGO_BIN_EXE_keymanager"), home.0.path()))
        .env("PATH", home.0.path())
        .args(["keys", "rotate", "id", "--no-hosts", "--yes", "--finish"])
        .output()
        .unwrap();
    let messages = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{messages}");
    assert!(messages.contains("`web`"), "{messages}");
    assert!(messages.contains("cannot run ssh"), "{messages}");
    assert!(home.file("ssh/id").exists());

    home.write("ssh/config", host);
    home.ok("keys rotate id --no-hosts --yes --finish");
    assert!(home.file("ssh/retired/id").exists());
}

#[test]
fn a_key_is_replaced_in_two_steps() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    let dir = home.0.path().display();
    let old = home.read(LIST);

    // Nothing is done on a server without an agreement.
    let rotate = format!("keys rotate id --passphrase-file {dir}/pass");
    let (_, messages) = home.fail(&rotate);
    assert!(messages.contains("--yes"), "{messages}");
    assert_eq!(home.read("remote/.ssh/authorized_keys"), old);
    let listed = home.ok("keys rotations");
    assert!(
        listed.contains("test") && listed.contains("waits"),
        "{listed}"
    );

    home.ok(&format!("{rotate} --yes"));
    let installed = home.read("remote/.ssh/authorized_keys");
    assert_eq!(installed.lines().count(), 3, "{installed}");
    let config = home.read("ssh/config");
    assert!(!config.contains("/ssh/id\n"), "{config}");
    assert!(home.file("ssh/id").exists());
    let state = home.ok("--json keys rotations");
    assert!(state.contains("verified"), "{state}");

    let done = home.ok(&format!("--json {rotate} --yes --finish"));
    assert!(done.contains("retired"), "{done}");
    let left = home.read("remote/.ssh/authorized_keys");
    let new = left.lines().nth(1).unwrap();
    assert!(new.starts_with("ssh-mldsa44-ed25519 "), "{left}");
    assert_eq!(left.lines().count(), 2);
    assert!(!home.file("ssh/id").exists());
    assert!(home.file("ssh/retired/id").exists());
    assert_eq!(home.ok("keys rotations"), "");

    let log = home.ok("log show");
    for action in [
        "Installed an SSH key",
        "Removed an SSH key",
        "Retired an SSH key",
    ] {
        assert!(log.contains(action), "{log}");
    }
}

#[test]
fn key_that_git_signs_with_is_not_retired_silently() {
    if !have_tools(&["git", "ssh"]) {
        return;
    }
    let home = Home::new();
    home.ok("ssh generate id --algorithm ed25519 --no-passphrase");
    let dir = home.0.path().display().to_string();
    let literal = home.ok("ssh export id");
    let rotate = "keys rotate id --to next --no-passphrase --no-hosts --yes";
    home.ok(rotate);
    let retire = |format: &str, key: &str| {
        let config = format!("[gpg]\nformat = {format}\n[user]\nsigningKey = \"{key}\"\n");
        home.write("config/gitconfig", &config);
        let output = home.run("keys rotate id --no-hosts --yes --finish");
        assert!(output.status.success(), "{output:?}");
        // Back again for the next try.
        for ending in ["", ".pub"] {
            let (from, to) = (format!("ssh/retired/id{ending}"), format!("ssh/id{ending}"));
            std::fs::rename(home.file(&from), home.file(&to)).unwrap();
        }
        home.ok(rotate);
        String::from_utf8(output.stderr).unwrap()
    };
    home.write("copy.pub", &literal);
    for key in [
        format!("{dir}/ssh/id.pub"),
        format!("{dir}/ssh/id"),
        "~/ssh/id.pub".to_owned(),
        format!("{dir}/copy.pub"),
        format!("key::{}", literal.trim()),
    ] {
        let messages = retire("ssh", &key);
        let command = "keymanager git setup --ssh-key next --save";
        assert!(messages.contains("Git signs with id"), "{key}: {messages}");
        assert!(messages.contains(command), "{key}: {messages}");
    }
    let other = format!("{dir}/ssh/next.pub");
    for (format, key) in [("ssh", other.as_str()), ("openpgp", "id")] {
        let messages = retire(format, key);
        assert!(!messages.contains("Git signs"), "{messages}");
    }
}

#[test]
fn unreachable_server_leaves_everything_as_it_was() {
    if !have_tools(&["ssh"]) {
        return;
    }
    let home = Home::new();
    home.ok("ssh generate id --algorithm ed25519 --no-passphrase");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    home.write(
        "ssh/config",
        &format!("Host test\n  HostName 127.0.0.1\n  Port {port}\n  IdentityFile ~/unused\n"),
    );
    let (code, messages) =
        home.fail("keys rotate id --to next --no-passphrase --host test --yes --finish");
    assert_eq!(code, 1, "{messages}");
    assert!(messages.contains("Not finished yet"), "{messages}");
    assert!(home.file("ssh/id").exists() && home.file("ssh/next").exists());
    home.ok("keys cancel-rotation id");
    assert!(home.file("ssh/id").exists() && home.file("ssh/next").exists());
    home.fail("keys cancel-rotation id");
}

#[test]
fn rotation_refuses_what_makes_no_sense() {
    if !have_tools(&["ssh"]) {
        return;
    }
    let home = Home::new();
    home.fail("keys rotate missing --no-passphrase");
    home.ok("ssh generate id --no-passphrase");
    home.fail("keys rotate id --to id --yes");
    home.fail("keys rotate id --to ../x --no-passphrase --yes");
    home.fail("keys rotate id --to next --no-passphrase --yes --host=-oProxyCommand=x");
    assert_eq!(home.fail("keys rotate id --to other").0, 5);
    assert_eq!(home.ok("keys rotations"), "");

    home.ok("keys rotate id --to next --no-passphrase --yes");
    let (_, messages) = home.fail("keys rotate id --to other --no-passphrase --yes");
    assert!(messages.contains("by next"), "{messages}");
}

#[test]
fn health_tells_how_serious_the_state_is() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = Home::new();
    home.ok("keys health");
    home.write("pass", "correct horse\n");
    let file = home.file("pass");
    home.ok(&format!(
        "ssh generate good --passphrase-file {}",
        file.display()
    ));
    home.ok("keys health");
    home.ok("ssh generate id --algorithm ed25519 --no-passphrase");
    let text = home.ok("keys health");
    assert!(text.contains("keymanager keys rotate id"), "{text}");

    let open = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(home.file("ssh/good"), open).unwrap();
    let output = home.run("--json keys health");
    assert_eq!(output.status.code(), Some(3));
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(
        json.contains("\"permissions\"") && json.contains("\"serious\""),
        "{json}"
    );
    home.ok("keys health --fix");
    let mode = std::fs::metadata(home.file("ssh/good")).unwrap();
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
}

#[test]
fn fix_that_fails_does_not_stop_the_others() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = Home::new();
    for name in ["a", "b"] {
        home.ok(&format!("ssh generate {name} --no-passphrase"));
        std::fs::remove_file(home.file(&format!("ssh/{name}.pub"))).unwrap();
    }
    // A folder in the way of the first one, which is not empty.
    std::fs::create_dir_all(home.file("ssh/a.pub/x")).unwrap();
    let open = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(home.file("ssh/b"), open).unwrap();
    let (code, messages) = home.fail("keys health --fix");
    assert_eq!(code, 1, "{messages}");
    assert!(home.file("ssh/b.pub").is_file(), "{messages}");
}

#[test]
fn log_can_be_searched_cleared_and_turned_off() {
    let home = Home::new();
    assert_eq!(home.ok("log show"), "");
    home.ok("ssh generate first --no-passphrase");
    home.ok("pgp generate Someone --no-passphrase");
    assert_eq!(home.ok("log show").lines().count(), 2);
    let found = home.ok("log show --filter first");
    assert_eq!(found.lines().count(), 1, "{found}");
    assert!(home.ok("--json log show --last 1").contains("Someone"));

    // The programs that were started are there too, but lookups only on request.
    let log = home.file("data/activity.jsonl");
    let mut lines = std::fs::read_to_string(&log).unwrap();
    for (kind, line) in [("command", "ssh -N web"), ("discovery", "ssh -G web")] {
        let entry = format!(r#"{{"time":1,"type":"{kind}","action":"x","subject":"{line}"}}"#);
        writeln!(lines, "{entry}").unwrap();
    }
    std::fs::write(&log, lines).unwrap();
    let output = home.run("log show --filter web");
    let [text, messages] = [output.stdout, output.stderr].map(|t| String::from_utf8(t).unwrap());
    assert!(text.ends_with("ssh -N web\n"), "{text}");
    assert_eq!(text.lines().count(), 1);
    assert!(messages.contains("1 more only looked"), "{messages}");
    let both = "log show --filter web --type discovery --type command";
    let output = home.run(both);
    assert_eq!(output.stderr, b"");
    assert!(output.stdout.ends_with(b"ssh -G web\n"), "{output:?}");
    let output = home.run("--json log show --filter web");
    assert_eq!(output.stderr, b"");
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(json.contains("\"type\": \"command\""), "{json}");
    assert!(!json.contains("discovery"), "{json}");
    assert!(home.ok("log show --type user-action").contains("Someone"));

    let (_, messages) = home.fail("log clear");
    assert!(messages.contains("--yes"), "{messages}");
    home.ok("log clear --yes");
    assert_eq!(home.ok("log show"), "");

    home.write("config/settings.toml", "[activity]\nenabled = false\n");
    home.ok("ssh generate second --no-passphrase");
    assert_eq!(home.ok("log show"), "");
}

#[test]
fn keys_are_set_up_both_ways() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    home.ok("ssh generate next --no-passphrase");
    let own = home.ok("ssh export next");
    let deploy = "ssh host deploy-key test --key next --both-ways";
    let before = home.read(LIST);

    // Letting somebody in needs an agreement, before anything is done.
    let (_, messages) = home.fail(deploy);
    assert!(messages.contains("--yes"), "{messages}");
    assert_eq!(home.read(LIST), before);
    assert!(!home.file("remote/.ssh/id_mldsa44_ed25519").exists());

    for _ in 0..2 {
        home.ok(&format!("{deploy} --yes"));
        assert_eq!(home.read(LIST), format!("{before}{own}"));
        let theirs = home.read("remote/.ssh/id_mldsa44_ed25519.pub");
        assert_eq!(home.read("ssh/authorized_keys"), theirs);
    }
}

#[test]
fn log_has_every_program_of_a_setup_but_no_secrets() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    home.ok("ssh generate next --passphrase-file pass");
    home.write("other", "battery staple\n");
    let deploy = "ssh host deploy-key test --key next --both-ways --yes --remote-passphrase-file";
    home.ok(&format!("{deploy} other"));

    let commands = home.ok("log show --type command");
    for part in [
        "ssh -v -N -T",
        "  # input: install-key.sh and data",
        "  # input: offer-key.sh and data",
    ] {
        assert!(commands.contains(part), "{part}: {commands}");
    }
    let lookups = home.ok("log show --type discovery");
    assert!(lookups.contains("ssh -G"), "{lookups}");

    let log = home.read("data/activity.jsonl");
    assert!(log.contains("user-action"), "{log}");
    // Nor the text of our scripts, or a private key.
    for secret in ["battery", "staple", "correct horse", "umask", "PRIVATE"] {
        assert!(!log.contains(secret), "{secret}: {log}");
    }
    // The program for questions stays readable, but not what it gets.
    assert!(!log.contains("KEYMANAGER_ASKPASS=1"), "{log}");

    home.write("config/settings.toml", "[activity]\nenabled = false\n");
    home.ok("ssh host test test");
    assert_eq!(home.read("data/activity.jsonl"), log);
}

/// Whether the private key in this file of the test folder opens with this passphrase.
fn opens(home: &Home, file: &str, passphrase: Option<&str>) -> bool {
    let key = std::fs::read(home.file(file)).unwrap();
    let passphrase = passphrase.map(secrecy::SecretString::from);
    km_ssh::key::unlock(&key, passphrase.as_ref()).is_ok()
}

#[test]
fn key_on_the_host_gets_its_own_name_and_passphrase() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    home.ok("ssh generate next --passphrase-file pass");
    home.write("other", "battery staple\n");
    let deploy = "ssh host deploy-key test --key next --yes";
    let before = home.read(LIST);

    // All of this is noticed before anything is done.
    for (options, text) in [
        ("--remote-name back", "--both-ways"),
        ("--both-ways --remote-name ../back", "back"),
        ("--both-ways --remote-passphrase-file none", "none"),
        (
            "--both-ways --remote-passphrase-file /dev/null",
            "--remote-no-passphrase",
        ),
    ] {
        let (_, messages) = home.fail(&format!("{deploy} {options}"));
        assert!(messages.contains(text), "{messages}");
        assert_eq!(home.read(LIST), before, "{options}");
    }

    let named = format!("{deploy} --both-ways --remote-name back --remote-passphrase-file");
    home.ok(&format!("{named} other"));
    let theirs = home.read("remote/.ssh/back.pub");
    assert_eq!(home.read("ssh/authorized_keys"), theirs);
    assert!(opens(&home, "remote/.ssh/back", Some("battery staple")));
    assert!(!opens(&home, "remote/.ssh/back", Some("correct horse")));
    assert!(opens(&home, "ssh/next", Some("correct horse")));

    // The next time it is found, and keeps its passphrase.
    let output = home.run(&format!("{named} pass"));
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("already"), "{messages}");
    assert_eq!(home.read("remote/.ssh/back.pub"), theirs);
    assert!(opens(&home, "remote/.ssh/back", Some("battery staple")));

    // Another file is never replaced.
    home.write("remote/.ssh/notes", "mine");
    let (_, messages) = home.fail(&format!("{deploy} --both-ways --remote-name notes"));
    assert!(messages.contains("choose another name"), "{messages}");
    assert_eq!(home.read("remote/.ssh/notes"), "mine");
}

#[test]
fn terminal_asks_for_the_name_and_the_passphrase_of_the_key_on_the_host() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen", "script"]) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    home.write("remote/.ssh/notes", "mine");
    let type_in = |typed: &str| {
        let line = "\"$PROGRAM\" ssh host deploy-key test --key id --both-ways";
        let program = env!("CARGO_BIN_EXE_keymanager");
        let (code, shown) = km_testkit::type_in_terminal(program, home.0.path(), line, typed);
        assert_eq!(code, Some(0), "{shown}");
        shown
    };
    // Yes, two names that are not possible, one that is, and a typing error.
    let typed = "y\n../x\nnotes\nback\nsecret one\nsecret two\nsecret one\nsecret one\n";
    let shown = type_in(typed);
    assert!(shown.contains("do not match"), "{shown}");
    assert!(shown.contains("IdentityFile"), "{shown}");
    assert!(opens(&home, "remote/.ssh/back", Some("secret one")));
    assert_eq!(home.read("remote/.ssh/notes"), "mine");

    // Nothing but Enter: the usual name, and no passphrase.
    let shown = type_in("y\n\n\n");
    assert!(shown.contains("It is not encrypted."), "{shown}");
    assert!(opens(&home, "remote/.ssh/id_mldsa44_ed25519", None));
}

/// Like an older server, which does not know post-quantum keys.
const OLD_SERVER: &str = "PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512";

#[test]
fn key_that_the_server_does_not_know_is_installed_with_a_warning() {
    if !have_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world_with(OLD_SERVER, "", &["id"]);
    home.ok("ssh generate next --no-passphrase");
    home.ok("ssh generate small --no-passphrase --algorithm ed25519");
    let deploy = |key: &str| {
        let output = home.run(&format!("ssh host deploy-key test --key {key} --yes"));
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    let messages = deploy("next");
    assert!(
        messages.contains("does not accept keys of this kind"),
        "{messages}"
    );
    assert!(messages.contains("create an Ed25519 key"), "{messages}");
    assert!(!messages.contains("can now log in"), "{messages}");
    assert!(home.read(LIST).ends_with(&home.ok("ssh export next")));
    let messages = deploy("small");
    assert!(!messages.contains("does not accept"), "{messages}");
    assert!(messages.contains("can now log in"), "{messages}");
}

#[test]
fn rotation_on_an_old_server_says_why_the_new_key_does_not_work() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let (home, _server) = world_with(OLD_SERVER, "", &["id"]);
    let (code, messages) = home.fail("keys rotate id --to next --no-passphrase --yes --finish");
    assert_eq!(code, 1);
    assert!(
        messages.contains("warning: test does not accept"),
        "{messages}"
    );
    assert!(
        messages.contains("test: The server does not accept keys of this kind."),
        "{messages}"
    );
    assert!(home.file("ssh/id").exists());
}

#[test]
fn both_ways_never_use_the_same_key() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    home.ok("ssh generate next --no-passphrase");
    // Somebody copied the key to the host, as was usual once.
    for end in ["", ".pub"] {
        let copy = home.read(&format!("ssh/next{end}"));
        home.write(&format!("remote/.ssh/id_mldsa44_ed25519{end}"), &copy);
    }
    home.ok("ssh host deploy-key test --key next --both-ways --yes");
    let list = home.read("ssh/authorized_keys");
    assert_eq!(list, home.read("remote/.ssh/id_ed25519.pub"));
    assert_ne!(list, home.ok("ssh export next"));
}

#[test]
fn list_that_cannot_be_changed_leads_to_instructions() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    // Not a list that we recognise as managed, but one that cannot be written.
    std::os::unix::fs::symlink("/no/such/list", home.file("ssh/authorized_keys")).unwrap();
    let (code, messages) = home.fail("ssh host deploy-key test --key id --both-ways --yes");
    assert_eq!(code, 1);
    let theirs = home.read("remote/.ssh/id_mldsa44_ed25519.pub");
    assert!(messages.contains(theirs.trim()), "{messages}");
}

#[test]
fn host_needs_no_entry_in_the_configuration() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, server) = world("", &["id"]);
    home.ok("ssh generate next --no-passphrase");
    // Only what is not about this host. A real user has it in the usual places.
    let dir = home.0.path().display().to_string();
    home.write(
        "ssh/config",
        &format!(
            "IdentityFile {dir}/ssh/id\nIdentityAgent none\nHostKeyAlias test\n\
             UserKnownHostsFile {dir}/known\nGlobalKnownHostsFile /dev/null\n"
        ),
    );
    assert_eq!(home.ok("ssh host list"), "");
    let port = server.port;
    home.ok(&format!(
        "ssh host deploy-key 127.0.0.1 --port {port} --key next --both-ways --yes"
    ));
    assert!(home.read(LIST).ends_with(&home.ok("ssh export next")));
    let theirs = home.read("remote/.ssh/id_mldsa44_ed25519.pub");
    assert_eq!(home.read("ssh/authorized_keys"), theirs);
}

#[test]
fn keys_managed_by_nixos_are_left_to_the_user() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world_with(TWO_LISTS, "", &["id"]);
    home.ok("ssh generate next --no-passphrase");
    let dir = home.0.path().display().to_string();
    let before = home.read(LIST);
    let deploy = "ssh host deploy-key test --key next --both-ways --yes";
    for system in ["remote/", ""] {
        home.write(&format!("{system}etc/NIXOS"), "");
        let settings = format!("AuthorizedKeysFile {dir}/{system}etc/keys\n");
        home.write(&format!("{system}etc/ssh/sshd_config"), &settings);
    }
    let (code, messages) = home.fail(deploy);
    assert_eq!(code, 1);
    let own = home.ok("ssh export next");
    let theirs = home.read("remote/.ssh/id_mldsa44_ed25519.pub");
    for key in [&own, &theirs] {
        assert!(
            messages.contains(&format!("\"{}\"", key.trim())),
            "{messages}"
        );
    }
    assert_eq!(messages.matches("openssh.authorizedKeys.keys").count(), 2);
    assert_eq!(home.read(LIST), before);
    assert!(!home.file("ssh/authorized_keys").exists());

    // Once the user has done it, nothing is left to do.
    home.write("remote/etc/keys", &own);
    home.write("etc/keys", &theirs);
    home.ok(deploy);
}

#[test]
fn key_with_a_space_in_its_name_is_replaced() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    for ending in ["", ".pub"] {
        let (from, to) = (format!("ssh/id{ending}"), format!("ssh/my 50% key{ending}"));
        std::fs::rename(home.file(&from), home.file(&to)).unwrap();
    }
    let dir = home.0.path().display().to_string();
    let plain = format!("IdentityFile {dir}/ssh/id\n");
    // A percent sign alone would start a placeholder.
    let quoted = format!("IdentityFile \"{dir}/ssh/my 50%% key\"\n");
    let config = home.read("ssh/config").replace(&plain, &quoted);
    home.write("ssh/config", &config);
    let output = home.run_words(&[
        "keys",
        "rotate",
        "my 50% key",
        "--to",
        "new key",
        "--no-passphrase",
        "--yes",
        "--finish",
    ]);
    assert!(output.status.success(), "{output:?}");
    let config = home.read("ssh/config");
    assert!(
        config.contains(&format!("IdentityFile \"{dir}/ssh/new key\"\n")),
        "{config}"
    );
    assert!(home.file("ssh/retired/my 50% key").exists());
    home.ok("ssh host test test");
}

#[test]
fn health_names_the_command_for_an_old_file() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let home = Home::new();
    std::fs::create_dir(home.file("ssh")).unwrap();
    let sandbox = km_testkit::Sandbox::new();
    let args = "-q -t rsa -b 1024 -m PEM -N secret -f made".split(' ');
    sandbox.run_ok("ssh-keygen", &args.collect::<Vec<_>>(), b"");
    for (from, to) in [
        ("made", "ssh/my key"),
        ("made", "ssh/other"),
        ("made.pub", "ssh/other.pub"),
    ] {
        std::fs::copy(sandbox.path().join(from), home.file(to)).unwrap();
    }
    let output = home.run("--json keys health");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let findings = json["data"].as_array().unwrap();
    let command = |subject: &str, check: &str| {
        let mut all = findings.iter();
        let found = all
            .find(|f| f["subject"] == subject && f["check"] == check)
            .unwrap();
        assert_eq!(found["severity"], "serious");
        found["command"].as_str().unwrap().to_owned()
    };
    assert_eq!(
        command("my key", "old-format"),
        "keymanager ssh convert 'my key'"
    );
    assert_eq!(
        command("other", "old-format"),
        "keymanager ssh convert other"
    );
    assert_eq!(
        command("other", "weak-algorithm"),
        "keymanager keys rotate other"
    );
}

#[test]
fn a_changed_host_key_is_shown_and_forgotten_after_a_yes() {
    if !have_recent_tools(&TOOLS) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    let data = |arguments: &str| {
        let output = home.run(&format!("--json {arguments}"));
        let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code(), document["data"].clone())
    };
    let explained = || String::from_utf8(home.run("ssh host test test").stdout).unwrap();
    let real = home.read("known");
    let (code, report) = data("ssh host test test");
    assert_eq!((code, &report["outcome"]), (Some(0), &"success".into()));

    // Another key than the one that the server has.
    home.write("known", &format!("test {}", home.ok("ssh export admin")));
    let known = data("ssh host known-keys test").1;
    let fields = "[{algorithm file fingerprint line meaning}]";
    assert_eq!(km_testkit::json_fields(&known), fields);
    let old = known[0]["fingerprint"].as_str().unwrap();
    let (code, report) = data("ssh host test test");
    assert_eq!(
        (code, &report["outcome"]),
        (Some(3), &"changed-host-key".into())
    );
    assert_eq!(report["known_keys"], known);
    let new = report["host_key"].as_str().unwrap();
    let messages = explained();
    for part in [old, new, "administrator", "ssh host forget-key test"] {
        assert!(messages.contains(part), "{part}: {messages}");
    }

    // Nothing goes without a yes.
    let (_, messages) = home.fail("ssh host forget-key test");
    assert!(messages.contains("--yes"), "{messages}");
    assert_eq!(data("ssh host known-keys test").1, known);
    let (code, forgotten) = data("ssh host forget-key test --yes");
    assert_eq!(code, Some(0));
    let expected = format!("{{backups host left removed{fields}}}");
    assert_eq!(km_testkit::json_fields(&forgotten), expected);
    assert_eq!(forgotten["removed"], known);
    let copy = forgotten["backups"][0].as_str().unwrap();
    assert!(std::fs::read_to_string(copy).unwrap().starts_with("test "));
    assert_eq!(data("ssh host known-keys test").1, serde_json::json!([]));
    assert_eq!(home.fail("ssh host forget-key test --yes").0, 1);
    assert_eq!(data("ssh host test test").1["outcome"], "unknown-host-key");
    let messages = explained();
    assert!(
        messages.contains(new) && !messages.contains("forget-key"),
        "{messages}"
    );

    home.write(
        "known",
        &format!("@revoked * {}", real.trim_start_matches("test ")),
    );
    assert_eq!(data("ssh host test test").1["outcome"], "revoked-host-key");
}

/// A public key that is not in the home, with this comment, and its fingerprint.
fn stranger(comment: &str) -> (String, String) {
    let algorithm = km_core::algorithm::SshAlgorithm::Ed25519;
    let key = km_ssh::key::generate(algorithm, comment, None).unwrap();
    let line = key.public_key().to_openssh().unwrap();
    let list = km_ssh::access::KeyList::parse(std::iter::once(line.as_str()));
    (line, list.keys[0].fingerprint.clone())
}

const ACCESS: &str = "ssh host remove-key test";

/// Removes something, and returns the messages.
fn removes(home: &Home, options: &str) -> String {
    let output = home.run(&format!("{ACCESS} {options} --yes"));
    assert!(output.status.success(), "{options}: {output:?}");
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn keys_are_listed_and_removed_from_a_host() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world("", &["admin", "id"]);
    let (old, old_print) = stranger("old laptop");
    let (authority, authority_print) = stranger("office");
    let usual = home.read(LIST);
    let rest = format!("# note\nnonsense\ncert-authority {authority}\n");
    home.write(LIST, &format!("{usual}no-pty {old}\n{rest}"));
    let before = home.read(LIST);

    let list = home.ok("ssh host keys test");
    for text in [
        "admin\n",
        "used for this login",
        "old laptop",
        "not from this computer, restricted",
        "signs certificates",
        &old_print,
    ] {
        assert!(list.contains(text), "{text}: {list}");
    }

    let json = home.ok("--json ssh host keys test");
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        km_testkit::json_fields(&json["data"]),
        "{here host there[{algorithm authority comment fingerprint in_use name options}] \
         unclear_lines}"
    );

    // Nothing happens without an answer, or for what is not there.
    for (options, text) in [
        (format!("--key {old_print}"), "--yes"),
        ("--yes".to_owned(), "--key"),
        ("--key nobody --yes".to_owned(), "not in the list"),
        (format!("--key {authority_print} --yes"), "certificates"),
        ("--both-ways --yes".to_owned(), "no key of test"),
    ] {
        let (_, messages) = home.fail(&format!("{ACCESS} {options}"));
        assert!(messages.contains(text), "{options}: {messages}");
        assert_eq!(home.read(LIST), before, "{options}");
    }

    let output = home.run(&format!("{ACCESS} --key {old_print} --key id --yes"));
    assert!(output.status.success(), "{output:?}");
    let shown = String::from_utf8(output.stdout).unwrap();
    assert!(shown.contains(&format!("no-pty {old}")), "{shown}");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("not from this computer"), "{messages}");
    let admin = home.ok("ssh export admin");
    assert_eq!(home.read(LIST), format!("{admin}{rest}"));

    // The last one is the key with which we are there.
    let messages = removes(&home, "--key admin");
    assert!(messages.contains("No key will be left"), "{messages}");
    assert!(messages.contains("can no longer log in"), "{messages}");
    assert_eq!(home.read(LIST), rest);
    home.fail("ssh host keys test");
    let log = home.ok("log show");
    assert!(log.contains("Removed an SSH key from a host"), "{log}");
}

#[test]
fn key_in_a_second_list_is_reported_after_its_removal() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world_with(TWO_LISTS, "", &["admin"]);
    let dir = home.0.path().display().to_string();
    let settings = TWO_LISTS.replace("DIR", &dir);
    home.write("remote/etc/ssh/sshd_config", &settings);
    home.write("remote/etc/keys", &home.ok("ssh export id"));
    let (code, messages) = home.fail(&format!("{ACCESS} --key id --yes"));
    assert_eq!(code, 1);
    assert!(messages.contains("but is still in"), "{messages}");
    assert!(messages.contains("remote/etc/keys"), "{messages}");
    assert!(!home.read(LIST).contains(&home.ok("ssh export id")));
}

#[test]
fn host_loses_its_access_here_and_its_key_only_on_request() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    // A copy of our key there is not a key of the host.
    let own = home.ok("ssh export admin");
    home.write("remote/.ssh/copy.pub", &own);
    let (friend, _) = stranger("friend");
    let others = format!("{own}{friend}\n");
    let list = "ssh/authorized_keys";
    let private = home.file("remote/.ssh/back");
    let set_up = || {
        home.write(list, &others);
        home.ok(
            "ssh host deploy-key test --key id --both-ways --remote-name back \
             --remote-no-passphrase --yes",
        );
        assert_ne!(home.read(list), others);
    };
    set_up();
    let there = home.read(LIST);
    let shown = home.ok("ssh host keys test");
    assert!(
        shown.contains("can log in to this computer:\nback"),
        "{shown}"
    );
    home.fail(&format!("{ACCESS} --key id --delete-remote --yes"));

    let messages = removes(&home, "--both-ways");
    assert!(messages.contains("no longer log in to this"), "{messages}");
    assert_eq!(home.read(list), others);
    assert!(private.exists());

    set_up();
    let output = home.ok(&format!(
        "--json {ACCESS} --both-ways --delete-remote --yes"
    ));
    let json: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert_eq!(
        km_testkit::json_fields(&json["data"]),
        "{deleted here host lines}"
    );
    assert_eq!(json["data"]["deleted"][0], "back");
    assert_eq!(home.read(list), others);
    assert!(!private.exists());
    assert!(!home.file("remote/.ssh/back.pub").exists());
    assert_eq!(home.read("remote/.ssh/copy.pub"), own);
    assert_eq!(home.read(LIST), there);
}

#[test]
fn host_that_is_gone_loses_its_access_here() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, server) = world("", &["id"]);
    home.ok("ssh host deploy-key test --key id --both-ways --remote-no-passphrase --yes");
    drop(server);
    home.fail(&format!("{ACCESS} --both-ways --delete-remote --yes"));
    assert_ne!(home.read("ssh/authorized_keys"), "");
    removes(&home, "--both-ways");
    assert_eq!(home.read("ssh/authorized_keys"), "");
}

#[test]
fn keys_to_remove_are_chosen_in_a_terminal() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen", "script"]) {
        return;
    }
    let (home, _server) = world("", &["admin", "id"]);
    home.ok("ssh host deploy-key test --key id --both-ways --remote-no-passphrase --yes");
    let program = env!("CARGO_BIN_EXE_keymanager");
    let line = format!("\"$PROGRAM\" {ACCESS}");
    let type_in = |typed: &str| km_testkit::type_in_terminal(program, home.0.path(), &line, typed);
    let (code, shown) = type_in("\n");
    assert_ne!(code, Some(0), "{shown}");
    // A wrong number, the second key and that of the host, which stays there.
    let (code, shown) = type_in("9\n2 3\nn\ny\n");
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains("from 1 to 3"), "{shown}");
    assert_eq!(home.read(LIST), home.ok("ssh export admin"));
    assert_eq!(home.read("ssh/authorized_keys"), "");
    assert!(home.file("remote/.ssh/id_mldsa44_ed25519").exists());
}

#[cfg(feature = "offscreen")]
#[test]
fn window_removes_keys_from_a_host() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world("", &["admin", "id"]);
    home.ok("ssh host deploy-key test --key id --both-ways --remote-no-passphrase --yes");
    let (other, _) = stranger("old laptop");
    home.write(LIST, &format!("{}{other}\n", home.read(LIST)));
    let mut arguments = vec!["gui", "--only-steps"];
    for step in [
        "click:Hosts",
        "click:Manage keys",
        "click:old laptop",
        "click:id_mldsa44_ed25519",
        "click:Also delete the chosen key on the host",
        "click:Remove keys",
    ] {
        arguments.extend(["--step", step]);
    }
    let output = home.run_words(&arguments);
    assert!(output.status.success(), "{output:?}");
    let ours = home.ok("ssh export admin") + &home.ok("ssh export id");
    assert_eq!(home.read(LIST), ours);
    assert_eq!(home.read("ssh/authorized_keys"), "");
    assert!(!home.file("remote/.ssh/id_mldsa44_ed25519").exists());
}

/// Does these steps on the page for hosts, without an answer that is known in advance, so
/// that the questions appear in the window itself.
#[cfg(feature = "offscreen")]
fn on_page_of_hosts(home: &Home, steps: &[&str]) {
    let mut arguments = vec!["gui", "--only-steps", "--step", "click:Hosts"];
    for step in steps {
        arguments.extend(["--step", step]);
    }
    let output = home.run_words(&arguments);
    assert!(output.status.success(), "{steps:?}: {output:?}");
}

#[cfg(feature = "offscreen")]
#[test]
fn window_installs_a_key_and_asks_for_its_passphrase() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    // Only a locked key can log in, and the server is not known yet.
    let (home, _server) = world("", &["locked"]);
    home.ok("ssh generate locked --algorithm ed25519 --passphrase-file pass");
    let before = home.ok("ssh export locked");
    home.write(LIST, &before);
    home.write("known", "");
    let install = ["click:Install key", "click:Install the key"];
    let trust = [&install[..], &["click:Trust this server"]].concat();

    // Each refusal ends the login, and nothing has happened by then.
    on_page_of_hosts(&home, &[&install[..], &["click:Refuse"]].concat());
    assert_eq!(home.read("known"), "");
    on_page_of_hosts(&home, &[&trust[..], &["click:Cancel"]].concat());
    assert!(home.read("known").starts_with("test "));
    assert_eq!(home.read(LIST), before);

    let words = [
        "click:Key password",
        "type:wrong",
        "click:Unlock",
        "click:Key password",
        "type:correct horse",
        "click:Unlock",
    ];
    on_page_of_hosts(&home, &[&install[..], &words].concat());
    // The first key of the list was chosen.
    assert_eq!(home.read(LIST), before + &home.ok("ssh export admin"));
}

#[cfg(feature = "offscreen")]
#[test]
fn window_sets_up_both_ways_without_a_terminal() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    on_page_of_hosts(
        &home,
        &[
            "click:Both ways",
            "click:File name there",
            "key:Ctrl+A",
            "type:back",
            "click:Password there",
            "type:battery staple",
            "click:Repeat password there",
            "type:battery staple",
            "click:Set up both ways",
            "click:Close",
        ],
    );
    let theirs = home.read("remote/.ssh/back.pub");
    assert_eq!(home.read("ssh/authorized_keys"), theirs);
    assert!(opens(&home, "remote/.ssh/back", Some("battery staple")));
    let include = "Include ~/.ssh/keymanager.conf\n";
    assert_eq!(home.read("remote/.ssh/config"), include);
    let config = home.read("remote/.ssh/keymanager.conf");
    assert!(config.starts_with("Host "), "{config}");
    assert!(
        config.contains("\n  IdentityFile ~/.ssh/back\n"),
        "{config}"
    );
}

#[cfg(feature = "offscreen")]
#[test]
fn read_only_configuration_of_a_host_stays_as_it_is() {
    use std::os::unix::fs::PermissionsExt;
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world("", &["id"]);
    let before = "Host other\n";
    home.write("remote/.ssh/config", before);
    let read_only = std::fs::Permissions::from_mode(0o400);
    std::fs::set_permissions(home.file("remote/.ssh/config"), read_only).unwrap();
    on_page_of_hosts(
        &home,
        &["click:Both ways", "click:Set up both ways", "click:Close"],
    );
    assert_eq!(home.read("remote/.ssh/config"), before);
    let hosts = home.read("remote/.ssh/keymanager.conf");
    assert!(hosts.starts_with("Host "), "{hosts}");
}

/// Makes this a server that only the key `id` from the general part of the
/// configuration can reach, and that is not in the list of hosts.
#[cfg(feature = "offscreen")]
fn forget_host(home: &Home) -> String {
    let dir = home.0.path().display();
    let config = format!(
        "IdentityFile {dir}/ssh/id\nIdentityAgent none\nHostKeyAlias test\n\
         UserKnownHostsFile {dir}/known\nGlobalKnownHostsFile /dev/null\n"
    );
    home.write("ssh/config", &config);
    config
}

#[cfg(feature = "offscreen")]
#[test]
fn window_adds_a_host_only_after_its_key_is_installed() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, server) = world("", &["id"]);
    let config = forget_host(&home);
    let port = format!("type:{}", server.port);
    let add = [
        "click:Add host",
        "click:Address",
        "type:127.0.0.1",
        "click:Port",
        &port,
        "click:Name in the configuration",
        "type:web",
        "click:Address of this computer",
        "key:Ctrl+A",
        "type:desk.example.org",
        "click:Set up",
    ];
    // The session fails, although the login works.
    let session = home.read("session");
    home.write("session", "exit 1\n");
    on_page_of_hosts(&home, &add);
    assert!(!home.file("ssh/keymanager.conf").exists());

    // While the key is installed, somebody changes the configuration. The new preview has to
    // be confirmed then.
    let file = home.file("ssh/keymanager.conf").display().to_string();
    let change = format!(
        "grep -q other '{file}' 2>/dev/null || printf '\\nHost other\\n' >>'{file}'\n{session}"
    );
    home.write("session", &change);
    // The key of the first attempt is still there.
    let again = ["click:Save", "click:Close"];
    on_page_of_hosts(&home, &[&add[..], &again].concat());
    assert_eq!(home.read("ssh/config"), config);
    let now = home.read("ssh/keymanager.conf");
    assert!(now.contains("Host other\n"), "{now}");
    assert!(now.contains("Host web\n  HostName 127.0.0.1\n"), "{now}");
    assert!(now.contains("ssh/id_web_2\n"), "{now}");
    assert!(
        home.read(LIST)
            .contains(home.ok("ssh export id_web_2").trim())
    );
    let theirs = home.read("remote/.ssh/keymanager.conf");
    assert!(
        theirs.contains("\n  HostName desk.example.org\n"),
        "{theirs}"
    );
    let name = theirs.trim().rsplit_once("~/.ssh/").unwrap().1;
    assert_eq!(
        home.read("ssh/authorized_keys"),
        home.read(&format!("remote/.ssh/{name}.pub"))
    );
}

#[test]
fn key_that_the_server_ignores_is_not_called_installed() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    // Nothing on the server tells that it reads only another list.
    let settings = "AuthorizedKeysFile DIR/remote/other";
    let (home, _server) = world_with(settings, "", &["id"]);
    home.ok("ssh generate next --no-passphrase");
    home.write("remote/other", &home.read(LIST));
    let (code, messages) = home.fail("ssh host deploy-key test --key next");
    assert_eq!(code, 1);
    assert!(messages.contains("does not accept it"), "{messages}");
    assert!(!messages.contains("can now log in"), "{messages}");
    assert!(home.read(LIST).ends_with(&home.ok("ssh export next")));
}

/// A server that accepts only the key `locked`, which has a passphrase, and that ends
/// every session like a git host.
fn world_with_a_locked_key() -> (Home, Server) {
    let (home, server) = world("", &["locked"]);
    home.ok("ssh generate locked --algorithm ed25519 --passphrase-file pass");
    home.write(LIST, &home.ok("ssh export locked"));
    home.write("session", "exit 1\n");
    (home, server)
}

#[test]
fn test_of_a_host_asks_for_the_passphrase_in_a_terminal() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen", "script"]) {
        return;
    }
    let (home, _server) = world_with_a_locked_key();
    let (code, messages) = home.fail("--batch ssh host test test");
    assert_eq!(code, 1, "{messages}");
    let program = env!("CARGO_BIN_EXE_keymanager");
    let line = "\"$PROGRAM\" ssh host test test";
    let question = "Enter passphrase for key";
    let test = |answers: &[&str]| {
        km_testkit::answer_in_terminal(program, home.0.path(), line, question, answers)
    };
    let (code, shown) = test(&["wrong", "correct horse"]);
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains("Logging in works"), "{shown}");
    let (code, shown) = test(&[]);
    assert_eq!(code, Some(1), "{shown}");
    assert!(shown.contains("was not completed"), "{shown}");
}

#[cfg(feature = "offscreen")]
#[test]
fn test_of_a_host_asks_for_the_passphrase_in_a_window() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, _server) = world_with_a_locked_key();
    // An empty answer stands for a window that somebody closes.
    for (answer, logins) in [("", 0), ("wrong", 0), ("correct horse", 1)] {
        let mut command = isolated(env!("CARGO_BIN_EXE_keymanager"), home.0.path());
        command.args(["gui", "--only-steps", "--step", "click:Hosts"]);
        command.args(["--step", "click:Test"]);
        let output = command.env("KEYMANAGER_TEST_ANSWER", answer).output();
        let output = output.unwrap();
        assert!(output.status.success(), "{answer}: {output:?}");
        let log = home.read("log");
        assert_eq!(log.matches("Accepted publickey").count(), logins, "{log}");
    }
}

#[test]
fn question_during_a_test_goes_to_a_window() {
    let home = Home::new();
    let mut command = isolated(env!("CARGO_BIN_EXE_keymanager"), home.0.path());
    command.env("KEYMANAGER_ASKPASS", "1");
    command.env("KEYMANAGER_ASKPASS_HOST", "github.com");
    let output = command.arg("Enter passphrase for key '/no/key': ").output();
    let output = output.unwrap();
    assert!(!output.status.success() && output.stdout.is_empty());
    // No window can open here. Without this message, the program that should have opened it
    // did something else, and that would count as the refusal of the user.
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(
        messages.contains("the window with the question failed"),
        "{messages}"
    );
}

/// A program in place of `ssh` that asks these questions like OpenSSH, and shows the answers.
fn fake_ssh(home: &Home, questions: &[&str]) {
    let mut script = "#!/bin/sh\n\
        if [ \"$1\" = -G ]; then printf 'user me\\nhostname web.example.org\\n'; exit; fi\n\
        echo \"arguments: $*\"\n"
        .to_owned();
    for question in questions {
        let line = format!("echo \"got <$(\"$SSH_ASKPASS\" \"{question}\")>\"");
        writeln!(script, "{line}").unwrap();
    }
    std::fs::create_dir(home.file("bin")).unwrap();
    home.write("script", &script);
    // Written by another process, as otherwise it could be busy when it is started.
    let copy = "cat script > bin/ssh && chmod 700 bin/ssh";
    let status = std::process::Command::new("sh")
        .args(["-c", copy])
        .current_dir(home.0.path())
        .status();
    assert!(status.unwrap().success());
}

#[test]
fn password_from_the_window_goes_only_to_the_right_server() {
    use std::io::{BufRead as _, BufReader, Write as _};
    if !have_tools(&["script"]) {
        return;
    }
    let home = Home::new();
    let password = "me@web.example.org's password: ";
    fake_ssh(
        &home,
        &[
            "The host is web.example.org. Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
            "me@jump.example.org's password: ",
            password,
            // The window hands it out once only.
            password,
        ],
    );
    let listener = std::os::unix::net::UnixListener::bind(home.file("s")).unwrap();
    let window = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut question = String::new();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        reader.read_line(&mut question).unwrap();
        stream.write_all(b"+from-window").unwrap();
        question
    });
    let line = format!(
        "PATH=\"{}:$PATH\" \"$PROGRAM\" ssh host connect web --user me --password-from \"{}\"",
        home.file("bin").display(),
        home.file("s").display(),
    );
    let program = env!("CARGO_BIN_EXE_keymanager");
    // In each question once.
    let (place, answers) = ("example.org", ["yes", "for-jump", "typed"]);
    let (code, shown) =
        km_testkit::answer_in_terminal(program, home.0.path(), &line, place, &answers);
    assert_eq!(code, Some(0), "{shown}");
    assert!(window.join().unwrap().contains(password.trim()));
    let got: Vec<_> = shown
        .lines()
        .filter_map(|line| line.trim().strip_prefix("got <")?.strip_suffix('>'))
        .collect();
    assert_eq!(got, ["yes", "for-jump", "from-window", "typed"], "{shown}");
    // Passwords are not shown while somebody types them. The other time is from our `ssh`.
    for secret in ["for-jump", "typed"] {
        assert_eq!(shown.matches(secret).count(), 1, "{shown}");
    }
    assert!(
        shown.contains("PreferredAuthentications=password,"),
        "{shown}"
    );
    assert!(shown.contains("-l me -- web"), "{shown}");
}

#[test]
fn session_without_a_password_from_the_window_leaves_all_questions_to_openssh() {
    let home = Home::new();
    fake_ssh(&home, &[]);
    let mut command = isolated(env!("CARGO_BIN_EXE_keymanager"), home.0.path());
    let output = command
        .env("PATH", home.file("bin"))
        .args(["ssh", "host", "connect", "web", "--user", "me"])
        .output()
        .unwrap();
    let shown = String::from_utf8(output.stdout).unwrap();
    assert_eq!(shown.trim(), "arguments: -F none -l me -- web");
}

/// Nobody here has a key for the host, which stands for a login with a password: another key
/// logs in, and none of ours is installed.
#[cfg(feature = "offscreen")]
#[test]
fn window_lets_only_the_host_log_in_here() {
    if !have_recent_tools(&["ssh", "sshd", "ssh-keygen"]) {
        return;
    }
    let (home, server) = world("", &["id"]);
    forget_host(&home);
    home.write("remote/.ssh/back", "");
    let before = home.read(LIST);
    let own = km_platform::process::computer_name().unwrap();
    let own = own.split('.').next().unwrap().to_lowercase();
    let port = format!("type:{}", server.port);
    let direction = format!("click:127.0.0.1 to {own}");
    let start = [
        "click:Add host",
        "click:Address",
        "type:127.0.0.1",
        "click:Port",
        &port,
        &direction,
        "click:File name there",
        "key:Ctrl+A",
        "type:back",
    ];
    // There is no usable key with this name.
    let existing = ["click:Key there", "click:Existing key", "click:Set up"];
    on_page_of_hosts(&home, &[&start[..], &existing].concat());
    assert!(!home.file("ssh/keymanager.conf").exists());
    assert!(!home.file("ssh/authorized_keys").exists());

    std::fs::remove_file(home.file("remote/.ssh/back")).unwrap();
    let options = [
        "click:Port of this computer",
        "type:2222",
        "click:Algorithm there",
        "click:ECDSA P-256",
        "click:Set up",
        "click:Close",
    ];
    on_page_of_hosts(&home, &[&start[..], &options].concat());
    let theirs = home.read("remote/.ssh/back.pub");
    assert!(theirs.starts_with("ecdsa-sha2-nistp256 "), "{theirs}");
    assert_eq!(home.read("ssh/authorized_keys"), theirs);
    assert_eq!(home.read(LIST), before);
    let there = home.read("remote/.ssh/keymanager.conf");
    assert!(there.contains("\n  Port 2222\n"), "{there}");
    let here = home.read("ssh/keymanager.conf");
    assert!(here.contains("HostName 127.0.0.1\n"), "{here}");
    assert!(!here.contains("IdentityFile"), "{here}");
}
