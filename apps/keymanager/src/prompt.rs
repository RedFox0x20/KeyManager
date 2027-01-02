//! Asks the user from a program that has no window: in its terminal, or in a
//! small window of its own.

#[cfg(feature = "gui")]
use crate::gui::can_open_window;
#[cfg(unix)]
use crate::messages::printable_lines;
use crate::messages::{printable, write_stdout};
#[cfg(unix)]
use anyhow::ensure;
use anyhow::{Context as _, Result, bail};
use km_agent::policy::{
    Approver, CannotAsk, CardPin, KeyKind, Purpose, Request, is_until_forgotten,
};
use km_core::outdated::Outdated;
use km_hardware::fido::ASKPASS_MARKER;
use km_platform::command::{Input, Logged as _};
use km_platform::paths::Paths;
#[cfg(unix)]
use km_platform::tty::{Chosen, Tty};
use km_ssh::key::KeyError;
#[cfg(unix)]
use km_ssh::login_name::LoginName;
#[cfg(any(unix, feature = "gui"))]
use km_ssh::session::Asking;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::io::{IsTerminal, Write as _};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[cfg(unix)]
pub mod window;

/// What to ask in a window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Prompt {
    /// Whether a key may be used.
    Approve(Request),
    /// The passphrase of a key that one of our programs needs.
    Passphrase(KeyUse),
    /// The PIN of the card that has a key which one of our programs needs.
    CardPin { key: KeyUse, card: CardPin },
    /// The passphrase of a key that the agent forgot, or the PIN of its card.
    Unlock {
        request: Request,
        /// Whether the answer before was wrong.
        wrong: bool,
    },
    /// The passphrase of a key with which OpenSSH logs in, to test a host.
    LoginTest(LoginTest),
    /// Whether a server that OpenSSH does not know yet is the right one.
    ServerKey(ServerKey),
    /// What the server itself wants to know for a login, such as a password.
    Server(ServerQuestion),
    /// Whether our commands may run on this host, although the server does not tell if the
    /// key that logs in may run only one command.
    Commands(String),
    /// The PIN of a security key, with the words of OpenSSH.
    Pin(String),
    /// Tells the user to touch the security key. OpenSSH closes the window.
    Touch(String),
    /// Tells the user to touch the card that has this key. The agent closes the
    /// window.
    TouchCard(String),
}

/// What one of our own programs needs a key for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyUse {
    pub subject: Subject,
    /// Name of the key.
    pub name: String,
    pub fingerprint: String,
    pub purpose: Purpose,
}

/// A key that a host accepts and that is locked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginTest {
    pub host: String,
    /// The file of the key.
    pub file: String,
    /// Whether the answer before was wrong.
    pub wrong: bool,
    /// Whether this is no test, but the login that sets up the host.
    #[serde(default)]
    pub sets_up: bool,
}

/// The key of a server that OpenSSH does not know yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerKey {
    /// The name and the address, as OpenSSH shows them.
    pub host: String,
    pub fingerprint: String,
    /// What else OpenSSH knows about the key. Usually empty.
    pub more: String,
}

/// A question of a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerQuestion {
    /// The words of OpenSSH or of the server.
    pub question: String,
    /// Whether the server did not accept the answer before.
    pub again: bool,
}

/// How much of a long name is shown, from its start and from its end.
const SHOWN: (usize, usize) = (90, 40);

/// A name for a question. Others can choose it, and a long one could push the rest
/// of the question out of sight, so its middle is left out.
fn short(name: &str) -> String {
    let name = printable(name);
    let (start, end) = SHOWN;
    let length = name.chars().count();
    let Some(missing @ 1..) = length.checked_sub(start + end) else {
        return name;
    };
    let first: String = name.chars().take(start).collect();
    let last: String = name.chars().skip(length - end).collect();
    format!("{first} [{missing} more characters] {last}")
}

#[cfg(feature = "gui")]
impl KeyUse {
    fn facts(&self) -> Vec<(&'static str, String)> {
        vec![
            ("Key", short(&self.name)),
            (FINGERPRINT, short(&self.fingerprint)),
        ]
    }
}

#[cfg(feature = "gui")]
impl Prompt {
    /// The words for the window.
    pub fn wording(&self) -> Wording {
        match self {
            Self::Approve(request) => Wording::approval(request),
            Self::Unlock { request, wrong } => Wording::unlocking(request, *wrong),
            Self::Passphrase(key) => Wording::passphrase(key),
            Self::CardPin { key, card } => Wording::card_pin(key, card),
            Self::LoginTest(test) => Wording::login_test(test),
            Self::ServerKey(key) => Wording::server_key(key),
            Self::Server(question) => Wording::server(question),
            Self::Commands(host) => Wording::commands(host),
            Self::Pin(question) => Wording::security_key_pin(question),
            Self::Touch(question) => Wording::touch(
                Subject::SecurityKey,
                "Your security key waits for a touch, to use an SSH key",
                ("OpenSSH says", short(question)),
            ),
            Self::TouchCard(key) => Wording::touch(
                Subject::Card,
                "Your card waits for a touch",
                ("Key", short(key)),
            ),
        }
    }
}

/// Names the terminal in which OpenSSH asks for our agent.
#[cfg(unix)]
const ASKPASS_TERMINAL: &str = "KEYMANAGER_ASKPASS_TERMINAL";

/// Names the host, if OpenSSH asks for a login that the window tests or sets up.
const ASKPASS_HOST: &str = "KEYMANAGER_ASKPASS_HOST";
/// Exists if the host is set up. Then the server may ask for more than a key.
const ASKPASS_SETUP: &str = "KEYMANAGER_ASKPASS_SETUP";
/// Names the socket of the window that shows the questions itself.
const ASKPASS_WINDOW: &str = "KEYMANAGER_ASKPASS_WINDOW";
/// Names the socket of the window that has the password for a session in a terminal.
#[cfg(unix)]
const ASKPASS_PASSWORD: &str = "KEYMANAGER_ASKPASS_PASSWORD";
/// The user for whom that password is.
#[cfg(unix)]
const ASKPASS_USER: &str = "KEYMANAGER_ASKPASS_USER";
/// The server for which that password is.
#[cfg(unix)]
const ASKPASS_SERVER: &str = "KEYMANAGER_ASKPASS_SERVER";
/// What to say after a wrong passphrase.
const WRONG_PASSPHRASE: &str = "That was not the right password.";
/// How often a passphrase may be wrong.
const TRIES: usize = 3;

/// How OpenSSH can ask for a passphrase while it tests a host, or nothing if no window
/// can be opened.
#[cfg(feature = "gui")]
pub fn asking_for_test(host: &str) -> Option<Asking> {
    let program = crate::program::path().ok().filter(|_| has_window())?;
    Some(Asking::Program {
        program: program.to_owned(),
        variables: vec![
            (ASKPASS_MARKER.into(), "1".into()),
            (ASKPASS_HOST.into(), host.into()),
        ],
    })
}

/// How OpenSSH can ask while a host is set up: in the window that listens at this socket, or
/// else in windows of their own. Nothing if that is not possible either.
#[cfg(feature = "gui")]
pub fn asking_for_setup(host: &str, window: Option<&Path>) -> Option<Asking> {
    let program = crate::program::path().ok()?;
    let mut variables = vec![
        (ASKPASS_MARKER.into(), "1".into()),
        (ASKPASS_HOST.into(), host.into()),
        (ASKPASS_SETUP.into(), "1".into()),
    ];
    match window {
        Some(socket) => variables.push((ASKPASS_WINDOW.into(), socket.into())),
        None if !has_window() => return None,
        None => {}
    }
    Some(Asking::Program {
        program: program.to_owned(),
        variables,
    })
}

/// How OpenSSH gets the password of a server that the user typed in the window behind this
/// socket, for a session in the terminal of this process. Everything else is asked in the
/// terminal. Nothing if that is not possible.
#[cfg(unix)]
pub fn asking_for_session(login: &LoginName, password: &Path) -> Option<Asking> {
    let terminal = km_platform::tty::current()?;
    // Otherwise no question could be answered.
    Tty::open(&terminal).ok()?;
    Some(Asking::Program {
        program: crate::program::path().ok()?.to_owned(),
        variables: vec![
            (ASKPASS_MARKER.into(), "1".into()),
            (ASKPASS_TERMINAL.into(), terminal.into()),
            (ASKPASS_PASSWORD.into(), password.into()),
            (ASKPASS_USER.into(), login.user.as_str().into()),
            (ASKPASS_SERVER.into(), login.host.as_str().into()),
        ],
    })
}

/// Answers OpenSSH for a session in a terminal: with the password from the window behind this
/// socket if it asks for exactly that one, and otherwise with what the user types.
#[cfg(unix)]
fn ask_for_session(
    question: &str,
    only_informs: bool,
    password: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let login = LoginName {
        user: std::env::var(ASKPASS_USER)?,
        host: std::env::var(ASKPASS_SERVER)?,
    };
    if !only_informs && login.is_asked_for_password(question) {
        let prompt = Prompt::Server(ServerQuestion {
            question: question.trim().to_owned(),
            again: false,
        });
        // The window hands it out once, and may be closed. Then the user has to type it.
        if let Ok(Some(answer)) = window::ask(password, &prompt) {
            return Ok(Some(answer));
        }
    }
    let terminal = std::env::var_os(ASKPASS_TERMINAL).context("there is nowhere to ask")?;
    let mut terminal = Tty::open(terminal.as_ref())?;
    // The server can choose the words.
    let question = printable_lines(question.trim());
    if only_informs {
        terminal.show(&format!("{question}\n"))?;
        return Ok(Some(Zeroizing::default()));
    }
    let is_hidden = !is_yes_or_no(&question);
    let withdrawn = AtomicBool::new(false);
    let answer = terminal.ask(&format!("{question} "), is_hidden, PATIENCE, &withdrawn)?;
    Ok(answer.map(|text| Zeroizing::new(text.as_bytes().to_vec())))
}

/// Whether OpenSSH wants to know if it may go on, which is no secret.
fn is_yes_or_no(question: &str) -> bool {
    question.contains("(yes/no") || question.contains("type 'yes'")
}

/// Understands the question of OpenSSH about a server that it does not know.
fn server_key_in(question: &str) -> Option<ServerKey> {
    let (_, text) = question.split_once("The authenticity of host '")?;
    let (host, text) = text.split_once("' can't be established.")?;
    let (text, _) = text.split_once("Are you sure you want to continue connecting")?;
    let fingerprint = text
        .split_whitespace()
        .find(|word| word.starts_with("SHA256:"))?;
    let is_known = |line: &&str| {
        line.is_empty() || line.contains("SHA256:") || line.contains("not known by any other names")
    };
    let more = text.lines().map(str::trim).filter(|line| !is_known(line));
    Some(ServerKey {
        host: host.to_owned(),
        fingerprint: fingerprint.trim_end_matches('.').to_owned(),
        more: more.collect::<Vec<_>>().join(" "),
    })
}

/// Asks what OpenSSH or the server wants to know when a host is set up, apart from keys.
fn ask_for_setup(question: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let withdrawn = AtomicBool::new(false);
    if is_yes_or_no(question) {
        // Nobody may agree to something that we do not understand.
        let Some(key) = server_key_in(question) else {
            return Ok(None);
        };
        let answer = ask_in_window(&Prompt::ServerKey(key), &withdrawn)?;
        return Ok(answer.map(|_| Zeroizing::new(b"yes".to_vec())));
    }
    let question = ServerQuestion {
        question: question.trim().to_owned(),
        again: false,
    };
    ask_in_window(&Prompt::Server(question), &withdrawn)
}

/// The file of the key for which OpenSSH wants the passphrase.
fn key_in_question(question: &str) -> Option<&str> {
    question
        .trim()
        .strip_prefix("Enter passphrase for key '")?
        .strip_suffix("':")
}

/// Asks for the passphrase of a key with which OpenSSH logs in. OpenSSH would ask again after a wrong one, without
/// telling why, so it is checked here.
fn ask_for_login(host: String, file: &str, sets_up: bool) -> Result<Option<Zeroizing<Vec<u8>>>> {
    // OpenSSH shortens long names. Then it has to check the passphrase.
    let key = std::fs::read(file).ok().map(Zeroizing::new);
    let mut prompt = LoginTest {
        host,
        file: file.to_owned(),
        wrong: false,
        sets_up,
    };
    let withdrawn = AtomicBool::new(false);
    for left in (0..TRIES).rev() {
        let question = Prompt::LoginTest(prompt.clone());
        let Some(answer) = ask_in_window(&question, &withdrawn)? else {
            return Ok(None);
        };
        let is_wrong = key.as_ref().is_some_and(|key| {
            let passphrase = std::str::from_utf8(&answer).map(SecretString::from);
            passphrase.is_ok_and(|passphrase| {
                let unlocked = km_ssh::key::unlock(key, Some(&passphrase));
                matches!(unlocked, Err(KeyError::WrongPassphrase))
            })
        });
        if !is_wrong || left == 0 {
            return Ok(Some(answer));
        }
        prompt.wrong = true;
    }
    Ok(None)
}

/// Answers `ssh-keygen` or the `ssh-agent` behind our agent, which start this
/// program again to ask for the PIN of a security key, or for a touch.
pub fn answer_openssh(question: &str) -> Result<bool> {
    let only_informs = std::env::var_os("SSH_ASKPASS_PROMPT").is_some_and(|kind| kind == "none");
    #[cfg(unix)]
    if let Some(password) = std::env::var_os(ASKPASS_PASSWORD) {
        return give(ask_for_session(question, only_informs, password.as_ref())?);
    }
    let answer = match std::env::var(ASKPASS_HOST) {
        Ok(host) if !only_informs && !question.starts_with("Enter PIN for ") => {
            let sets_up = std::env::var_os(ASKPASS_SETUP).is_some();
            match key_in_question(question) {
                Some(file) => ask_for_login(host, file, sets_up)?,
                None if sets_up => ask_for_setup(question)?,
                // This is about the server, such as its key or a password. A test does not
                // ask for that, and the server may have chosen the words.
                None => return Ok(false),
            }
        }
        _ => ask_for_openssh(short(question.trim()), only_informs)?,
    };
    give(answer)
}

/// Hands the answer over to OpenSSH. Returns whether there is one.
fn give(answer: Option<Zeroizing<Vec<u8>>>) -> Result<bool> {
    let Some(answer) = answer else {
        return Ok(false);
    };
    write_stdout(&answer)?;
    write_stdout(b"\n")?;
    Ok(true)
}

fn ask_for_openssh(question: String, only_informs: bool) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if let Some(answer) = simulated_answer() {
        return Ok((!answer.is_empty()).then(|| Zeroizing::new(answer)));
    }
    #[cfg(unix)]
    if let Some(terminal) = std::env::var_os(ASKPASS_TERMINAL) {
        let mut terminal = Tty::open(terminal.as_ref())?;
        // Another program may have begun to read there since the agent chose it.
        ensure!(!terminal.is_busy(), "the terminal is in use");
        if only_informs {
            terminal.show(&format!("\n{question}\n"))?;
            return Ok(Some(Zeroizing::default()));
        }
        let answer = terminal.ask(
            &format!("\n{question} "),
            true,
            PATIENCE,
            &AtomicBool::new(false),
        )?;
        return Ok(answer.map(|text| Zeroizing::new(text.as_bytes().to_vec())));
    }
    let prompt = if only_informs {
        Prompt::Touch(question)
    } else {
        Prompt::Pin(question)
    };
    #[cfg(unix)]
    if let Some(socket) = std::env::var_os(ASKPASS_WINDOW) {
        return window::ask(socket.as_ref(), &prompt);
    }
    ask_in_this_process(prompt)
}

/// Opens the window here, since OpenSSH ends this process after the touch.
#[cfg(feature = "gui")]
fn ask_in_this_process(prompt: Prompt) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let answer = crate::gui::prompt::run(&Paths::for_user()?, prompt)?;
    Ok(answer.map(|answer| Zeroizing::new(answer.as_bytes().to_vec())))
}

#[cfg(not(feature = "gui"))]
fn ask_in_this_process(_: Prompt) -> Result<Option<Zeroizing<Vec<u8>>>> {
    bail!("there is nowhere to ask")
}

/// The answer that a test gives in place of the user, so that no window opens.
/// An empty one refuses. Release builds always ask the user.
fn simulated_answer() -> Option<Vec<u8>> {
    if !cfg!(debug_assertions) {
        return None;
    }
    let answer = std::env::var_os("KEYMANAGER_TEST_ANSWER")?;
    Some(answer.into_encoded_bytes())
}

/// Whether a window can be opened.
pub fn has_window() -> bool {
    simulated_answer().is_some() || can_open_window()
}

/// Without the graphical interface there is no window to open.
#[cfg(not(feature = "gui"))]
fn can_open_window() -> bool {
    false
}

fn open_window(prompt: &Prompt) -> Result<Child> {
    let mut child = crate::program::again()?
        .args(["agent", "ask"])
        // OpenSSH may have started this process to get an answer. With these, the new one
        // would answer too, instead of opening the window.
        .env_remove(ASKPASS_MARKER)
        .env_remove(ASKPASS_HOST)
        .env_remove(ASKPASS_SETUP)
        .env_remove(ASKPASS_WINDOW)
        .stdout(Stdio::piped())
        .logged()
        .input(Input::Data)
        .spawn()
        .context("cannot open a window")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&serde_json::to_vec(prompt)?)?;
    }
    Ok(child)
}

/// A window that closes together with this value.
struct Notice(Arc<Mutex<Child>>);

impl Drop for Notice {
    fn drop(&mut self) {
        close(&self.0);
    }
}

/// Ends the program of a window that we have opened.
fn close(window: &Mutex<Child>) {
    let mut window = lock(window);
    // Does nothing if it has ended already.
    let _ = window.kill();
    let _ = window.wait();
}

/// How often to look for the answer of a window.
const LOOK: Duration = Duration::from_millis(50);

/// The exit code of a window that the user closed without an answer.
const REFUSAL: i32 = 1;

/// Waits for the answer of a window, and closes it if the question is `withdrawn`.
fn wait_for_answer(
    mut window: Child,
    withdrawn: &AtomicBool,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    while window.try_wait()?.is_none() {
        if withdrawn.load(Ordering::SeqCst) {
            close(&Mutex::new(window));
            return Ok(None);
        }
        std::thread::sleep(LOOK);
    }
    // An answer is so short that the window did not have to wait for us.
    let output = window.wait_with_output()?;
    let answer = Zeroizing::new(output.stdout);
    match output.status.code() {
        Some(0) => Ok(Some(answer)),
        Some(REFUSAL) => Ok(None),
        // For example, no window appeared, or it was ended by force.
        _ => bail!("the window with the question failed"),
    }
}

/// Asks in a new window. Returns the answer, or `None` when the user refuses.
fn ask_in_window(prompt: &Prompt, withdrawn: &AtomicBool) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if let Some(answer) = simulated_answer() {
        return Ok((!answer.is_empty()).then(|| Zeroizing::new(answer)));
    }
    #[cfg(unix)]
    if let Some(socket) = std::env::var_os(ASKPASS_WINDOW) {
        return window::ask(socket.as_ref(), prompt);
    }
    wait_for_answer(open_window(prompt)?, withdrawn)
}

/// What a question is about. The user should recognise it at first glance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Subject {
    Ssh,
    OpenPgp,
    Certificate,
    /// An OpenPGP card.
    Card,
    /// A security key for SSH.
    SecurityKey,
}

impl Subject {
    /// The word that stands out in a question.
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Ssh | Self::SecurityKey => "SSH",
            Self::OpenPgp => "OpenPGP",
            Self::Certificate => "Certificate",
            Self::Card => "Card",
        }
    }

    /// What to call the key in a sentence.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Ssh => "SSH key",
            Self::OpenPgp | Self::Card => "OpenPGP key",
            Self::Certificate => "certificate",
            Self::SecurityKey => "security key",
        }
    }

    /// Of the key in this request. An older agent does not tell the kind, but what
    /// the signature is for.
    fn of(request: &Request) -> Self {
        match (&request.card, request.kind, &request.purpose) {
            (Some(_), _, _) => Self::Card,
            (None, Some(KeyKind::OpenPgp), _)
            | (None, None, Purpose::OpenPgp | Purpose::OpenPgpDecrypt) => Self::OpenPgp,
            (None, Some(KeyKind::Ssh) | None, _) => Self::Ssh,
        }
    }

    /// The label of the field for the passphrase of this key.
    pub fn passphrase_label(self, key: &str) -> String {
        format!("Password of the {} {}", self.key(), short(key))
    }

    /// The same before the cursor in a terminal.
    pub fn passphrase_question(self, key: &str) -> String {
        format!("{}: ", self.passphrase_label(key))
    }
}

/// Name of the fingerprint among the facts of a question.
pub const FINGERPRINT: &str = "Fingerprint";

/// The words of a question, which are the same in a window and in a terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wording {
    pub subject: Subject,
    /// A short heading, which also names the window. Names of keys can be long, so
    /// they belong to the facts.
    pub title: String,
    /// What was wrong with the last answer.
    pub mistake: Option<&'static str>,
    /// What the key is needed for, below the title.
    pub action: String,
    /// More about the key and the program: a name and a value.
    pub facts: Vec<(&'static str, String)>,
    pub warning: Option<String>,
    /// What to type, if anything.
    pub field: String,
    pub button: String,
    /// Keeps the user from mistaking the question for another one.
    pub note: Option<&'static str>,
}

/// What a signature is for, as a line of its own.
fn describe_action(subject: Subject, purpose: &Purpose, host: Option<&str>) -> String {
    let is_openpgp = subject == Subject::OpenPgp;
    match (purpose, host) {
        (Purpose::Login(user), Some(host)) => {
            format!("Log in to {} as {}", short(host), short(user))
        }
        // The name of the host is not known here, so nothing is claimed about it.
        (Purpose::Login(user), None) => {
            format!("Log in to an SSH server as {}", short(user))
        }
        (Purpose::Signature(name), _) if name == "git" => "Sign for git".to_owned(),
        (Purpose::Signature(name), _) => {
            format!("Make an SSH signature for `{}`", short(name))
        }
        // The badge says the rest.
        (Purpose::OpenPgp, _) if is_openpgp => "Make a signature".to_owned(),
        (Purpose::OpenPgpDecrypt, _) if is_openpgp => "Open a message".to_owned(),
        (Purpose::OpenPgp, _) => "Make an OpenPGP signature".to_owned(),
        (Purpose::OpenPgpDecrypt, _) => "Open an OpenPGP message".to_owned(),
        (Purpose::Unknown, _) => "Sign data of an unknown kind".to_owned(),
    }
}

/// Writes a path below the home directory in the short way.
fn short_path(path: &str) -> String {
    let paths = Paths::for_user().ok();
    let rest = paths.and_then(|paths| {
        let rest = Path::new(path).strip_prefix(paths.home()).ok()?;
        Some(Path::new("~").join(rest).display().to_string())
    });
    short(&rest.unwrap_or_else(|| path.to_owned()))
}

/// Which password is not meant, where the user could easily mistake it.
fn passphrase_note(purpose: &Purpose) -> Option<&'static str> {
    match purpose {
        Purpose::Login(_) => Some("Not the password of the server."),
        Purpose::Signature(name) if name == "git" => Some("Not the password of your git account."),
        _ => None,
    }
}

impl Wording {
    fn facts(request: &Request) -> Vec<(&'static str, String)> {
        let mut facts = vec![
            ("Key", Self::key_name(request)),
            (FINGERPRINT, request.fingerprint.clone()),
        ];
        let program = request.program.as_deref().map(short);
        let program = program.unwrap_or_else(|| "a program without a known name".to_owned());
        facts.push(("Asked by", program));
        if request.forwarded {
            let place = "another computer, through a forwarded connection";
            facts.push(("From", place.to_owned()));
        }
        facts
    }

    /// The file comes first, since the user chose its name. The comment can say
    /// anything.
    fn key_name(request: &Request) -> String {
        let comment = short(&request.key);
        match &request.file {
            None => comment,
            Some(file) if comment.is_empty() || request.key == *file => short_path(file),
            Some(file) => format!("{} ({comment})", short_path(file)),
        }
    }

    fn warning(request: &Request) -> Option<String> {
        let outdated = match &request.purpose {
            Purpose::OpenPgp => Outdated::sha1_dsa(),
            _ => Outdated::sha1_login(),
        };
        request.sha1.then(|| outdated.to_string())
    }

    /// Asks whether a key may be used.
    pub fn approval(request: &Request) -> Self {
        let subject = Subject::of(request);
        Self {
            subject,
            title: format!("Allow the use of your {}?", subject.key()),
            mistake: None,
            action: describe_action(subject, &request.purpose, request.host.as_deref()),
            facts: Self::facts(request),
            warning: Self::warning(request),
            field: String::new(),
            button: format!("Allow {}", duration(request)),
            note: Some(
                "Any program can choose its name. Refuse if you did not just start something that \
                 uses this key.",
            ),
        }
    }

    /// Asks for the passphrase or PIN of a key in the agent.
    pub fn unlocking(request: &Request, wrong: bool) -> Self {
        let subject = Subject::of(request);
        let action = describe_action(subject, &request.purpose, request.host.as_deref());
        let facts = Self::facts(request);
        let mut words = match &request.card {
            Some(card) => Self::pin(action, facts, card),
            None => Self::secret(subject, action, facts, &request.purpose),
        };
        words.warning = Self::warning(request);
        words.mistake = wrong.then_some(match request.card {
            Some(_) => "That was not the right PIN.",
            None => WRONG_PASSPHRASE,
        });
        words
    }

    /// Asks for the passphrase of a key that one of our programs needs.
    #[cfg(feature = "gui")]
    fn passphrase(key: &KeyUse) -> Self {
        let action = describe_action(key.subject, &key.purpose, None);
        Self::secret(key.subject, action, key.facts(), &key.purpose)
    }

    /// Asks for the passphrase of a key that shall log in to a host.
    #[cfg(feature = "gui")]
    fn login_test(test: &LoginTest) -> Self {
        let host = short(&test.host);
        let action = if test.sets_up {
            format!("Log in to {host}")
        } else {
            format!("Test the login to {host}")
        };
        let facts = vec![("Key", short_path(&test.file))];
        let purpose = Purpose::Login(String::new());
        let mut words = Self::secret(Subject::Ssh, action, facts, &purpose);
        words.mistake = test.wrong.then_some(WRONG_PASSPHRASE);
        words
    }

    /// Asks whether this is the right server.
    #[cfg(feature = "gui")]
    fn server_key(key: &ServerKey) -> Self {
        let mut facts = vec![
            ("Server", short(&key.host)),
            (FINGERPRINT, short(&key.fingerprint)),
        ];
        if !key.more.is_empty() {
            facts.push(("OpenSSH says", short(&key.more)));
        }
        Self {
            subject: Subject::Ssh,
            title: "Is this the right server?".to_owned(),
            mistake: None,
            action: "OpenSSH does not know this server yet".to_owned(),
            facts,
            warning: None,
            field: String::new(),
            button: "Trust this server".to_owned(),
            note: Some(
                "Compare the fingerprint with the one that the administrator gave you, or that \
                 ssh-keygen -lf shows on the server for its key in /etc/ssh. If they differ, \
                 somebody may be between you and the server.",
            ),
        }
    }

    /// Asks what a server wants to know.
    #[cfg(feature = "gui")]
    fn server(question: &ServerQuestion) -> Self {
        let text = question.question.trim_end_matches([':', ' ']);
        let is_password = text.to_lowercase().ends_with("password");
        let (field, note) = if is_password {
            (
                "Password of the server",
                "Not the password of a key. The password goes only to the server, and is not \
                 saved.",
            )
        } else {
            (
                "Answer",
                "Your answer goes only to the server, and is not saved.",
            )
        };
        Self {
            subject: Subject::Ssh,
            title: "The server asks".to_owned(),
            mistake: question
                .again
                .then_some("The server did not accept that. Try again."),
            action: "Log in to install the key".to_owned(),
            facts: vec![("Question", short(&question.question))],
            warning: None,
            field: field.to_owned(),
            button: "Continue".to_owned(),
            note: Some(note),
        }
    }

    /// Asks whether our commands may run.
    #[cfg(feature = "gui")]
    fn commands(host: &str) -> Self {
        Self {
            subject: Subject::Ssh,
            title: "Run commands on this server?".to_owned(),
            mistake: None,
            action: "Installing the key needs a few commands there".to_owned(),
            facts: vec![("Server", short(host))],
            warning: Some(
                "The server does not tell whether the key that logs in may run only one command. \
                 If so, that command would run now instead of ours."
                    .to_owned(),
            ),
            field: String::new(),
            button: "Go on".to_owned(),
            note: None,
        }
    }

    /// Asks for the PIN of the card that has a key which one of our programs needs.
    #[cfg(feature = "gui")]
    fn card_pin(key: &KeyUse, card: &CardPin) -> Self {
        let action = describe_action(Subject::Card, &key.purpose, None);
        Self::pin(action, key.facts(), card)
    }

    fn secret(
        subject: Subject,
        action: String,
        facts: Vec<(&'static str, String)>,
        purpose: &Purpose,
    ) -> Self {
        Self {
            subject,
            title: format!("Unlock your {}", subject.key()),
            mistake: None,
            action,
            facts,
            warning: None,
            field: "Key password".to_owned(),
            button: "Unlock".to_owned(),
            note: passphrase_note(purpose),
        }
    }

    fn pin(action: String, mut facts: Vec<(&'static str, String)>, card: &CardPin) -> Self {
        let left = km_hardware::card::tries(card.tries);
        facts.push(("Card", format!("{} ({left})", short(&card.name))));
        Self {
            subject: Subject::Card,
            title: "Unlock your card".to_owned(),
            mistake: None,
            action,
            facts,
            warning: None,
            field: "User PIN of the card".to_owned(),
            button: "Unlock".to_owned(),
            note: None,
        }
    }

    /// Asks for the PIN of a security key, with the words of OpenSSH.
    #[cfg(feature = "gui")]
    fn security_key_pin(question: &str) -> Self {
        Self {
            subject: Subject::SecurityKey,
            title: "Unlock your security key".to_owned(),
            mistake: None,
            action: "Use an SSH key on your security key".to_owned(),
            facts: vec![("OpenSSH asks", short(question))],
            warning: None,
            field: "PIN of the security key".to_owned(),
            button: "Continue".to_owned(),
            note: Some("After 8 wrong PINs in total, a security key blocks itself."),
        }
    }

    /// Tells the user to touch a device.
    #[cfg(feature = "gui")]
    fn touch(subject: Subject, action: &str, fact: (&'static str, String)) -> Self {
        let device = if subject == Subject::Card {
            "card"
        } else {
            "security key"
        };
        Self {
            subject,
            title: format!("Touch your {device}"),
            mistake: None,
            action: action.to_owned(),
            facts: vec![fact],
            warning: None,
            field: String::new(),
            button: "Close".to_owned(),
            note: Some("This window closes by itself after the touch."),
        }
    }

    /// All but the last line of a question in a terminal.
    fn in_terminal(&self) -> String {
        // Seen at first glance, like the badge in the window.
        let mut text = format!("\n[{}] {}\n", self.subject.badge(), self.title);
        let mut add = |line: &str| {
            text.push_str(line);
            text.push('\n');
        };
        add(&format!("  {}", self.action));
        for (name, value) in &self.facts {
            add(&format!("  {name}: {value}"));
        }
        for line in [self.warning.as_deref(), self.mistake, self.note]
            .into_iter()
            .flatten()
        {
            add(line);
        }
        text
    }
}

/// How long a yes holds, for the text of a question.
pub fn duration(request: &Request) -> String {
    match request.remember {
        None => "this time".to_owned(),
        Some(time) if is_until_forgotten(time) => "until the key is forgotten".to_owned(),
        Some(time) => format!("for {}", crate::dates::span(time)),
    }
}

/// Time to answer in a terminal. The window waits as long.
#[cfg(unix)]
const PATIENCE: Duration = Duration::from_secs(120);

/// The person at the terminal or the desktop.
pub struct User {
    /// Whether to ask in the terminal of this program, while it is in front there.
    pub terminal: bool,
    /// Another terminal that the user chose for questions.
    #[cfg(unix)]
    pub chosen: Mutex<Option<Chosen>>,
    /// The questions that are open now.
    pub open: Open,
    /// Where the answers are recorded.
    pub paths: Paths,
}

/// The questions of an agent that the user has not answered yet.
#[derive(Default)]
pub struct Open {
    /// Set when nobody waits for the answer any more. There is one question at a
    /// time.
    question: Mutex<Option<Arc<AtomicBool>>>,
    /// The window that tells the user to touch a card.
    notice: Mutex<Option<Arc<Mutex<Child>>>>,
    /// Whether the agent ends.
    over: AtomicBool,
}

/// How long the agent waits at its end for a question to disappear. A terminal
/// notices it within a quarter of a second.
const ENDING: Duration = Duration::from_secs(1);

impl Open {
    /// Asks something that can be taken back.
    fn ask<T>(&self, ask: impl FnOnce(&AtomicBool) -> T) -> T {
        let withdrawn = Arc::new(AtomicBool::new(false));
        *lock(&self.question) = Some(Arc::clone(&withdrawn));
        if self.over.load(Ordering::SeqCst) {
            withdrawn.store(true, Ordering::SeqCst);
        }
        let answer = ask(&withdrawn);
        *lock(&self.question) = None;
        answer
    }

    fn withdraw(&self) {
        if let Some(withdrawn) = &*lock(&self.question) {
            withdrawn.store(true, Ordering::SeqCst);
        }
    }

    fn end(&self) {
        self.over.store(true, Ordering::SeqCst);
        self.withdraw();
        if let Some(window) = lock(&self.notice).take() {
            close(&window);
        }
        let start = Instant::now();
        while lock(&self.question).is_some() && start.elapsed() < ENDING {
            std::thread::sleep(LOOK);
        }
    }
}

/// Where to ask.
#[cfg_attr(windows, derive(Clone, Copy))]
enum Place {
    /// In the terminal of this program.
    Here,
    /// In a terminal that need not be that of this program. Its name follows.
    #[cfg(unix)]
    Terminal(Tty, PathBuf),
    Window,
}

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

impl User {
    /// Finds out where to ask, or `None` if nobody can be asked.
    fn place(&self) -> Option<Place> {
        // The user can move the agent there and back at any time.
        #[cfg(unix)]
        let in_background = km_platform::tty::in_background();
        #[cfg(not(unix))]
        let in_background = false;
        if self.terminal && !in_background {
            #[cfg(unix)]
            if let Some(path) = km_platform::tty::current()
                && let Ok(terminal) = Tty::open(&path)
                && !terminal.is_busy()
            {
                return Some(Place::Terminal(terminal, path));
            }
            // For example, the terminal belongs to the user before `su`.
            return Some(Place::Here);
        }
        #[cfg(unix)]
        {
            let mut chosen = lock(&self.chosen);
            // The user said so, perhaps because the desktop is out of sight.
            match chosen.as_ref().map(|c| (c.open(), c.path())) {
                Some((Ok(terminal), path)) if !terminal.is_busy() => {
                    return Some(Place::Terminal(terminal, path.to_owned()));
                }
                // It was closed. Its name may go to another one.
                Some((Err(_), _)) => *chosen = None,
                // A busy one may be free again at the next question.
                Some((Ok(_), _)) | None => {}
            }
        }
        has_window().then_some(Place::Window)
    }

    fn ask_to_approve(&self, place: Place, request: &Request) -> Result<bool> {
        let words = Wording::approval(request);
        let text = format!("{}{}? [y/N] ", words.in_terminal(), words.button);
        let is_yes = |answer: &str| matches!(answer.trim(), "y" | "Y" | "yes");
        match place {
            Place::Here => {
                crate::messages::ask(&text);
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                Ok(is_yes(&answer))
            }
            #[cfg(unix)]
            Place::Terminal(mut terminal, _) => {
                let ask = |withdrawn: &_| terminal.ask(&text, false, PATIENCE, withdrawn);
                let answer = self.open.ask(ask)?;
                Ok(answer.is_some_and(|answer| is_yes(&answer)))
            }
            Place::Window => {
                let prompt = Prompt::Approve(request.clone());
                let answer = self.open.ask(|w| ask_in_window(&prompt, w))?;
                Ok(answer.is_some())
            }
        }
    }

    fn ask_for_passphrase(
        &self,
        place: Place,
        request: &Request,
        wrong: bool,
    ) -> Result<Option<SecretString>> {
        let words = Wording::unlocking(request, wrong);
        let text = format!("{}{}: ", words.in_terminal(), words.field);
        let answer = match place {
            Place::Here => Zeroizing::new(rpassword::prompt_password(text)?),
            #[cfg(unix)]
            Place::Terminal(mut terminal, _) => {
                let ask = |withdrawn: &_| terminal.ask(&text, true, PATIENCE, withdrawn);
                match self.open.ask(ask)? {
                    Some(answer) => answer,
                    None => return Ok(None),
                }
            }
            Place::Window => {
                let request = request.clone();
                let prompt = Prompt::Unlock { request, wrong };
                let Some(answer) = self.open.ask(|w| ask_in_window(&prompt, w))? else {
                    return Ok(None);
                };
                Zeroizing::new(std::str::from_utf8(&answer)?.to_owned())
            }
        };
        // An empty line is a refusal, as nothing is protected by an empty answer.
        Ok((!answer.is_empty()).then(|| SecretString::from(answer.as_str())))
    }

    /// Asks at the right place.
    fn ask<T>(&self, ask: impl FnOnce(Place) -> Result<T>) -> Result<T, CannotAsk> {
        let place = self.place().ok_or(CannotAsk::Nowhere)?;
        ask(place).map_err(|_| CannotAsk::Failed)
    }

    fn record(&self, request: &Request, action: &str) {
        let purpose = request.purpose.to_string();
        let subject = format!("{}, to {}", short(&request.key), short(&purpose));
        crate::activity::record(&self.paths, action, &subject);
    }
}

/// What the log says when the user did not agree or did not answer.
const REFUSED: &str = "Refused the use of a key";

/// The same when the user was not asked.
const fn unasked(reason: CannotAsk) -> &'static str {
    match reason {
        CannotAsk::Nowhere => "Refused the use of a key, since nobody could be asked",
        CannotAsk::Failed => "Refused the use of a key, since the question could not be shown",
    }
}

/// What the log says when a server accepts, or `gpg` wants, no better signature.
const SIGNED_WITH_SHA1: &str = "Used an outdated SHA-1 signature";

impl Approver for User {
    fn approve(&self, request: &Request) -> Result<bool, CannotAsk> {
        let answer = self.ask(|place| self.ask_to_approve(place, request));
        let action = match answer {
            Ok(true) => "Allowed the use of a key",
            Ok(false) => REFUSED,
            Err(reason) => unasked(reason),
        };
        self.record(request, action);
        answer
    }

    fn passphrase(
        &self,
        request: &Request,
        wrong: bool,
    ) -> Result<Option<SecretString>, CannotAsk> {
        let answer = self.ask(|place| self.ask_for_passphrase(place, request, wrong));
        match &answer {
            Ok(Some(_)) => {}
            Ok(None) => self.record(request, REFUSED),
            Err(reason) => self.record(request, unasked(*reason)),
        }
        answer
    }

    fn unlocked(&self, request: &Request, success: bool) {
        let action = if success {
            "Unlocked a key"
        } else {
            "Could not unlock a key"
        };
        self.record(request, action);
    }

    fn can_ask(&self) -> bool {
        self.place().is_some()
    }

    fn touch_now(&self, key: &str) -> Box<dyn Send> {
        let key = short(key);
        let text = format!("Touch the card with the key of {key} now if it blinks.");
        match self.place() {
            None => {}
            Some(Place::Here) => crate::messages::tell(&text),
            #[cfg(unix)]
            Some(Place::Terminal(mut terminal, _)) => {
                let _ = terminal.show(&format!("\n{text}\n"));
            }
            Some(Place::Window) if simulated_answer().is_some() => {}
            Some(Place::Window) => {
                if let Ok(window) = open_window(&Prompt::TouchCard(key)) {
                    let window = Arc::new(Mutex::new(window));
                    *lock(&self.open.notice) = Some(Arc::clone(&window));
                    return Box::new(Notice(window));
                }
            }
        }
        Box::new(())
    }

    fn device_prompts(&self) -> Vec<(OsString, OsString)> {
        let nobody = || vec![("SSH_ASKPASS_REQUIRE".into(), "never".into())];
        let (Some(place), Ok(program)) = (self.place(), crate::program::path()) else {
            return nobody();
        };
        let variables = vec![
            ("SSH_ASKPASS_REQUIRE".into(), "force".into()),
            ("SSH_ASKPASS".into(), program.into()),
            (ASKPASS_MARKER.into(), "1".into()),
        ];
        #[cfg(unix)]
        let variables = {
            let terminal = match place {
                Place::Window => return variables,
                Place::Here => km_platform::tty::current(),
                Place::Terminal(_, path) => Some(path),
            };
            let Some(terminal) = terminal else {
                return nobody();
            };
            let mut variables = variables;
            variables.push((ASKPASS_TERMINAL.into(), terminal.into()));
            variables
        };
        #[cfg(not(unix))]
        if matches!(place, Place::Here) {
            return nobody();
        }
        variables
    }

    #[cfg(unix)]
    fn use_terminal(&self, terminal: Option<PathBuf>) -> Result<(), String> {
        let describe = |path: &PathBuf, error| format!("cannot ask in {}: {error}", path.display());
        let chosen = terminal
            .map(|path| Chosen::new(&path).map_err(|error| describe(&path, error)))
            .transpose()?;
        *lock(&self.chosen) = chosen;
        Ok(())
    }

    #[cfg(unix)]
    fn leave_terminal(&self, terminal: &Path) {
        let is_same = |chosen: &mut Chosen| chosen.path() == terminal;
        drop(lock(&self.chosen).take_if(is_same));
    }

    fn signed_with_sha1(&self, key: &str, purpose: &Purpose) {
        let subject = format!("{}, to {}", short(key), short(&purpose.to_string()));
        crate::activity::record(&self.paths, SIGNED_WITH_SHA1, &subject);
    }

    fn withdraw(&self) {
        self.open.withdraw();
    }

    fn end(&self) {
        self.open.end();
    }
}

/// Whether there is a terminal, even if all of our streams lead elsewhere, as
/// they do when git starts us.
pub fn has_terminal() -> bool {
    if cfg!(unix) {
        std::fs::File::open("/dev/tty").is_ok()
    } else {
        std::io::stderr().is_terminal()
    }
}

/// Whether to ask in the terminal. Set `KEYMANAGER_PROMPT=window` to leave it
/// alone.
fn may_use_terminal() -> bool {
    let window_only = std::env::var_os("KEYMANAGER_PROMPT").is_some_and(|v| v == "window");
    !window_only && has_terminal()
}

/// Asks in the terminal or in a window. `None` means that neither is there.
fn secret(text: &str, prompt: &Prompt) -> Result<Option<SecretString>> {
    if may_use_terminal() {
        return Ok(Some(rpassword::prompt_password(text)?.into()));
    }
    if !has_window() {
        return Ok(None);
    }
    let answer = ask_in_window(prompt, &AtomicBool::new(false))?.context("cancelled")?;
    Ok(Some(std::str::from_utf8(&answer)?.into()))
}

/// Asks for the passphrase of a key while standard input is in use.
pub fn passphrase(key: KeyUse) -> Result<SecretString> {
    let text = key.subject.passphrase_question(&key.name);
    let name = short(&key.name);
    secret(&text, &Prompt::Passphrase(key))?.with_context(|| {
        format!(
            "the key of {name} needs a password, and there is nowhere to ask for it; add the \
             key to the agent first with `keymanager agent add`"
        )
    })
}

/// Names a card, and tells how many tries are left.
fn describe_pin(card: &CardPin) -> String {
    let left = km_hardware::card::tries(card.tries);
    format!("PIN of the card {} ({left})", short(&card.name))
}

/// Asks for the PIN of the card that has a key, while standard input is in use.
pub fn pin(key: KeyUse, card: &CardPin) -> Result<SecretString> {
    let prompt = Prompt::CardPin {
        key,
        card: card.clone(),
    };
    secret(&format!("{}: ", describe_pin(card)), &prompt)?.with_context(|| {
        format!(
            "the card {} needs its PIN, and there is nowhere to ask for it",
            printable(&card.name)
        )
    })
}

/// Shows a text where the user sees it, while the other streams are in use.
pub fn notice(text: &str) {
    let terminal = std::fs::OpenOptions::new().write(true).open("/dev/tty");
    match terminal.ok().filter(|_| cfg!(unix) && may_use_terminal()) {
        Some(mut terminal) => {
            let _ = writeln!(terminal, "{text}");
        }
        None => crate::messages::tell(text),
    }
}

#[cfg(test)]
mod wording_tests {
    use super::*;

    #[test]
    fn only_a_passphrase_is_asked_for_during_a_test() {
        let question = "Enter passphrase for key '/home/me/.ssh/it's mine': ";
        assert_eq!(key_in_question(question), Some("/home/me/.ssh/it's mine"));
        for question in [
            "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
            "me@server's password: ",
            "(me@server) Enter passphrase for key '/home/me/.ssh/id': ",
        ] {
            assert_eq!(key_in_question(question), None, "{question}");
        }
    }

    fn request(purpose: Purpose) -> Request {
        Request {
            key: "me@laptop".to_owned(),
            fingerprint: "SHA256:abc".to_owned(),
            purpose,
            host: None,
            program: Some("ssh".to_owned()),
            forwarded: false,
            remember: None,
            card: None,
            kind: Some(KeyKind::Ssh),
            file: Some("/keys/id_work".to_owned()),
            sha1: false,
        }
    }

    fn login() -> Purpose {
        Purpose::Login("me".to_owned())
    }

    #[test]
    fn question_for_an_ssh_key_says_everything_once() {
        let words = Wording::unlocking(&request(login()), false);
        assert_eq!(words.title, "Unlock your SSH key");
        assert_eq!(words.field, "Key password");
        assert_eq!(words.button, "Unlock");
        assert_eq!(
            words.in_terminal(),
            "\n[SSH] Unlock your SSH key\n  Log in to an SSH server as me\n  \
             Key: /keys/id_work (me@laptop)\n  Fingerprint: SHA256:abc\n  \
             Asked by: ssh\nNot the password of the server.\n"
        );
    }

    #[test]
    fn question_for_an_openpgp_key_says_everything_once() {
        let request = Request {
            kind: Some(KeyKind::OpenPgp),
            file: None,
            program: Some("gpg".to_owned()),
            ..request(Purpose::OpenPgp)
        };
        assert_eq!(
            Wording::unlocking(&request, false).in_terminal(),
            "\n[OpenPGP] Unlock your OpenPGP key\n  Make a signature\n  Key: me@laptop\n  \
             Fingerprint: SHA256:abc\n  Asked by: gpg\n"
        );
    }

    #[cfg(feature = "gui")]
    #[test]
    fn long_name_of_a_key_is_a_fact_and_no_title() {
        let name = "Somebody (signing and encryption) <somebody@example.org>";
        let key = KeyUse {
            subject: Subject::OpenPgp,
            name: name.to_owned(),
            fingerprint: "ABCD".to_owned(),
            purpose: Purpose::OpenPgp,
        };
        let words = Wording::passphrase(&key);
        assert_eq!(words.title, "Unlock your OpenPGP key");
        assert_eq!(words.action, "Make a signature");
        assert_eq!(
            words.facts,
            [("Key", name.to_owned()), (FINGERPRINT, "ABCD".to_owned())]
        );
    }

    #[test]
    fn long_names_from_others_do_not_hide_the_question() {
        let long = |end: &str| format!("{}{end}", "a".repeat(100_000));
        for purpose in [Purpose::Login(long("user")), Purpose::Signature(long("n"))] {
            let request = Request {
                key: long("key"),
                host: Some(long("host")),
                program: Some(long("program")),
                file: Some(long("file")),
                card: Some(CardPin {
                    name: long("card"),
                    tries: 3,
                }),
                ..request(purpose)
            };
            for words in [
                Wording::approval(&request),
                Wording::unlocking(&request, true),
            ] {
                let text = words.in_terminal();
                assert!(text.chars().count() < 2_000, "{}", text.len());
                assert!(text.contains(" more characters] a"), "{text}");
                assert!(text.contains("aprogram\n"), "{text}");
            }
        }
        let label = Subject::Ssh.passphrase_label(&long("key"));
        assert!(label.len() < 200, "{}", label.len());
        // Nothing is left out where that would save nothing.
        let usual = "b".repeat(SHOWN.0 + SHOWN.1);
        assert_eq!(short(&usual), usual);
    }

    #[test]
    fn question_without_a_secret_starts_with_its_title() {
        let text = Wording::approval(&request(login())).in_terminal();
        let start = "\n[SSH] Allow the use of your SSH key?\n  Log in to an SSH server as me\n";
        assert!(text.starts_with(start), "{text}");
    }

    #[test]
    fn key_without_a_comment_is_named_by_its_file() {
        let mut request = request(login());
        request.key = String::new();
        assert_eq!(Wording::key_name(&request), "/keys/id_work");
    }

    #[test]
    fn host_is_named_only_if_it_is_known() {
        let mut request = request(login());
        assert_eq!(
            Wording::approval(&request).action,
            "Log in to an SSH server as me"
        );
        request.host = Some("server.example.org".to_owned());
        assert_eq!(
            Wording::approval(&request).action,
            "Log in to server.example.org as me"
        );
    }

    #[test]
    fn signing_for_git_is_no_login() {
        let request = request(Purpose::Signature("git".to_owned()));
        let words = Wording::unlocking(&request, false);
        assert_eq!(words.action, "Sign for git");
        assert!(!words.note.unwrap().contains("server"));
        assert_eq!(words.title, "Unlock your SSH key");
    }

    #[test]
    fn openpgp_key_that_logs_in_is_not_called_an_ssh_key() {
        let request = Request {
            kind: Some(KeyKind::OpenPgp),
            file: None,
            ..request(login())
        };
        let words = Wording::unlocking(&request, false);
        assert_eq!(words.title, "Unlock your OpenPGP key");
        assert_eq!(words.action, "Log in to an SSH server as me");
    }

    #[test]
    fn question_of_an_older_agent_is_understood() {
        let text = r#"{"Unlock":{"request":{"key":"Me","fingerprint":"AB","purpose":"open-pgp",
            "program":null,"forwarded":false,"remember":null},"wrong":true}}"#;
        let Prompt::Unlock { request, wrong } = serde_json::from_str(text).unwrap() else {
            panic!("another question");
        };
        let words = Wording::unlocking(&request, wrong);
        assert_eq!(words.title, "Unlock your OpenPGP key");
        assert!(words.mistake.is_some());
        assert_eq!(words.warning, None);
    }

    #[test]
    fn question_for_an_old_server_warns() {
        let request = Request {
            sha1: true,
            ..request(login())
        };
        for words in [
            Wording::approval(&request),
            Wording::unlocking(&request, false),
        ] {
            let text = words.in_terminal();
            assert!(text.contains("WARNING: outdated and insecure"), "{text}");
            assert!(text.contains("SSH server accepts"), "{text}");
        }
    }

    #[test]
    fn question_for_an_old_dsa_key_warns_of_the_key() {
        let request = Request {
            sha1: true,
            kind: Some(KeyKind::OpenPgp),
            file: None,
            ..request(Purpose::OpenPgp)
        };
        for words in [
            Wording::approval(&request),
            Wording::unlocking(&request, false),
        ] {
            let warning = words.warning.unwrap();
            assert!(warning.contains("DSA key"), "{warning}");
            assert!(warning.contains("`keymanager pgp generate`"), "{warning}");
            assert!(!warning.contains("server"), "{warning}");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::Command;

    /// `scripts/test-prompts.sh` is for people, so nobody else would notice.
    #[test]
    fn samples_for_the_windows_are_complete_questions() {
        let script = include_str!("../../../scripts/test-prompts.sh");
        let samples = script.split("question='").skip(1);
        let mut kinds = std::collections::BTreeSet::new();
        for sample in samples {
            let sample = sample.split('\'').next().unwrap();
            let prompt: Prompt = serde_json::from_str(sample).expect(sample);
            // Fields with a default may be missing in a question, but not here.
            let complete = serde_json::to_value(&prompt).unwrap();
            let sample: serde_json::Value = serde_json::from_str(sample).unwrap();
            assert_eq!(sample, complete);
            kinds.insert(match prompt {
                Prompt::Approve(_) => 0,
                Prompt::Passphrase(_) => 1,
                Prompt::CardPin { .. } => 2,
                Prompt::Unlock { .. } => 3,
                Prompt::Pin(_) => 4,
                Prompt::Touch(_) => 5,
                Prompt::TouchCard(_) => 6,
                Prompt::LoginTest(_) => 7,
                Prompt::ServerKey(_) => 8,
                Prompt::Server(_) => 9,
                Prompt::Commands(_) => 10,
            });
        }
        assert_eq!(kinds.len(), 11);
    }

    #[cfg(feature = "gui")]
    #[test]
    fn question_about_an_unknown_server_is_understood() {
        let question = "The authenticity of host 'web (192.0.2.1)' can't be established.\n\
            ED25519 key fingerprint is: SHA256:abc+/1.\n\
            This host key is known by the following other names/addresses:\n    \
            ~/.ssh/known_hosts:3: old\n\
            Are you sure you want to continue connecting (yes/no/[fingerprint])? ";
        let key = server_key_in(question).unwrap();
        assert_eq!(key.host, "web (192.0.2.1)");
        assert_eq!(key.fingerprint, "SHA256:abc+/1");
        assert!(key.more.contains("~/.ssh/known_hosts:3: old"));
        assert!(!key.more.contains("SHA256"));

        let plain = "This key is not known by any other names.";
        let lines: Vec<_> = question.lines().collect();
        let question = [lines[0], lines[1], plain, lines[4]].join("\n");
        assert_eq!(server_key_in(&question).unwrap().more, "");

        // Nobody can agree to what we do not understand.
        for other in [
            "Continue anyway (yes/no)?",
            &question.replace("SHA256", "MD5"),
        ] {
            assert!(server_key_in(other).is_none(), "{other}");
        }
    }

    #[test]
    fn window_closes_when_its_question_is_taken_back() {
        let open = Arc::new(Open::default());
        // Stands in for a window that nobody answers.
        let window = Command::new("sleep").arg("60").spawn().unwrap();
        let start = Instant::now();
        let asking = {
            let open = Arc::clone(&open);
            std::thread::spawn(move || open.ask(|withdrawn| wait_for_answer(window, withdrawn)))
        };
        while lock(&open.question).is_none() {
            std::thread::yield_now();
        }
        open.end();
        // The agent ends only after the window.
        assert!(lock(&open.question).is_none());
        assert!(asking.join().unwrap().unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn answer_of_a_window_is_read_after_its_end() {
        let window = |line: &str| {
            let mut shell = Command::new("sh");
            let shell = shell.args(["-c", line]).stdout(Stdio::piped());
            wait_for_answer(shell.spawn().unwrap(), &AtomicBool::new(false))
        };
        let answer = window("printf secret").unwrap();
        assert_eq!(answer.unwrap().as_slice(), b"secret");
        assert!(window("exit 1").unwrap().is_none());
        // The user has not refused in these cases.
        for failure in ["exit 2", "exit 101", "kill -9 $$"] {
            assert!(window(failure).is_err(), "{failure}");
        }
    }
}
