//! Asks the user from a program that has no window: in its terminal, or in a
//! small window of its own.

#[cfg(feature = "gui")]
use crate::gui::can_open_window;
use crate::messages::{printable, write_stdout};
#[cfg(not(feature = "gui"))]
use anyhow::bail;
#[cfg(unix)]
use anyhow::ensure;
use anyhow::{Context as _, Result};
use km_agent::policy::{Approver, CardPin, Purpose, Request, is_until_forgotten};
use km_hardware::fido::ASKPASS_MARKER;
use km_platform::paths::Paths;
#[cfg(unix)]
use km_platform::tty::{Chosen, Tty};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::io::{IsTerminal, Write as _};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// What to ask in a window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Prompt {
    /// Whether a key may be used.
    Approve(Request),
    /// The passphrase of the key with this name.
    Passphrase(String),
    /// The PIN of the card that has the key with this name.
    CardPin { key: String, card: CardPin },
    /// The passphrase of a key that the agent forgot, or the PIN of its card.
    Unlock {
        request: Request,
        /// Whether the answer before was wrong.
        wrong: bool,
    },
    /// The PIN of a security key, with the words of OpenSSH.
    Pin(String),
    /// Tells the user to touch the security key. OpenSSH closes the window.
    Touch(String),
    /// Tells the user to touch the card that has this key. The agent closes the
    /// window.
    TouchCard(String),
}

/// Names the terminal in which OpenSSH asks for our agent.
#[cfg(unix)]
const ASKPASS_TERMINAL: &str = "KEYMANAGER_ASKPASS_TERMINAL";

/// Answers `ssh-keygen` or the `ssh-agent` behind our agent, which start this
/// program again to ask for the PIN of a security key, or for a touch.
pub fn answer_openssh(question: &str) -> Result<bool> {
    let question = printable(question.trim());
    let only_informs = std::env::var_os("SSH_ASKPASS_PROMPT").is_some_and(|kind| kind == "none");
    let Some(answer) = ask_for_openssh(question, only_informs)? else {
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
    ask_in_this_process(if only_informs {
        Prompt::Touch(question)
    } else {
        Prompt::Pin(question)
    })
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
    let mut child = Command::new(std::env::current_exe()?)
        .args(["agent", "ask"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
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

/// Waits for the answer of a window, and closes it if the question is `withdrawn`.
fn wait_for_answer(mut window: Child, withdrawn: &AtomicBool) -> Result<Option<Vec<u8>>> {
    while window.try_wait()?.is_none() {
        if withdrawn.load(Ordering::SeqCst) {
            close(&Mutex::new(window));
            return Ok(None);
        }
        std::thread::sleep(LOOK);
    }
    // An answer is so short that the window did not have to wait for us.
    let output = window.wait_with_output()?;
    Ok(output.status.success().then_some(output.stdout))
}

/// Asks in a new window. Returns the answer, or `None` when the user refuses.
fn ask_in_window(prompt: &Prompt, withdrawn: &AtomicBool) -> Result<Option<Vec<u8>>> {
    if let Some(answer) = simulated_answer() {
        return Ok((!answer.is_empty()).then_some(answer));
    }
    wait_for_answer(open_window(prompt)?, withdrawn)
}

/// Describes a request in a sentence.
pub fn question(request: &Request) -> String {
    let program = request.program.as_deref().unwrap_or("A program");
    let place = if request.forwarded {
        " on another computer, through a forwarded connection,"
    } else {
        ""
    };
    let purpose = match (&request.purpose, &request.host) {
        (Purpose::Login(user), Some(host)) => format!("log in to {host} as {user}"),
        (purpose, _) => purpose.to_string(),
    };
    format!(
        "{}{place} wants to {}.",
        printable(program),
        printable(&purpose)
    )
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
    /// Whether to ask in the terminal of this program.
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
        if self.terminal {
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

    fn describe(request: &Request) -> String {
        format!(
            "\n{}\nKey: {}  {}\n",
            question(request),
            printable(&request.key),
            request.fingerprint
        )
    }

    fn ask_to_approve(&self, request: &Request) -> Result<bool> {
        let text = format!(
            "{}Allow {}? [y/N] ",
            Self::describe(request),
            duration(request)
        );
        let is_yes = |answer: &str| matches!(answer.trim(), "y" | "Y" | "yes");
        match self.place() {
            None => Ok(false),
            Some(Place::Here) => {
                eprint!("{text}");
                std::io::stderr().flush()?;
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                Ok(is_yes(&answer))
            }
            #[cfg(unix)]
            Some(Place::Terminal(mut terminal, _)) => {
                let ask = |withdrawn: &_| terminal.ask(&text, false, PATIENCE, withdrawn);
                let answer = self.open.ask(ask)?;
                Ok(answer.is_some_and(|answer| is_yes(&answer)))
            }
            Some(Place::Window) => {
                let prompt = Prompt::Approve(request.clone());
                let answer = self.open.ask(|w| ask_in_window(&prompt, w))?;
                Ok(answer.is_some())
            }
        }
    }

    fn ask_for_passphrase(&self, request: &Request, wrong: bool) -> Result<Option<SecretString>> {
        let (secret, name) = match &request.card {
            Some(card) => ("PIN", describe_pin(card)),
            None => ("passphrase", "Passphrase".to_owned()),
        };
        let wrong_text = if wrong {
            format!("Wrong {secret}.\n")
        } else {
            String::new()
        };
        let text = format!("{}{wrong_text}{name}: ", Self::describe(request));
        let answer = match self.place() {
            None => return Ok(None),
            Some(Place::Here) => Zeroizing::new(rpassword::prompt_password(text)?),
            #[cfg(unix)]
            Some(Place::Terminal(mut terminal, _)) => {
                let ask = |withdrawn: &_| terminal.ask(&text, true, PATIENCE, withdrawn);
                match self.open.ask(ask)? {
                    Some(answer) => answer,
                    None => return Ok(None),
                }
            }
            Some(Place::Window) => {
                let request = request.clone();
                let prompt = Prompt::Unlock { request, wrong };
                let Some(answer) = self.open.ask(|w| ask_in_window(&prompt, w))? else {
                    return Ok(None);
                };
                let answer = Zeroizing::new(answer);
                Zeroizing::new(std::str::from_utf8(&answer)?.to_owned())
            }
        };
        // An empty line is a refusal, as nothing is protected by an empty answer.
        Ok((!answer.is_empty()).then(|| SecretString::from(answer.as_str())))
    }

    /// What the log says about a key that was not used.
    fn refusal(&self) -> &'static str {
        if self.can_ask() { REFUSED } else { UNASKED }
    }

    fn record(&self, request: &Request, action: &str) {
        let subject = format!("{}, to {}", request.key, request.purpose);
        crate::activity::record(&self.paths, action, &subject);
    }
}

/// What the log says when the user did not agree or did not answer.
const REFUSED: &str = "Refused the use of a key";
/// The same when there was nowhere to ask.
const UNASKED: &str = "Refused the use of a key, since nobody could be asked";

impl Approver for User {
    fn approve(&self, request: &Request) -> bool {
        let allowed = self.ask_to_approve(request).unwrap_or(false);
        let action = if allowed {
            "Allowed the use of a key"
        } else {
            self.refusal()
        };
        self.record(request, action);
        allowed
    }

    fn passphrase(&self, request: &Request, wrong: bool) -> Option<SecretString> {
        let answer = self.ask_for_passphrase(request, wrong).ok().flatten();
        if answer.is_none() {
            self.record(request, self.refusal());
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
        let key = printable(key);
        let text = format!("Touch the card with the key of {key} now if it blinks.");
        match self.place() {
            None => {}
            Some(Place::Here) => eprintln!("{text}"),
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
        let (Some(place), Ok(program)) = (self.place(), std::env::current_exe()) else {
            return nobody();
        };
        let mut variables = vec![
            ("SSH_ASKPASS_REQUIRE".into(), "force".into()),
            ("SSH_ASKPASS".into(), program.into()),
            (ASKPASS_MARKER.into(), "1".into()),
        ];
        #[cfg(unix)]
        {
            let terminal = match place {
                Place::Window => return variables,
                Place::Here => km_platform::tty::current(),
                Place::Terminal(_, path) => Some(path),
            };
            let Some(terminal) = terminal else {
                return nobody();
            };
            variables.push((ASKPASS_TERMINAL.into(), terminal.into()));
        }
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

    fn withdraw(&self) {
        self.open.withdraw();
    }

    fn end(&self) {
        self.open.end();
    }
}

/// Whether there is a terminal, even if all of our streams lead elsewhere, as
/// they do when git starts us.
fn has_terminal() -> bool {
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
    let answer =
        Zeroizing::new(ask_in_window(prompt, &AtomicBool::new(false))?.context("cancelled")?);
    Ok(Some(std::str::from_utf8(&answer)?.into()))
}

/// Asks for the passphrase of a key while standard input is in use.
pub fn passphrase(name: &str) -> Result<SecretString> {
    let name = printable(name);
    let text = format!("Passphrase of {name}: ");
    secret(&text, &Prompt::Passphrase(name.clone()))?.with_context(|| {
        format!(
            "the key of {name} needs a passphrase, and there is nowhere to ask for it; add the \
             key to the agent first with `keymanager agent add`"
        )
    })
}

/// Names a card, and tells how many tries are left.
fn describe_pin(card: &CardPin) -> String {
    let left = km_hardware::card::tries(card.tries);
    format!("PIN of the card {} ({left})", printable(&card.name))
}

/// Asks for the PIN of the card that has a key, while standard input is in use.
pub fn pin(name: &str, card: &CardPin) -> Result<SecretString> {
    let prompt = Prompt::CardPin {
        key: printable(name),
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
        None => eprintln!("{text}"),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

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
            wait_for_answer(shell.spawn().unwrap(), &AtomicBool::new(false)).unwrap()
        };
        assert_eq!(window("printf secret"), Some(b"secret".to_vec()));
        assert_eq!(window("exit 1"), None);
    }
}
