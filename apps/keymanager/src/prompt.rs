//! Asks the user from a program that has no window: in its terminal, or in a
//! small window of its own.

#[cfg(feature = "gui")]
use crate::gui::can_open_window;
use crate::messages::printable;
use anyhow::{Context as _, Result, bail};
use km_agent::policy::{Approver, Purpose, Request};
use km_platform::paths::Paths;
#[cfg(unix)]
use km_platform::tty::{Chosen, Tty};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use std::io::{IsTerminal, Write as _};
#[cfg(unix)]
use std::path::PathBuf;
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::{Mutex, PoisonError};
#[cfg(unix)]
#[cfg(unix)]
use std::time::Duration;
use zeroize::Zeroizing;

/// What to ask in a window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Prompt {
    /// Whether a key may be used.
    Approve(Request),
    /// The passphrase of the key with this name.
    Passphrase(String),
    /// The passphrase of a key that the agent forgot.
    Unlock {
        request: Request,
        /// Whether the answer before was wrong.
        wrong: bool,
    },
    /// The PIN of a security key, with the words of OpenSSH.
    Pin(String),
    /// Tells the user to touch the security key. OpenSSH closes the window.
    Touch(String),
}

/// Answers `ssh-keygen`, which starts this program again to ask for the PIN of a
/// security key, or for a touch.
#[cfg(feature = "gui")]
pub fn answer_openssh(question: &str) -> Result<bool> {
    let question = printable(question.trim());
    let only_informs = std::env::var_os("SSH_ASKPASS_PROMPT").is_some_and(|kind| kind == "none");
    let prompt = if only_informs {
        Prompt::Touch(question)
    } else {
        Prompt::Pin(question)
    };
    // In this process, since OpenSSH ends it after the touch.
    let paths = km_platform::paths::Paths::for_user()?;
    let Some(answer) = crate::gui::prompt::run(&paths, prompt)? else {
        return Ok(false);
    };
    let mut output = std::io::stdout();
    output.write_all(answer.as_bytes())?;
    output.write_all(b"\n")?;
    Ok(true)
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

/// Asks in a new window. Returns the answer, or `None` when the user refuses.
fn ask_in_window(prompt: &Prompt) -> Result<Option<Vec<u8>>> {
    if let Some(answer) = simulated_answer() {
        return Ok((!answer.is_empty()).then_some(answer));
    }
    let mut child = Command::new(std::env::current_exe()?)
        .args(["agent", "ask"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("cannot open a window")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&serde_json::to_vec(prompt)?)?;
    }
    let output = child.wait_with_output()?;
    Ok(output.status.success().then_some(output.stdout))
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
    /// Where the answers are recorded.
    pub paths: Paths,
}

/// Where to ask.
enum Place {
    /// In the terminal of this program.
    Here,
    #[cfg(unix)]
    Chosen(Tty),
    Window,
}

impl User {
    /// Finds out where to ask, or `None` if nobody can be asked.
    fn place(&self) -> Option<Place> {
        if self.terminal {
            return Some(Place::Here);
        }
        #[cfg(unix)]
        {
            let mut chosen = self.chosen.lock().unwrap_or_else(PoisonError::into_inner);
            // The user said so, perhaps because the desktop is out of sight.
            match chosen.as_ref().map(Chosen::open) {
                Some(Ok(terminal)) => return Some(Place::Chosen(terminal)),
                // It was closed. Its name may go to another one.
                Some(Err(_)) => *chosen = None,
                None => {}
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
            Some(Place::Chosen(mut terminal)) => {
                let answer = terminal.ask(&text, false, PATIENCE)?;
                Ok(answer.is_some_and(|answer| is_yes(&answer)))
            }
            Some(Place::Window) => {
                let answer = ask_in_window(&Prompt::Approve(request.clone()))?;
                Ok(answer.is_some())
            }
        }
    }

    fn ask_for_passphrase(&self, request: &Request, wrong: bool) -> Result<Option<SecretString>> {
        let wrong_text = if wrong { "Wrong passphrase.\n" } else { "" };
        let text = format!("{}{wrong_text}Passphrase: ", Self::describe(request));
        let answer = match self.place() {
            None => return Ok(None),
            Some(Place::Here) => Zeroizing::new(rpassword::prompt_password(text)?),
            #[cfg(unix)]
            Some(Place::Chosen(mut terminal)) => match terminal.ask(&text, true, PATIENCE)? {
                Some(answer) => answer,
                None => return Ok(None),
            },
            Some(Place::Window) => {
                let request = request.clone();
                let Some(answer) = ask_in_window(&Prompt::Unlock { request, wrong })? else {
                    return Ok(None);
                };
                let answer = Zeroizing::new(answer);
                Zeroizing::new(std::str::from_utf8(&answer)?.to_owned())
            }
        };
        // An empty line is a refusal, as no key has an empty passphrase.
        Ok((!answer.is_empty()).then(|| SecretString::from(answer.as_str())))
    }

    fn record(&self, request: &Request, allowed: bool) {
        let action = if allowed {
            "Allowed the use of a key"
        } else {
            "Refused the use of a key"
        };
        let subject = format!("{}, to {}", request.key, request.purpose);
        crate::activity::record(&self.paths, action, &subject);
    }
}

impl Approver for User {
    fn approve(&self, request: &Request) -> bool {
        let allowed = self.ask_to_approve(request).unwrap_or(false);
        self.record(request, allowed);
        allowed
    }

    fn passphrase(&self, request: &Request, wrong: bool) -> Option<SecretString> {
        let answer = self.ask_for_passphrase(request, wrong).ok().flatten();
        self.record(request, answer.is_some());
        answer
    }

    fn can_ask(&self) -> bool {
        self.place().is_some()
    }

    #[cfg(unix)]
    fn use_terminal(&self, terminal: Option<PathBuf>) -> Result<(), String> {
        let describe = |path: &PathBuf, error| format!("cannot ask in {}: {error}", path.display());
        let chosen = terminal
            .map(|path| Chosen::new(&path).map_err(|error| describe(&path, error)))
            .transpose()?;
        *self.chosen.lock().unwrap_or_else(PoisonError::into_inner) = chosen;
        Ok(())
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

/// Asks for the passphrase of a key while standard input is in use.
///
/// Set `KEYMANAGER_PROMPT=window` to leave the terminal alone.
pub fn passphrase(name: &str) -> Result<SecretString> {
    let name = printable(name);
    let window_only = std::env::var_os("KEYMANAGER_PROMPT").is_some_and(|v| v == "window");
    if !window_only && has_terminal() {
        let text = format!("Passphrase of {name}: ");
        return Ok(SecretString::from(rpassword::prompt_password(text)?));
    }
    if has_window() {
        return match ask_in_window(&Prompt::Passphrase(name))? {
            Some(answer) => {
                let answer = Zeroizing::new(answer);
                Ok(SecretString::from(std::str::from_utf8(&answer)?))
            }
            None => bail!("cancelled"),
        };
    }
    bail!(
        "the key of {name} needs a passphrase, and there is nowhere to ask for it; add the key to \
         the agent first with `keymanager agent add`"
    )
}
