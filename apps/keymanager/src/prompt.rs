//! Asks the user from a program that has no window: in its terminal, or in a
//! small window of its own.

#[cfg(feature = "gui")]
use crate::gui::can_open_window;
use crate::messages::printable;
use anyhow::{Context as _, Result, bail};
use km_agent::policy::{Approver, Purpose, Request};
use km_platform::paths::Paths;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use std::io::{IsTerminal, Write as _};
use std::process::{Command, Stdio};

/// What to ask in a window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Prompt {
    /// Whether a key may be used.
    Approve(Request),
    /// The passphrase of the key with this name.
    Passphrase(String),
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

/// The person at the terminal or the desktop.
pub struct User {
    /// Whether to ask in the terminal.
    pub terminal: bool,
    /// Where the answers are recorded.
    pub paths: Paths,
}

impl User {
    fn ask_in_terminal(request: &Request) -> Result<bool> {
        eprintln!("\n{}", question(request));
        eprintln!("Key: {}  {}", printable(&request.key), request.fingerprint);
        eprint!("Allow {}? [y/N] ", duration(request));
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
    }
}

impl Approver for User {
    fn approve(&self, request: &Request) -> bool {
        let answer = if self.terminal {
            Self::ask_in_terminal(request)
        } else if has_window() {
            ask_in_window(&Prompt::Approve(request.clone())).map(|answer| answer.is_some())
        } else {
            Ok(false)
        };
        let allowed = answer.unwrap_or(false);
        let action = if allowed {
            "Allowed the use of a key"
        } else {
            "Refused the use of a key"
        };
        let subject = format!("{}, to {}", request.key, request.purpose);
        crate::activity::record(&self.paths, action, &subject);
        allowed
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
                let answer = zeroize::Zeroizing::new(answer);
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
