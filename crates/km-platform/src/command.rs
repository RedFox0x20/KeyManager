//! The one way in which this application starts other programs.
//!
//! [`Logged::logged`] starts a prepared [`Command`] and first tells an observer about
//! it, so that the user can see what was run. Clippy refuses the methods of the
//! standard library that would start one without that, see `clippy.toml`.
//!
//! The observer gets text in which secrets are replaced, see [`Launch::line`].

use std::cell::Cell;
use std::collections::BTreeSet;
use std::ops::Range;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::{io, iter};

mod secrets;
mod words;

use words::{Part, Word};

/// Why a program is started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// It carries something out, or nobody said that it does not.
    Action,
    /// It only reads something, and changes nothing.
    Discovery,
}

/// A program that is about to start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// Why it starts.
    pub purpose: Purpose,
    /// The whole command without secrets, see [`Launch::line`].
    pub line: String,
}

/// One of our scripts, which others know by the name of its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Script {
    /// The name of its file.
    pub name: &'static str,
    /// What is in it.
    pub text: &'static str,
}

/// Takes in a script from the folder `src/scripts` of the crate, by its name.
#[macro_export]
macro_rules! script {
    ($name:literal) => {
        $crate::command::Script {
            name: $name,
            text: include_str!(concat!("scripts/", $name)),
        }
    };
}

/// What a program gets on its standard input from us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// A pipe through which nothing comes.
    Nothing,
    /// Data, which may be secret.
    Data,
    /// A script.
    Script(Script),
    /// A script, and then data for it, which may be secret.
    ScriptAndData(Script),
}

impl Input {
    /// What these bytes are.
    #[must_use]
    pub const fn of(data: &[u8]) -> Self {
        if data.is_empty() {
            Self::Nothing
        } else {
            Self::Data
        }
    }

    /// The same with a script before the bytes.
    #[must_use]
    pub const fn script(script: Script, data: &[u8]) -> Self {
        if data.is_empty() {
            Self::Script(script)
        } else {
            Self::ScriptAndData(script)
        }
    }

    /// How a line mentions it, as a comment of the shell.
    fn comment(self) -> String {
        match self {
            Self::Nothing => String::new(),
            Self::Data => "  # input: data".to_owned(),
            Self::Script(script) => format!("  # input: {}", script.name),
            Self::ScriptAndData(script) => format!("  # input: {} and data", script.name),
        }
    }
}

type Observer = Box<dyn Fn(&Started) + Send + Sync>;

static OBSERVER: OnceLock<Observer> = OnceLock::new();
/// Lines of [`Launch::repeated`] that the observer knows. There are only a few.
static KNOWN: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

thread_local! {
    /// Set while the observer runs, which would otherwise be told about itself.
    static OBSERVING: Cell<bool> = const { Cell::new(false) };
}

/// Chooses who is told about every program right before it starts. Only the first call
/// in a process counts. Returns whether this was the first one.
///
/// It is called in the thread that starts the program, so it should not take long.
pub fn observe(observer: impl Fn(&Started) + Send + Sync + 'static) -> bool {
    OBSERVER.set(Box::new(observer)).is_ok()
}

/// Starts programs so that the observer knows about them.
pub trait Logged {
    /// Describes the program, and then starts it.
    fn logged(&mut self) -> Launch<'_>;
}

impl Logged for Command {
    fn logged(&mut self) -> Launch<'_> {
        Launch {
            command: self,
            purpose: Purpose::Action,
            input: Input::Nothing,
            scripts: Vec::new(),
            unknown: 0..0,
            is_foreign: false,
            is_repeated: false,
        }
    }
}

/// A program that can start now.
#[derive(Debug)]
#[must_use = "nothing has started yet"]
pub struct Launch<'a> {
    command: &'a mut Command,
    purpose: Purpose,
    input: Input,
    scripts: Vec<Script>,
    unknown: Range<usize>,
    is_foreign: bool,
    is_repeated: bool,
}

impl Launch<'_> {
    /// Says that the program only reads something, and changes nothing.
    pub const fn discovery(self) -> Self {
        self.purpose(Purpose::Discovery)
    }

    /// Says why the program starts.
    pub const fn purpose(mut self, purpose: Purpose) -> Self {
        self.purpose = purpose;
        self
    }

    /// Gives the program a pipe as its standard input, and says what comes through it.
    pub fn input(mut self, input: Input) -> Self {
        self.command.stdin(Stdio::piped());
        self.input = input;
        self
    }

    /// Shows the name of this script where its text is an argument.
    pub fn script(mut self, script: Script) -> Self {
        self.scripts.push(script);
        self
    }

    /// Hides these arguments, by their places. For those that the user has configured,
    /// since nobody knows what is in them.
    pub const fn hide(mut self, places: Range<usize>) -> Self {
        self.unknown = places;
        self
    }

    /// Says that the arguments come from another program. One with several lines is no
    /// option or name then, but may be the contents of something.
    pub const fn foreign(mut self) -> Self {
        self.is_foreign = true;
        self
    }

    /// Says that the same command runs again and again by itself. The observer hears of it
    /// only once in a process, since everything else would drown in it.
    pub const fn repeated(mut self) -> Self {
        self.is_repeated = true;
        self
    }

    /// The command as a line for a POSIX shell, with its variables and a comment about
    /// its input. Secrets are replaced by `[hidden]`, and what is not Unicode by `�`.
    #[must_use]
    pub fn line(&self) -> String {
        let program = words::program(self.command.get_program());
        let variables = self.command.get_envs().filter_map(|(name, value)| {
            let (name, value) = (name.to_string_lossy(), value?.to_string_lossy());
            let value = if secrets::is_harmless_variable(&name) {
                words::quote(&value)
            } else {
                words::HIDDEN.to_owned()
            };
            Some(format!("{name}={value}"))
        });
        let arguments: Vec<_> = self
            .command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        let arguments = secrets::hide(&program, &arguments)
            .into_iter()
            .zip(&arguments)
            .enumerate()
            .map(|(place, (word, argument))| self.shown(place, argument, word).to_string());
        let line: Vec<_> = variables
            .chain(iter::once(words::quote_program(&program)))
            .chain(arguments)
            .collect();
        line.join(" ") + &self.input.comment()
    }

    fn shown(&self, place: usize, argument: &str, word: Word) -> Word {
        if let Some(script) = self.scripts.iter().find(|script| script.text == argument) {
            return Word(vec![Part::Text(script.name.to_owned())]);
        }
        let may_be_contents = self.is_foreign && argument.contains(['\n', '\r']);
        if may_be_contents || self.unknown.contains(&place) {
            return Word::hidden();
        }
        word
    }

    fn announce(&self) {
        let Some(observer) = OBSERVER.get() else {
            return;
        };
        if OBSERVING.replace(true) {
            return;
        }
        let line = self.line();
        let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
        let is_new = !self.is_repeated || known.insert(line.clone());
        drop(known);
        if is_new {
            observer(&Started {
                purpose: self.purpose,
                line,
            });
        }
        OBSERVING.set(false);
    }
}

// The only place that may do this.
#[expect(
    clippy::disallowed_methods,
    reason = "the observer has been told just before"
)]
impl Launch<'_> {
    /// Like [`Command::spawn`].
    ///
    /// # Errors
    /// Fails when the program cannot be started.
    pub fn spawn(self) -> io::Result<Child> {
        self.announce();
        self.command.spawn()
    }

    /// Like [`Command::output`].
    ///
    /// # Errors
    /// Fails when the program cannot be started.
    pub fn output(self) -> io::Result<Output> {
        self.announce();
        self.command.output()
    }

    /// Like [`Command::status`].
    ///
    /// # Errors
    /// Fails when the program cannot be started.
    pub fn status(self) -> io::Result<ExitStatus> {
        self.announce();
        self.command.status()
    }

    /// Like `exec`: the program takes the place of this process. Returns only if that
    /// fails.
    #[cfg(unix)]
    #[must_use]
    pub fn exec(self) -> io::Error {
        self.announce();
        std::os::unix::process::CommandExt::exec(self.command)
    }
}

#[cfg(test)]
mod tests;
