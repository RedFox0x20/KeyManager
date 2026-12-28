//! The command line.
//!
//! Results go to standard output, messages to standard error.

mod agent;
mod git;
mod gpg;
mod message;
mod output;
mod passphrase;
mod pgp;
pub mod ssh;

use anyhow::{Result, bail};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use km_core::settings::Settings;
use km_platform::paths::Paths;
use output::Output;
use std::io::{IsTerminal, Write};
use std::process::ExitCode;

/// Exit codes that scripts can rely on.
///
/// Usage errors end with 2, which `clap` returns itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Exit {
    Success = 0,
    Failure = 1,
    #[cfg(not(feature = "gui"))]
    Usage = 2,
    /// A signature is wrong, or there is none.
    BadSignature = 3,
    /// The key that signed is not known.
    UnknownSigner = 4,
    /// A passphrase is missing or wrong.
    Passphrase = 5,
}

/// What every command needs.
pub struct Context {
    pub paths: Paths,
    pub out: Output,
    /// Never ask questions.
    pub batch: bool,
    /// Answer every confirmation with yes.
    pub yes: bool,
}

impl Context {
    /// Tells the user what happened, without disturbing the results.
    #[expect(clippy::unused_self, reason = "all messages go through this type")]
    pub fn message(&self, text: &str) {
        eprintln!("{text}");
    }

    /// Asks before doing something that cannot be undone.
    pub fn confirm(&self, question: &str) -> Result<()> {
        if self.yes {
            return Ok(());
        }
        if self.batch || !std::io::stdin().is_terminal() {
            bail!("{question} Add --yes to confirm.");
        }
        eprint!("{question} [y/N] ");
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if matches!(answer.trim(), "y" | "Y" | "yes") {
            Ok(())
        } else {
            bail!("cancelled")
        }
    }
}

/// Manage SSH and OpenPGP keys, certificates, signing and encryption.
///
/// Without a command, the graphical interface opens.
#[derive(Debug, Parser)]
#[command(name = "keymanager", version)]
struct Cli {
    /// Print results as JSON
    #[arg(long, global = true)]
    json: bool,

    /// Fail instead of asking a question
    #[arg(long, global = true)]
    batch: bool,

    /// Confirm actions that cannot be undone
    #[arg(long, global = true)]
    yes: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Open the graphical interface
    #[cfg(feature = "gui")]
    Gui {
        #[cfg(feature = "offscreen")]
        #[command(flatten)]
        offscreen: crate::gui::offscreen::Options,
    },
    /// List the available algorithms and the defaults
    Algorithms,
    /// Manage SSH keys, the SSH agent, hosts and configuration
    #[command(subcommand)]
    Ssh(ssh::Command),
    /// Manage OpenPGP keys
    #[command(subcommand)]
    Pgp(pgp::Command),
    /// Run and control the agent that signs for other programs
    #[command(subcommand)]
    Agent(agent::Command),
    /// Set up git to sign commits and tags
    #[command(subcommand)]
    Git(git::Command),
    /// Sign a file or text
    Sign(message::Sign),
    /// Check a signature
    Verify(message::Verify),
    /// Encrypt a file or text for people, or with a password
    Encrypt(message::Encrypt),
    /// Decrypt a file or text
    Decrypt(message::Decrypt),
    /// Check which external programs are available
    Health,
    /// Show the settings in use
    Settings {
        /// Print only the location of the settings file
        #[arg(long)]
        path: bool,
    },
    /// Print a completion script for a shell
    Completions {
        /// The shell that will load the script
        shell: Shell,
    },
}

/// Parses the arguments, runs the command and reports errors.
pub fn run() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    if arguments.next().is_some_and(|name| name == gpg::COMMAND) {
        // These arguments follow the rules of another program.
        return gpg::run(arguments);
    }
    let cli = Cli::parse();
    let exit = execute(&cli).unwrap_or_else(|error| {
        if output::is_closed_pipe(&error) {
            // The reader, such as `head`, has seen enough.
            return Exit::Success;
        }
        eprintln!("error: {error:#}");
        exit_code(&error)
    });
    ExitCode::from(exit as u8)
}

/// Tells scripts apart what they can react to.
fn exit_code(error: &anyhow::Error) -> Exit {
    if error.is::<message::BadSignature>() {
        return Exit::BadSignature;
    }
    use km_pgp::key::KeyError as PgpKeyError;
    use km_pgp::message::MessageError;
    use km_pgp::store::StoreError as PgpError;
    use km_ssh::key::KeyError;
    use km_ssh::store::StoreError;
    let passphrase = error.is::<passphrase::PassphraseError>()
        || matches!(
            error.downcast_ref(),
            Some(StoreError::Key(
                KeyError::EmptyPassphrase | KeyError::PassphraseNeeded | KeyError::WrongPassphrase
            ))
        )
        || matches!(
            error.downcast_ref(),
            Some(PgpError::Key(
                PgpKeyError::EmptyPassphrase
                    | PgpKeyError::PassphraseNeeded
                    | PgpKeyError::WrongPassphrase
            ))
        )
        || matches!(
            error.downcast_ref(),
            Some(
                MessageError::WrongPassword
                    | MessageError::Key(
                        PgpKeyError::EmptyPassphrase
                            | PgpKeyError::PassphraseNeeded
                            | PgpKeyError::WrongPassphrase
                    )
            )
        );
    if passphrase {
        Exit::Passphrase
    } else {
        Exit::Failure
    }
}

fn execute(cli: &Cli) -> Result<Exit> {
    let out = Output::new(cli.json);
    let context = |out| -> Result<Context> {
        Ok(Context {
            paths: Paths::for_user()?,
            out,
            batch: cli.batch,
            yes: cli.yes,
        })
    };
    match &cli.command {
        #[cfg(feature = "offscreen")]
        Some(Command::Gui { offscreen }) if offscreen.run(&Paths::for_user()?)? => {}
        #[cfg(feature = "gui")]
        None | Some(Command::Gui { .. }) => crate::gui::run(Paths::for_user()?)?,
        #[cfg(not(feature = "gui"))]
        None => {
            eprint!("{}", Cli::command().render_help());
            return Ok(Exit::Usage);
        }
        Some(Command::Algorithms) => {
            let settings = Settings::load(&Paths::for_user()?.settings_file())?;
            out.algorithms(&settings.defaults)?;
        }
        Some(Command::Ssh(command)) => return ssh::run(command, &context(out)?),
        Some(Command::Pgp(command)) => return pgp::run(command, &context(out)?),
        Some(Command::Agent(command)) => return agent::run(command, &context(out)?),
        Some(Command::Git(command)) => return git::run(command, &context(out)?),
        Some(Command::Sign(args)) => return message::sign(args, &context(out)?),
        Some(Command::Verify(args)) => return message::verify(args, &context(out)?),
        Some(Command::Encrypt(args)) => return message::encrypt(args, &context(out)?),
        Some(Command::Decrypt(args)) => return message::decrypt(args, &context(out)?),
        Some(Command::Health) => out.tools(&km_platform::tools::detect())?,
        Some(Command::Settings { path }) => {
            let file = Paths::for_user()?.settings_file();
            if *path {
                out.path(&file)?;
            } else {
                out.settings(&Settings::load(&file)?)?;
            }
        }
        Some(Command::Completions { shell }) => {
            let mut script = Vec::new();
            clap_complete::generate(*shell, &mut Cli::command(), "keymanager", &mut script);
            out.raw(&script)?;
        }
    }
    Ok(Exit::Success)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_definitions_are_consistent() {
        Cli::command().debug_assert();
    }
}
