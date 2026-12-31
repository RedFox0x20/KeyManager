//! The command line.
//!
//! Results go to standard output, messages to standard error.

mod age;
mod agent;
mod backup;
mod cert;
mod contacts;
mod git;
mod gpg;
mod gpgsm;
mod hardware;
mod keys;
pub mod log;
mod message;
mod minisign;
mod output;
mod passphrase;
mod pgp;
mod release;
mod smime;
pub mod ssh;
pub mod ssh_ca;
mod tailscale;
mod timestamp;
mod tls;

use crate::messages::{self, Outcome, printable, printable_lines, tell};
use crate::new_keys::Choice;
use anyhow::{Context as _, Result, bail};
use clap::{Args, CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use km_core::settings::{Defaults, Settings};
use km_platform::paths::Paths;
use output::Output;
use serde::Serialize;
use std::io::IsTerminal;
use std::path::PathBuf;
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
    /// The key that signed is not known, or nobody confirmed whose it is and the
    /// user insists on that.
    UnknownSigner = 4,
    /// A passphrase is missing or wrong.
    Passphrase = 5,
    /// The agent's window with a question failed, which is no refusal.
    #[cfg(feature = "gui")]
    CannotAsk = 6,
}

/// Takes the algorithm that the user named, or the usual one, and tells why.
fn algorithm<T: Copy>(
    named: Option<T>,
    usual: impl FnOnce(&Defaults) -> Choice<T>,
    warning: impl FnOnce(T) -> Option<&'static str>,
    cx: &Context,
) -> Result<T> {
    let algorithm = if let Some(algorithm) = named {
        algorithm
    } else {
        let choice = usual(&Settings::load(&cx.paths)?.defaults);
        if let Some(reason) = choice.reason {
            cx.message(&format!("{} {}", reason.why, reason.instead));
            return Ok(choice.algorithm);
        }
        choice.algorithm
    };
    // The user chose it, maybe for another computer.
    if let Some(warning) = warning(algorithm) {
        cx.message(&format!("warning: {warning}"));
    }
    Ok(algorithm)
}

/// How sure a check has to be.
#[derive(Debug, Args)]
pub struct Demand {
    /// Also end with exit code 4 if nobody confirmed whose key it is. Without this,
    /// a genuine signature by such a key counts as a success, with a warning
    #[arg(long)]
    require_trusted: bool,
}

impl Demand {
    /// The exit code for something genuine by somebody whom nobody confirmed.
    fn unconfirmed(&self, cx: &Context) -> Exit {
        if self.require_trusted {
            return Exit::UnknownSigner;
        }
        cx.message(
            "warning: Nobody confirmed whose key this is. In a script, add --require-trusted to \
             make that an error.",
        );
        Exit::Success
    }

    fn exit(&self, outcome: Outcome, cx: &Context) -> Exit {
        match outcome {
            Outcome::Valid => Exit::Success,
            Outcome::Unconfirmed => self.unconfirmed(cx),
            Outcome::UnknownKey => Exit::UnknownSigner,
            Outcome::Invalid => Exit::BadSignature,
        }
    }
}

/// What a check proved, for scripts.
#[derive(Debug, Clone, Copy, Serialize)]
struct Proof {
    /// Whether the signature is genuine.
    verified: bool,
    /// Whether it is also certain whose key it is.
    trusted: bool,
}

impl From<Outcome> for Proof {
    fn from(outcome: Outcome) -> Self {
        Self {
            verified: matches!(outcome, Outcome::Valid | Outcome::Unconfirmed),
            trusted: outcome == Outcome::Valid,
        }
    }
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
    // An unused `self` does no harm, and shows that messages need a command.
    #[expect(clippy::unused_self, reason = "all messages go through this type")]
    pub fn message(&self, text: &str) {
        tell(&printable_lines(text));
    }

    /// Asks whether an imported secret key belongs to the user. Scripts get no
    /// question, and `--yes` is no answer to it.
    pub fn is_mine(&self, name: &str) -> Result<bool> {
        if self.batch || !std::io::stdin().is_terminal() {
            return Ok(false);
        }
        ask(&format!(
            "Is the key of {} your own? Say no if somebody sent it to you. Signatures by your own \
             keys count as trusted.",
            printable(name)
        ))
    }

    /// Asks before doing something that cannot be undone.
    pub fn confirm(&self, question: &str) -> Result<()> {
        if self.yes {
            return Ok(());
        }
        if self.batch || !std::io::stdin().is_terminal() {
            bail!("{question} Add --yes to confirm.");
        }
        if ask(question)? {
            Ok(())
        } else {
            bail!("cancelled")
        }
    }
}

/// Asks a question in the terminal. Anything but yes counts as no.
fn ask(question: &str) -> Result<bool> {
    let answer = answer(&format!("{} [y/N] ", printable_lines(question)))?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

/// Shows a question, and reads the line that the user types.
fn answer(question: &str) -> std::io::Result<String> {
    messages::ask(question);
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer)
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
    /// Manage certificate authorities, certificates and requests
    #[command(subcommand)]
    Cert(cert::Command),
    /// Sign and encrypt files with certificates, in the format of S/MIME
    #[command(subcommand)]
    Smime(smime::Command),
    /// Prove when a file existed, with a trusted time server
    #[command(subcommand)]
    Timestamp(timestamp::Command),
    /// Check the certificate and encryption of a server
    #[command(subcommand)]
    Tls(tls::Command),
    /// Encrypt files and folders in the format of age
    #[command(subcommand)]
    Age(age::Command),
    /// Sign files in the format of minisign
    #[command(subcommand)]
    Minisign(minisign::Command),
    /// Sign and check the files of a release
    #[command(subcommand)]
    Release(release::Command),
    /// Issue SSH certificates for people and hosts
    #[command(subcommand)]
    SshCa(ssh_ca::Command),
    /// Check the health of all keys, and replace old ones
    #[command(subcommand)]
    Keys(keys::Command),
    /// Show what this program did
    #[command(subcommand)]
    Log(log::Command),
    /// Back up all keys, and recover them
    #[command(subcommand)]
    Backup(backup::Command),
    /// Find the keys of other people, and decide whom to trust
    #[command(subcommand)]
    Contacts(contacts::Command),
    /// Use keys on security keys and smart cards
    #[command(subcommand)]
    Hardware(hardware::Command),
    /// Sign a file or text
    Sign(message::Sign),
    /// Check a signature
    Verify(message::Verify),
    /// Encrypt a file or text for people, or with a password
    Encrypt(message::Encrypt),
    /// Decrypt a file or text
    ///
    /// If the message is signed too, the exit code is 3 when a signature is not
    /// valid. If the contents are as they were signed, but for example the key
    /// was revoked, they are written nevertheless. An unknown signer or no
    /// signature is only mentioned.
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
    /// Write a manual page for every command
    #[command(hide = true)]
    Man {
        /// Existing directory for the pages
        #[arg(long, value_name = "DIR")]
        dir: PathBuf,
    },
}

/// Parses the arguments, runs the command and reports errors.
pub fn run() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    // The arguments of these follow the rules of another program.
    match arguments.next() {
        Some(name) if name == gpg::COMMAND => return gpg::run(arguments),
        Some(name) if name == gpgsm::COMMAND => return gpgsm::run(arguments),
        _ => {}
    }
    if std::env::var_os(km_hardware::fido::ASKPASS_MARKER).is_some() {
        return askpass();
    }
    let cli = Cli::parse();
    let exit = execute(&cli).unwrap_or_else(|error| {
        if output::is_closed_pipe(&error) {
            // The reader, such as `head`, has seen enough.
            return Exit::Success;
        }
        print_error("error", &error);
        exit_code(&error)
    });
    ExitCode::from(exit as u8)
}

/// Shows an error, which can contain text from a server or another program.
fn print_error(prefix: &str, error: &anyhow::Error) {
    tell(&printable_lines(&format!("{prefix}: {error:#}")));
}

/// Shows the question that OpenSSH passes as the only argument.
fn askpass() -> ExitCode {
    let question = std::env::args().nth(1).unwrap_or_default();
    match crate::prompt::answer_openssh(&question) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            print_error("error", &error);
            ExitCode::FAILURE
        }
    }
}

/// Tells scripts apart what they can react to.
fn exit_code(error: &anyhow::Error) -> Exit {
    use km_hardware::card::CardError;
    use km_hardware::fido::FidoError;
    use km_pgp::key::KeyError as PgpKeyError;
    use km_pgp::message::MessageError;
    use km_pgp::store::StoreError as PgpError;
    use km_ssh::key::KeyError;
    use km_ssh::store::StoreError;
    use km_x509::pkcs12::Pkcs12Error;
    use km_x509::store::StoreError as CertificateError;

    if error.is::<message::BadSignature>() {
        return Exit::BadSignature;
    }
    let passphrase = error.is::<passphrase::PassphraseError>()
        || error
            .downcast_ref()
            .is_some_and(km_files::Error::is_passphrase)
        || matches!(
            error.downcast_ref(),
            Some(km_backup::archive::BackupError::WrongPassphrase)
        )
        || cert::is_passphrase_problem(error)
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
        )
        || matches!(
            error.downcast_ref(),
            Some(
                CertificateError::EmptyPassphrase
                    | CertificateError::PassphraseNeeded
                    | CertificateError::WrongPassphrase
            )
        )
        || matches!(
            error.downcast_ref(),
            Some(
                Pkcs12Error::WrongPassword
                    | Pkcs12Error::EmptyPassword
                    | Pkcs12Error::Store(
                        CertificateError::EmptyPassphrase
                            | CertificateError::PassphraseNeeded
                            | CertificateError::WrongPassphrase
                    )
            )
        )
        || matches!(
            error.downcast_ref(),
            Some(
                CardError::WrongPin { .. }
                    | CardError::LastTry(_)
                    | CardError::Blocked(_)
                    | CardError::PinLength { .. }
                    | CardError::Key(PgpKeyError::PassphraseNeeded | PgpKeyError::WrongPassphrase)
            )
        )
        || matches!(error.downcast_ref(), Some(FidoError::WrongPin));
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
            messages::ask(&Cli::command().render_help().to_string());
            return Ok(Exit::Usage);
        }
        Some(Command::Algorithms) => {
            let settings = Settings::load(&Paths::for_user()?)?;
            out.algorithms(&settings.defaults)?;
        }
        Some(Command::Ssh(command)) => return ssh::run(command, &context(out)?),
        Some(Command::Pgp(command)) => return pgp::run(command, &context(out)?),
        Some(Command::Agent(command)) => return agent::run(command, &context(out)?),
        Some(Command::Git(command)) => return git::run(command, &context(out)?),
        Some(Command::Cert(command)) => return cert::run(command, &context(out)?),
        Some(Command::Smime(command)) => return smime::run(command, &context(out)?),
        Some(Command::Timestamp(command)) => return timestamp::run(command, &context(out)?),
        Some(Command::Tls(command)) => return tls::run(command, &context(out)?),
        Some(Command::Age(command)) => return age::run(command, &context(out)?),
        Some(Command::Minisign(command)) => return minisign::run(command, &context(out)?),
        Some(Command::Release(command)) => return release::run(command, &context(out)?),
        Some(Command::SshCa(command)) => return ssh_ca::run(command, &context(out)?),
        Some(Command::Keys(command)) => return keys::run(command, &context(out)?),
        Some(Command::Log(command)) => return log::run(command, &context(out)?),
        Some(Command::Backup(command)) => return backup::run(command, &context(out)?),
        Some(Command::Contacts(command)) => return contacts::run(command, &context(out)?),
        Some(Command::Hardware(command)) => return hardware::run(command, &context(out)?),
        Some(Command::Sign(args)) => return message::sign(args, &context(out)?),
        Some(Command::Verify(args)) => return message::verify(args, &context(out)?),
        Some(Command::Encrypt(args)) => return message::encrypt(args, &context(out)?),
        Some(Command::Decrypt(args)) => return message::decrypt(args, &context(out)?),
        Some(Command::Health) => out.tools(&km_platform::tools::detect())?,
        Some(Command::Settings { path }) => {
            let paths = Paths::for_user()?;
            if *path {
                out.path(&paths.settings_file())?;
            } else {
                out.settings(&Settings::load(&paths)?)?;
            }
        }
        Some(Command::Completions { shell }) => {
            let mut script = Vec::new();
            clap_complete::generate(*shell, &mut Cli::command(), "keymanager", &mut script);
            out.raw(&script)?;
        }
        Some(Command::Man { dir }) => clap_mangen::generate_to(Cli::command(), dir)
            .with_context(|| format!("cannot write to {}", dir.display()))?,
    }
    Ok(Exit::Success)
}

/// Runs a command line with files in another place, to prepare tests.
#[cfg(all(test, feature = "gui"))]
pub fn run_for_test(paths: &Paths, arguments: &[&str]) -> Result<()> {
    let cli = Cli::try_parse_from(["keymanager"].iter().chain(arguments))?;
    let cx = Context {
        paths: paths.clone(),
        out: Output::new(false),
        batch: true,
        yes: true,
    };
    match &cli.command {
        Some(Command::Ssh(command)) => ssh::run(command, &cx),
        Some(Command::Pgp(command)) => pgp::run(command, &cx),
        Some(Command::Hardware(command)) => hardware::run(command, &cx),
        Some(Command::Cert(command)) => cert::run(command, &cx),
        Some(Command::Smime(command)) => smime::run(command, &cx),
        Some(Command::Age(command)) => age::run(command, &cx),
        Some(Command::Minisign(command)) => minisign::run(command, &cx),
        Some(Command::Release(command)) => release::run(command, &cx),
        Some(Command::SshCa(command)) => ssh_ca::run(command, &cx),
        Some(Command::Contacts(command)) => contacts::run(command, &cx),
        Some(Command::Backup(command)) => backup::run(command, &cx),
        _ => bail!("not needed by any test"),
    }?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_definitions_are_consistent() {
        Cli::command().debug_assert();
    }
}
