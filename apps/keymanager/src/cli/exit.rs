//! What the end of a command tells scripts.

use super::message::BadSignature;
use super::passphrase::PassphraseError;
use km_agent::client::ClientError;
use km_backup::archive::BackupError;
use km_discovery::DiscoveryError;
use km_hardware::card::CardError;
use km_hardware::card_key::CardKeyError;
use km_hardware::fido::FidoError;
use km_pgp::gnupg::GnupgError;
use km_pgp::message::MessageError;
use km_platform::http::HttpError;
use km_ssh::agent_client::AgentError;
use km_ssh::authority::AuthorityError;
use km_ssh::rotation::RotationError;
use km_ssh::tailscale::TailscaleError;
use km_x509::acme::AcmeError;
use km_x509::ca::CertError;
use km_x509::pkcs12::Pkcs12Error;
use km_x509::timestamp::TimestampError;
use km_x509::tls::CheckError;
use std::error::Error;

/// Exit codes that scripts can rely on. [`TABLE`] tells users about them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Exit {
    Success = 0,
    Failure = 1,
    /// Mistakes in the arguments, which `clap` finds.
    Usage = 2,
    /// What was checked is wrong.
    Wrong = 3,
    /// Nothing is wrong, but it is not known whose key it is, or nobody confirmed that
    /// and the user insists on it.
    Unknown = 4,
    /// A passphrase, password or PIN is missing or wrong.
    Passphrase = 5,
    /// Another try can work without any change.
    Unreachable = 6,
    /// The agent's window with a question failed, which is no refusal. Only the hidden
    /// command that shows it ends like this.
    #[cfg(feature = "gui")]
    CannotAsk = 7,
}

/// For the help of the program.
pub const TABLE: &str = "\
Exit codes:
  0  Done, or everything that was checked is right
  1  Failed for another reason than those below
  2  Wrong arguments
  3  What was checked is wrong, such as a signature, a certificate or files that changed
  4  Nothing is wrong, but the signer, authority or server is not known here, or nobody
     confirmed the key and --require-trusted is given
  5  A passphrase, password or PIN is missing or wrong
  6  A server, the agent, a card or a security key cannot be reached";

/// Finds out what a script can react to. The words of an error can change, so they do
/// not count.
pub fn code(error: &anyhow::Error) -> Exit {
    error.chain().find_map(reason).unwrap_or(Exit::Failure)
}

/// Some of our errors stand for the one inside of them and do not name it as their
/// source, so they are opened here.
fn reason(error: &(dyn Error + 'static)) -> Option<Exit> {
    if error.is::<BadSignature>() {
        return Some(Exit::Wrong);
    }
    if error.is::<PassphraseError>() {
        return Some(Exit::Passphrase);
    }
    agent(error)
        .or_else(|| hardware(error))
        .or_else(|| ssh(error))
        .or_else(|| openpgp(error))
        .or_else(|| certificates(error))
        .or_else(|| network(error))
        .or_else(|| files(error))
}

fn agent(error: &(dyn Error + 'static)) -> Option<Exit> {
    if let Some(AgentError::Unavailable) = error.downcast_ref() {
        return Some(Exit::Unreachable);
    }
    match error.downcast_ref()? {
        ClientError::NotRunning | ClientError::Connection(_) | ClientError::TooLong(_) => {
            Some(Exit::Unreachable)
        }
        ClientError::WrongSecret(_) => Some(Exit::Passphrase),
        _ => None,
    }
}

fn hardware(error: &(dyn Error + 'static)) -> Option<Exit> {
    match error.downcast_ref() {
        Some(CardKeyError::Card(error)) => return reason(error),
        Some(CardKeyError::Message(error)) => return reason(error),
        None => {}
    }
    match error.downcast_ref() {
        Some(FidoError::NoDevice) => return Some(Exit::Unreachable),
        Some(FidoError::WrongPin) => return Some(Exit::Passphrase),
        Some(FidoError::Store(error)) => return reason(error),
        _ => {}
    }
    match error.downcast_ref()? {
        CardError::NoService(_)
        | CardError::NoReader
        | CardError::NoCard
        | CardError::NotFound(_) => Some(Exit::Unreachable),
        CardError::WrongPin { .. }
        | CardError::LastTry(_)
        | CardError::Blocked(_)
        | CardError::PinLength { .. } => Some(Exit::Passphrase),
        CardError::Store(error) => reason(error),
        CardError::Key(error) => reason(error),
        _ => None,
    }
}

fn ssh(error: &(dyn Error + 'static)) -> Option<Exit> {
    use km_ssh::key::KeyError;
    use km_ssh::store::StoreError;

    match error.downcast_ref() {
        Some(
            KeyError::EmptyPassphrase | KeyError::PassphraseNeeded | KeyError::WrongPassphrase,
        ) => return Some(Exit::Passphrase),
        Some(_) => return None,
        None => {}
    }
    if let Some(StoreError::Key(error)) = error.downcast_ref() {
        return reason(error);
    }
    if let Some(AgentError::Key(error)) = error.downcast_ref() {
        return reason(error);
    }
    if let Some(RotationError::Store(error)) = error.downcast_ref() {
        return reason(error);
    }
    match error.downcast_ref()? {
        AuthorityError::Store(error) => reason(error),
        _ => None,
    }
}

fn openpgp(error: &(dyn Error + 'static)) -> Option<Exit> {
    use km_pgp::key::KeyError;
    use km_pgp::store::StoreError;

    match error.downcast_ref() {
        Some(
            KeyError::EmptyPassphrase | KeyError::PassphraseNeeded | KeyError::WrongPassphrase,
        ) => return Some(Exit::Passphrase),
        Some(_) => return None,
        None => {}
    }
    if let Some(GnupgError::Key(error)) = error.downcast_ref() {
        return reason(error);
    }
    match error.downcast_ref() {
        Some(MessageError::WrongPassword) => return Some(Exit::Passphrase),
        Some(MessageError::Key(error)) => return reason(error),
        Some(MessageError::Gnupg(error)) => return reason(error),
        _ => {}
    }
    match error.downcast_ref()? {
        StoreError::Key(error) => reason(error),
        StoreError::Gnupg(error) => reason(error),
        _ => None,
    }
}

fn certificates(error: &(dyn Error + 'static)) -> Option<Exit> {
    use km_x509::store::StoreError;

    match error.downcast_ref() {
        Some(
            StoreError::EmptyPassphrase
            | StoreError::PassphraseNeeded
            | StoreError::WrongPassphrase,
        ) => return Some(Exit::Passphrase),
        Some(_) => return None,
        None => {}
    }
    match error.downcast_ref() {
        Some(Pkcs12Error::WrongPassword | Pkcs12Error::EmptyPassword) => {
            return Some(Exit::Passphrase);
        }
        Some(Pkcs12Error::Store(error)) => return reason(error),
        _ => {}
    }
    match error.downcast_ref()? {
        CertError::Store(error) => reason(error),
        _ => None,
    }
}

fn network(error: &(dyn Error + 'static)) -> Option<Exit> {
    if let Some(HttpError::Failed { .. }) = error.downcast_ref() {
        return Some(Exit::Unreachable);
    }
    if let Some(CheckError::Connect { .. }) = error.downcast_ref() {
        return Some(Exit::Unreachable);
    }
    if let Some(DiscoveryError::Http(error)) = error.downcast_ref() {
        return reason(error);
    }
    if let Some(TimestampError::Http(error)) = error.downcast_ref() {
        return reason(error);
    }
    match error.downcast_ref() {
        Some(AcmeError::Unreachable(_)) => return Some(Exit::Unreachable),
        Some(AcmeError::Http(error)) => return reason(error),
        Some(AcmeError::Cert(error)) => return reason(error),
        _ => {}
    }
    match error.downcast_ref()? {
        TailscaleError::Failed(_) | TailscaleError::NotConnected(_) => Some(Exit::Unreachable),
        _ => None,
    }
}

fn files(error: &(dyn Error + 'static)) -> Option<Exit> {
    match error.downcast_ref() {
        Some(BackupError::WrongPassphrase) => return Some(Exit::Passphrase),
        Some(BackupError::Message(error)) => return reason(error),
        _ => {}
    }
    let error: &km_files::Error = error.downcast_ref()?;
    error.is_passphrase().then_some(Exit::Passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context as _;

    #[test]
    fn an_error_inside_of_others_counts() {
        let wrong = || km_ssh::key::KeyError::WrongPassphrase;
        let error = km_ssh::store::StoreError::Key(wrong());
        let error = anyhow::Error::from(AuthorityError::Store(error)).context("cannot sign");
        assert_eq!(code(&error), Exit::Passphrase);
        let http = HttpError::Failed {
            url: "https://ca.example.org".to_owned(),
            reason: "no route to host".to_owned(),
        };
        let error = Err::<(), _>(AcmeError::Http(http)).context("cannot renew");
        assert_eq!(code(&error.unwrap_err()), Exit::Unreachable);
        assert_eq!(code(&anyhow::anyhow!("wrong passphrase")), Exit::Failure);
    }

    #[test]
    fn the_table_has_every_code_of_the_usual_commands() {
        for exit in [
            Exit::Success,
            Exit::Failure,
            Exit::Usage,
            Exit::Wrong,
            Exit::Unknown,
            Exit::Passphrase,
            Exit::Unreachable,
        ] {
            assert!(TABLE.contains(&format!("\n  {}  ", exit as u8)), "{exit:?}");
        }
    }
}
