//! Lets GnuPG sign, check, encrypt and decrypt with keys that only it can use.
//!
//! What it finds out comes through a file of its own. The texts that it writes
//! for people can contain anything that a sender put into a message.

use super::{Gnupg, GnupgError, unescape, unescape_percent};
use crate::info::Seconds;
use crate::key::KeyError;
use crate::message::{MessageError, Verdict, broken_hash};
use km_platform::command::{Input, Logged as _, Purpose};
use km_platform::fs::private_temp_dir;
use pgp::composed::SignedPublicKey;
use pgp::ser::Serialize as _;
use secrecy::{ExposeSecret, SecretString};
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::process::{Child, Stdio};
use zeroize::Zeroizing;

/// Start of each line in the file.
const STATUS: &str = "[GNUPG:] ";
/// Otherwise, GnuPG signs with SHA-1 for old DSA keys.
const HASHES: &str = "SHA512 SHA384 SHA256";
/// The agent was not allowed to ask for the passphrase.
const NO_PINENTRY: u32 = 85;
const BAD_PASSPHRASE: u32 = 11;
/// The one that it got was empty.
const NO_PASSPHRASE: u32 = 177;

/// What GnuPG thinks about whose key it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Belief {
    /// The user confirmed the key there, or somebody whom the user trusts.
    Confirmed,
    /// Nobody confirmed it.
    Unconfirmed,
    /// The user decided against it.
    Rejected,
}

/// A signature that GnuPG checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// What the signature is worth.
    pub verdict: Verdict,
    /// Whose key it is according to GnuPG.
    pub belief: Belief,
    /// Fingerprint of the primary key if the signature is genuine, and
    /// otherwise whatever is known.
    pub key: String,
    /// Fingerprint or key ID of the part that made the signature.
    pub signed_with: String,
    /// The name on the key. If GnuPG confirms the key, it also confirms that this
    /// name belongs to it, and otherwise it is the main name.
    pub name: String,
    /// When the signature was made, according to the signer.
    pub created: Option<Seconds>,
    /// Number of the hash algorithm in the OpenPGP standard, if the signature is
    /// genuine.
    pub hash: Option<u8>,
}

/// How to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// The signature alone.
    Separate,
    /// The text stays readable, with the signature below it.
    ClearText,
}

struct Answer {
    status: Vec<String>,
    success: bool,
    problem: String,
}

impl Answer {
    fn has(&self, word: &str) -> bool {
        self.find(word).next().is_some()
    }

    /// The rest of each line that starts with a word.
    fn find<'a>(&'a self, word: &'a str) -> impl Iterator<Item = &'a str> {
        self.status.iter().filter_map(move |line| {
            let rest = line.strip_prefix(word)?;
            (rest.is_empty() || rest.starts_with(' ')).then(|| rest.trim_start())
        })
    }

    /// Whether GnuPG signed, with a hash algorithm that is worth something.
    fn check_signed(&self) -> Result<(), MessageError> {
        let hash = self.find("SIG_CREATED").next();
        let hash = hash.and_then(|rest| rest.split(' ').nth(2)?.parse().ok());
        match hash {
            Some(hash) if self.success && broken_hash(hash).is_some() => {
                Err(GnupgError::BrokenHash.into())
            }
            Some(_) if self.success => Ok(()),
            _ => Err(self.error()),
        }
    }

    /// Why GnuPG could not use a secret key.
    fn error(&self) -> MessageError {
        let codes = self
            .find("FAILURE")
            .chain(self.find("ERROR"))
            .filter_map(|rest| rest.split(' ').nth(1)?.parse::<u32>().ok())
            // The upper half tells which program found the error.
            .map(|code| code & 0xffff);
        let codes: Vec<_> = codes.collect();
        if codes.contains(&NO_PINENTRY) || codes.contains(&NO_PASSPHRASE) {
            KeyError::PassphraseNeeded.into()
        } else if codes.contains(&BAD_PASSPHRASE) {
            KeyError::WrongPassphrase.into()
        } else {
            GnupgError::Failed(self.problem.clone()).into()
        }
    }
}

/// Reads what GnuPG says about signatures, in the format of the file `DETAILS`.
fn judge(status: &[String]) -> Vec<Judged> {
    let mut found: Vec<Judged> = Vec::new();
    // Whether the line with the whole fingerprint has come. It is only written
    // for genuine signatures.
    let mut proven = Vec::new();
    let mut verdicts = Vec::new();
    for line in status {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        if word == "NEWSIG" {
            found.push(Judged {
                verdict: Verdict::UnknownKey,
                belief: Belief::Unconfirmed,
                key: String::new(),
                signed_with: String::new(),
                name: String::new(),
                created: None,
                hash: None,
            });
            proven.push(false);
            verdicts.push(Vec::new());
            continue;
        }
        let last = found.last_mut().zip(proven.last_mut());
        let Some(((judged, proven), verdicts)) = last.zip(verdicts.last_mut()) else {
            continue;
        };
        let fields: Vec<_> = rest.split(' ').collect();
        let field = |index: usize| fields.get(index).copied().unwrap_or_default();
        let verdict = match word {
            "GOODSIG" => Some(Verdict::Valid),
            "EXPSIG" | "EXPKEYSIG" => Some(Verdict::Expired),
            "REVKEYSIG" => Some(Verdict::Revoked),
            "BADSIG" => Some(Verdict::Invalid),
            _ => None,
        };
        if let Some(verdict) = verdict {
            let (id, name) = rest.split_once(' ').unwrap_or((rest, ""));
            id.clone_into(&mut judged.key);
            id.clone_into(&mut judged.signed_with);
            judged.name = unescape_percent(name);
            verdicts.push(verdict);
            continue;
        }
        match word {
            "ERRSIG" => {
                let id = if field(6).len() > 1 {
                    field(6)
                } else {
                    field(0)
                };
                id.clone_into(&mut judged.key);
                id.clone_into(&mut judged.signed_with);
                judged.created = field(4).parse().ok();
                verdicts.push(Verdict::UnknownKey);
            }
            "VALIDSIG" => {
                *proven = true;
                judged.hash = field(7).parse().ok();
                field(0).clone_into(&mut judged.signed_with);
                field(9).clone_into(&mut judged.key);
                judged.created = field(2).parse().ok();
            }
            // With the model `always`, nobody confirmed anything.
            "TRUST_ULTIMATE" | "TRUST_FULLY" if field(1) != "always" => {
                judged.belief = Belief::Confirmed;
            }
            "TRUST_NEVER" => judged.belief = Belief::Rejected,
            _ => {}
        }
    }
    for ((judged, proven), verdicts) in found.iter_mut().zip(proven).zip(verdicts) {
        judged.verdict = match &verdicts[..] {
            [] => Verdict::UnknownKey,
            [verdict @ (Verdict::Invalid | Verdict::UnknownKey)] => verdict.clone(),
            // GnuPG still accepts these, but others can make them too.
            [Verdict::Valid] if proven && judged.hash.and_then(broken_hash).is_some() => {
                Verdict::Weak
            }
            [verdict] if proven => verdict.clone(),
            // This is never written, so nothing of it can be relied on.
            _ => Verdict::Invalid,
        };
    }
    found
}

/// The name that GnuPG holds for genuine, from its list of one key: the given one
/// if possible, and otherwise the first. People can write any name on their keys.
fn confirmed_name(listing: &str, name: &str) -> Option<String> {
    let mut names = listing.lines().filter_map(|line| {
        let fields: Vec<_> = line.split(':').collect();
        let is_confirmed = fields[0] == "uid" && matches!(fields.get(1), Some(&("f" | "u")));
        is_confirmed.then(|| unescape(fields.get(9).copied().unwrap_or_default()))
    });
    let first = names.next()?;
    if first == name || names.any(|other| other == name) {
        return Some(name.to_owned());
    }
    Some(first)
}

/// Whether the signatures explain that GnuPG was not satisfied.
fn explain_failure(signatures: &[Judged]) -> bool {
    let is_fine = |s: &Judged| s.verdict == Verdict::Valid && s.belief != Belief::Rejected;
    !signatures.iter().all(is_fine)
}

/// Passes data on. A program that stops reading early says so by itself, but an
/// error of the source must not look like the end of the data.
fn feed(mut from: impl Read, mut to: impl Write) -> io::Result<()> {
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let size = match from.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(size) => size,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if to.write_all(&buffer[..size]).is_err() {
            return Ok(());
        }
    }
}

fn drain(mut from: impl Read, to: &mut impl Write) -> io::Result<()> {
    let mut buffer = Zeroizing::new(vec![0; 64 * 1024]);
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return to.flush(),
            Ok(size) => to.write_all(&buffer[..size])?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Moves the data through a running program. Returns what it says to people.
fn converse(
    child: &mut Child,
    first: &[u8],
    input: impl Read + Send,
    output: &mut impl Write,
) -> io::Result<String> {
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let missing = || io::Error::from(io::ErrorKind::BrokenPipe);
    let (mut stdin, stdout) = (stdin.ok_or_else(missing)?, stdout.ok_or_else(missing)?);
    let mut stderr = stderr.ok_or_else(missing)?;
    std::thread::scope(|scope| {
        let fed = scope.spawn(move || {
            // If this fails, the program has ended, and says why.
            if stdin.write_all(first).is_err() {
                return Ok(());
            }
            feed(input, stdin)
        });
        let said = scope.spawn(move || {
            let mut said = Vec::new();
            stderr.read_to_end(&mut said).map(|_| said)
        });
        let drained = drain(stdout, output);
        if drained.is_err() {
            // Otherwise, the other threads could wait for ever.
            let _ = child.kill();
        }
        let failed = |_| io::Error::other("a thread failed");
        fed.join().map_err(failed)??;
        let said = said.join().map_err(failed)??;
        drained?;
        Ok(super::for_people(&said))
    })
}

impl Gnupg {
    /// Reads what GnuPG says about signatures, and which names it confirms. By
    /// itself, it states the main name of a key even if it only knows that
    /// another one is right.
    fn judge(&self, answer: &Answer) -> Result<Vec<Judged>, MessageError> {
        let mut signatures = judge(&answer.status);
        for judged in &mut signatures {
            if judged.belief != Belief::Confirmed {
                continue;
            }
            let arguments = ["--with-colons", "--list-keys", "--", &judged.key];
            let listing = self.gpg(Purpose::Discovery, || self.command(&arguments), b"")?;
            match confirmed_name(&String::from_utf8_lossy(&listing), &judged.name) {
                Some(name) => judged.name = name,
                None => judged.belief = Belief::Unconfirmed,
            }
        }
        Ok(signatures)
    }

    /// Writes a key with its secret, as text.
    pub(super) fn write_secret(
        &self,
        fingerprint: &str,
        passphrase: &SecretString,
        output: &mut impl Write,
    ) -> Result<(), GnupgError> {
        let arguments = ["--armor", "--export-secret-keys"];
        let operands = [OsStr::new(fingerprint)];
        let answer = self.work(&arguments, &operands, Some(passphrase), io::empty(), output);
        let error = match answer {
            Ok(answer) if answer.success => return Ok(()),
            Ok(answer) => answer.error(),
            Err(error) => error,
        };
        Err(match error {
            MessageError::Key(error) => error.into(),
            MessageError::Gnupg(error) => error,
            MessageError::Io(error) => error.into(),
            other => GnupgError::Failed(other.to_string()),
        })
    }

    /// Runs `gpg` on `input`, and collects what it reports for programs.
    fn work(
        &self,
        arguments: &[&str],
        operands: &[&OsStr],
        passphrase: Option<&SecretString>,
        input: impl Read + Send,
        output: &mut impl Write,
    ) -> Result<Answer, MessageError> {
        // Nobody else can look into this folder, or put something there.
        let folder = private_temp_dir("keymanager-")?;
        let status = folder.path().join("status");
        // The network says who reads a message, and when.
        let mut command = self.command(&["--no-auto-key-retrieve", "--status-file"]);
        command.arg(&status);
        let mut first = Zeroizing::new(Vec::new());
        if let Some(passphrase) = passphrase.map(ExposeSecret::expose_secret) {
            command.args(["--pinentry-mode", "loopback", "--passphrase-fd", "0"]);
            // Large enough at once, so that no copy of the secret is left behind.
            first.reserve_exact(passphrase.len() + 1);
            first.extend_from_slice(passphrase.as_bytes());
            first.push(b'\n');
        } else {
            // Otherwise, GnuPG would open a window of its own.
            command.args(["--pinentry-mode", "error"]);
        }
        command.args(arguments).arg("--").args(operands);
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .logged()
            .input(Input::Data)
            .spawn()
            .map_err(GnupgError::from_start)?;
        let problem = converse(&mut child, &first, input, output);
        let success = child.wait()?.success();
        let problem = problem?;
        let status = match std::fs::read(&status) {
            Ok(status) => String::from_utf8_lossy(&status).into_owned(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(GnupgError::Failed(problem).into());
            }
            Err(error) => return Err(error.into()),
        };
        let lines = status.lines().filter_map(|line| line.strip_prefix(STATUS));
        Ok(Answer {
            status: lines.map(str::to_owned).collect(),
            success,
            problem,
        })
    }

    /// Signs data with the key that has this fingerprint, and returns text.
    ///
    /// # Errors
    /// Fails when GnuPG needs a passphrase and none was given, or it is wrong, or
    /// GnuPG insists on an algorithm that is no longer secure.
    pub fn sign(
        &self,
        fingerprint: &str,
        form: Form,
        passphrase: Option<&SecretString>,
        input: impl Read + Send,
    ) -> Result<String, MessageError> {
        let form = match form {
            Form::Separate => "--detach-sign",
            Form::ClearText => "--clear-sign",
        };
        let arguments = [
            "--personal-digest-preferences",
            HASHES,
            "--local-user",
            fingerprint,
            "--armor",
            form,
        ];
        let mut signature = Vec::new();
        let answer = self.work(&arguments, &[], passphrase, input, &mut signature)?;
        answer.check_signed()?;
        String::from_utf8(signature).map_err(|_| MessageError::Unrecognized("signature"))
    }

    /// Signs data with the key that has this fingerprint, and encrypts both for
    /// recipients whose public keys need not be in the keyring.
    ///
    /// # Errors
    /// Fails when GnuPG needs a passphrase and none was given, or it is wrong, or
    /// GnuPG cannot use one of the public keys. What was written until then must be
    /// discarded.
    pub fn encrypt_signed(
        &self,
        fingerprint: &str,
        recipients: &[SignedPublicKey],
        armor: bool,
        passphrase: Option<&SecretString>,
        input: impl Read + Send,
        output: &mut impl Write,
    ) -> Result<(), MessageError> {
        if recipients.is_empty() {
            return Err(MessageError::NoRecipient);
        }
        // Nobody else can replace the keys in this folder.
        let folder = private_temp_dir("keymanager-")?;
        let mut files = Vec::new();
        for (index, recipient) in recipients.iter().enumerate() {
            let file = folder.path().join(index.to_string());
            std::fs::write(&file, recipient.to_bytes().map_err(KeyError::from)?)?;
            let file = file.into_os_string().into_string();
            files.push(file.map_err(|_| io::Error::from(io::ErrorKind::InvalidFilename))?);
        }
        let mut arguments = vec![
            // Only for these, whatever the settings of GnuPG say.
            "--no-encrypt-to",
            "--no-default-recipient",
            "--personal-digest-preferences",
            HASHES,
            "--local-user",
            fingerprint,
            "--encrypt",
            "--sign",
        ];
        if armor {
            arguments.push("--armor");
        }
        for file in &files {
            arguments.extend(["--recipient-file", file]);
        }
        let answer = self.work(&arguments, &[], passphrase, input, output)?;
        answer.check_signed()?;
        if answer.has("END_ENCRYPTION") {
            Ok(())
        } else {
            Err(answer.error())
        }
    }

    /// Checks separate signatures over data.
    ///
    /// # Errors
    /// Fails when the data cannot be read, or GnuPG cannot read the signature.
    pub fn verify(
        &self,
        signature: &[u8],
        data: impl Read + Send,
    ) -> Result<Vec<Judged>, MessageError> {
        let folder = private_temp_dir("keymanager-")?;
        let file = folder.path().join("signature");
        std::fs::write(&file, signature)?;
        let operands = [file.as_os_str(), OsStr::new("-")];
        let answer = self.work(&["--verify"], &operands, None, data, &mut io::sink())?;
        let signatures = self.judge(&answer)?;
        if !answer.success && !explain_failure(&signatures) {
            return Err(GnupgError::Failed(answer.problem).into());
        }
        Ok(signatures)
    }

    /// Checks data with signatures around it or below it. Returns the data that
    /// GnuPG saw, which must be used instead of any other reading of the message.
    ///
    /// # Errors
    /// Fails when GnuPG cannot read the message, or it is encrypted.
    pub fn open_signed(
        &self,
        message: &[u8],
    ) -> Result<(Vec<Judged>, Zeroizing<Vec<u8>>), MessageError> {
        let mut contents = Zeroizing::new(Vec::new());
        let answer = self.work(&["--decrypt"], &[], None, message, &mut *contents)?;
        let signatures = self.judge(&answer)?;
        let is_encrypted = answer.has("BEGIN_DECRYPTION");
        if is_encrypted || (!answer.success && !explain_failure(&signatures)) {
            return Err(GnupgError::Failed(answer.problem).into());
        }
        Ok((signatures, contents))
    }

    /// Decrypts a message and checks the signatures in it.
    ///
    /// # Errors
    /// Fails when GnuPG needs a passphrase and none was given, or it is wrong, or
    /// the message was changed. What was written until then must be discarded.
    pub fn decrypt(
        &self,
        passphrase: Option<&SecretString>,
        input: impl Read + Send,
        output: &mut impl Write,
    ) -> Result<Vec<Judged>, MessageError> {
        let answer = self.work(&["--decrypt"], &[], passphrase, input, output)?;
        let is_open = answer.has("DECRYPTION_OKAY") && !answer.has("DECRYPTION_FAILED");
        let signatures = self.judge(&answer)?;
        if is_open && (answer.success || explain_failure(&signatures)) {
            return Ok(signatures);
        }
        if answer.has("DECRYPTION_KEY") {
            // The key was right, so the contents are at fault.
            return Err(MessageError::Damaged(answer.problem));
        }
        Err(answer.error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "C61675F7D020FBA723CC59F14EF7E5FA05727EAF";

    fn read(lines: &[&str]) -> Vec<(Verdict, Belief)> {
        let lines: Vec<_> = lines.iter().map(|line| (*line).to_owned()).collect();
        let judged = judge(&lines).into_iter();
        judged.map(|j| (j.verdict, j.belief)).collect()
    }

    #[test]
    fn genuine_signature_is_described_completely() {
        let lines = [
            "NEWSIG me@example.org".to_owned(),
            "GOODSIG 4EF7E5FA05727EAF Me %25 <me@example.org>".to_owned(),
            format!("VALIDSIG 1234 2026-12-30 1798591794 0 4 0 19 8 00 {KEY}"),
            "TRUST_FULLY 0 pgp".to_owned(),
        ];
        let expected = Judged {
            verdict: Verdict::Valid,
            belief: Belief::Confirmed,
            key: KEY.to_owned(),
            signed_with: "1234".to_owned(),
            name: "Me % <me@example.org>".to_owned(),
            created: Some(1_798_591_794),
            hash: Some(8),
        };
        assert_eq!(judge(&lines), [expected]);
    }

    #[test]
    fn only_a_complete_answer_counts() {
        use Belief::{Confirmed, Rejected, Unconfirmed};
        let good = "GOODSIG 4EF7E5FA05727EAF Me";
        let valid = "VALIDSIG 1234 2026-12-30 1 0 4 0 19 8 00 1234";
        let trusted = "TRUST_ULTIMATE 0 pgp";
        let sha1 = "VALIDSIG 1234 2026-12-30 1 0 4 0 17 2 00 1234";
        let cases: [(&[&str], _); 15] = [
            (&[good, sha1], (Verdict::Weak, Unconfirmed)),
            (&[good, sha1, trusted], (Verdict::Weak, Confirmed)),
            (
                &["REVKEYSIG 4EF7 Me", sha1],
                (Verdict::Revoked, Unconfirmed),
            ),
            (&[good, valid], (Verdict::Valid, Unconfirmed)),
            (&[good, valid, trusted], (Verdict::Valid, Confirmed)),
            (
                &[good, valid, "TRUST_FULLY 0 always"],
                (Verdict::Valid, Unconfirmed),
            ),
            (
                &[good, valid, "TRUST_MARGINAL 0 pgp"],
                (Verdict::Valid, Unconfirmed),
            ),
            (
                &[good, valid, "TRUST_NEVER 0 pgp"],
                (Verdict::Valid, Rejected),
            ),
            (&[good], (Verdict::Invalid, Unconfirmed)),
            (&[valid], (Verdict::UnknownKey, Unconfirmed)),
            (
                &["BADSIG 4EF7 Me", good, valid],
                (Verdict::Invalid, Unconfirmed),
            ),
            (
                &["BADSIG 4EF7E5FA05727EAF Me"],
                (Verdict::Invalid, Unconfirmed),
            ),
            (
                &["EXPKEYSIG 4EF7 Me", valid],
                (Verdict::Expired, Unconfirmed),
            ),
            (
                &["REVKEYSIG 4EF7 Me", valid],
                (Verdict::Revoked, Unconfirmed),
            ),
            (
                &["ERRSIG 4EF7 19 8 00 1 9 -"],
                (Verdict::UnknownKey, Unconfirmed),
            ),
        ];
        for (lines, expected) in cases {
            let lines = [&["NEWSIG"], lines].concat();
            assert_eq!(read(&lines), [expected], "{lines:?}");
        }
        // Without a signature, words about one mean nothing.
        assert_eq!(read(&[good, valid, trusted]), []);
    }

    #[test]
    fn trust_in_one_key_says_nothing_about_the_next() {
        let good = "GOODSIG 4EF7E5FA05727EAF Me";
        let valid = "VALIDSIG 1234 2026-12-30 1 0 4 0 19 8 00 1234";
        let lines = [
            "NEWSIG",
            good,
            valid,
            "TRUST_ULTIMATE 0 pgp",
            "NEWSIG",
            good,
            valid,
        ];
        let expected = [
            (Verdict::Valid, Belief::Confirmed),
            (Verdict::Valid, Belief::Unconfirmed),
        ];
        assert_eq!(read(&lines), expected);
    }

    #[test]
    fn failed_source_does_not_look_like_the_end() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
        let source = (&b"start"[..]).chain(Broken);
        assert!(feed(source, io::sink()).is_err());
    }
}
