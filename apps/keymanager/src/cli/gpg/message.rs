//! Signs, checks, encrypts and decrypts for programs that call `gpg`.

use super::unlock::{is_held, opener, sign_detached, signer};
use super::{
    Action, Known, Options, all_unknown, created_line, has_real, input_file, leave_to, read_file,
    read_input, real, report, trust_for,
};
use crate::cli::message::{Input, open};
use crate::contacts::open_book;
use crate::messages::{
    contact_of, for_terminal, keys_for, other_revocation, printable, tell, with_extension,
    write_file, write_stdout,
};
use anyhow::{Context as _, Result, anyhow, bail};
use km_discovery::contacts::{Kind as ContactKind, Trust};
use km_pgp::message::{self, Checked, Kind, MessageError, Recipient, Sealed, Verdict, detect};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart, StoreError};
use km_platform::fs::{Access, Existing, private_temp_dir, write_private};
use km_platform::paths::Paths;
use std::borrow::Cow;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufReader, IsTerminal as _, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

/// Everything about one call of the program.
pub(super) struct Call<'a> {
    pub options: &'a Options,
    pub arguments: &'a [OsString],
    pub paths: &'a Paths,
}

/// Input that is read more than once, also by the real `gpg`.
enum Source<'a> {
    File(&'a Path),
    /// Standard input, or a pipe with a name, as shells make it for `<(command)`.
    /// They can be read only once.
    Read {
        data: Vec<u8>,
        name: Option<&'a Path>,
    },
}

impl<'a> Source<'a> {
    /// `None` is standard input.
    fn new(file: Option<&'a Path>) -> Result<Self> {
        let Some(file) = file else {
            let (data, name) = (read_input()?, None);
            return Ok(Self::Read { data, name });
        };
        let is_pipe = |file: std::fs::Metadata| !file.is_file() && !file.is_dir();
        if file.metadata().is_ok_and(is_pipe) {
            let data = read_file(file)?;
            let name = Some(file);
            return Ok(Self::Read { data, name });
        }
        Ok(Self::File(file))
    }

    fn open(&self) -> Result<Box<dyn Input + '_>> {
        match self {
            Self::File(file) => open(file),
            Self::Read { data, .. } => Ok(Box::new(&data[..])),
        }
    }

    fn read(&self) -> Result<Cow<'_, [u8]>> {
        Ok(match self {
            Self::File(file) => read_file(file)?.into(),
            Self::Read { data, .. } => data.into(),
        })
    }
}

impl Call<'_> {
    fn status(&self, lines: &str) -> Result<()> {
        report(self.options.status, lines)
    }

    /// Leaves everything to the real `gpg`, before standard input was read.
    fn leave(&self, reason: anyhow::Error) -> Result<ExitCode> {
        leave_to("gpg", self.arguments, self.paths, reason)
    }

    /// Leaves everything to the real `gpg`, also what was read already.
    fn leave_with(&self, sources: &[&Source<'_>], reason: anyhow::Error) -> Result<ExitCode> {
        if has_real("gpg") {
            self.real(sources)
        } else {
            Err(reason)
        }
    }

    fn real(&self, sources: &[&Source<'_>]) -> Result<ExitCode> {
        let mut arguments = self.arguments.to_vec();
        let mut input = None;
        // Exists until the other program has ended.
        let mut folder = None;
        for (number, source) in sources.iter().enumerate() {
            let Source::Read { data, name } = source else {
                continue;
            };
            let Some(name) = name else {
                input = Some(&data[..]);
                continue;
            };
            let folder = match &mut folder {
                Some(folder) => folder,
                None => folder.insert(private_temp_dir("keymanager-")?),
            };
            let copy = folder.path().join(number.to_string());
            write_private(&copy, data, Existing::Keep)?;
            // The files are at the end.
            if let Some(argument) = arguments.iter_mut().rev().find(|a| *a == name.as_os_str()) {
                *argument = copy.into();
            }
        }
        real("gpg", &arguments, input, self.paths)
    }

    /// Writes the result once it is complete. `usual` is its name if the caller
    /// did not choose one, and `None` means standard output.
    fn write<T>(
        &self,
        usual: Option<PathBuf>,
        access: Access,
        write: impl FnOnce(&mut dyn Write) -> Result<T>,
    ) -> Result<T> {
        let file = match &self.options.output {
            Some(output) => (output != Path::new("-")).then(|| output.clone()),
            None => usual,
        };
        if let Some(file) = file {
            return write_file(&file, self.options.replace, access, |output| write(output));
        }
        // Held back in memory, because it may turn out to be wrong.
        let mut output = Zeroizing::new(Vec::new());
        let result = write(&mut *output)?;
        write_stdout(&output)?;
        Ok(result)
    }

    /// Like [`Self::write`], for contents that somebody else wrote. In a terminal,
    /// they could imitate what this program says about them.
    fn write_contents<T>(
        &self,
        access: Access,
        write: impl FnOnce(&mut dyn Write) -> Result<T>,
    ) -> Result<T> {
        let has_file = matches!(&self.options.output, Some(output) if output != Path::new("-"));
        if has_file || !io::stdout().is_terminal() {
            return self.write(None, access, write);
        }
        let mut output = Zeroizing::new(Vec::new());
        let result = write(&mut *output)?;
        let text = for_terminal(&output).context(
            "the contents are not text, so they are not shown here. Choose a file for them with \
             --output",
        )?;
        write_stdout(text.as_bytes())?;
        Ok(result)
    }

    /// Whether we have the secret of a key, or can ask for the PIN of its card.
    fn can_use(&self, key: &KeyEntry) -> bool {
        // The real one can do more for a program that forbids questions.
        key.secret != SecretPart::Missing
            || (key.has_secret()
                && (!self.options.batch || !has_real("gpg") || is_held(key, self.paths)))
    }

    /// The key to sign with, or `None` if only the real `gpg` may have it.
    fn signing_key(&self) -> Result<Option<KeyEntry>> {
        // Without a name, the real one has a default key.
        let Some(query) = self.options.key.as_deref() else {
            return Ok(None);
        };
        match KeyStore::new(self.paths.openpgp()).find_exact(query) {
            Ok(key) => Ok(self.can_use(&key).then_some(key)),
            Err(StoreError::NotFound(_)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn no_signing_key(&self) -> anyhow::Error {
        match &self.options.key {
            Some(query) => anyhow!("there is no key {query} to sign with"),
            None => {
                anyhow!("name the key with --local-user; git takes it from user.signingkey")
            }
        }
    }

    pub fn sign(&self, action: Action) -> Result<ExitCode> {
        let Some(key) = self.signing_key()? else {
            return self.leave(self.no_signing_key());
        };
        let (options, paths, batch) = (self.options, self.paths, self.options.batch);
        let file = input_file(options)?;
        let input = file.unwrap_or(Path::new("-"));
        let usual = |binary| {
            file.map(|file| with_extension(file, if options.armor { "asc" } else { binary }))
        };
        let (kind, details) = match action {
            Action::SignDetached => {
                let mut data = Vec::new();
                open(input)?
                    .read_to_end(&mut data)
                    .with_context(|| format!("cannot read {}", input.display()))?;
                let signature = sign_detached(&key, &data, batch, paths)?;
                let details = message::details(signature.as_bytes())?;
                let signature = if options.armor {
                    signature.into_bytes()
                } else {
                    message::without_armor(&signature)?
                };
                self.write(usual("sig"), Access::Default, |output| {
                    Ok(output.write_all(&signature)?)
                })?;
                let details = details.into_iter().next();
                ('D', details.context("the signature is empty")?)
            }
            Action::SignText => {
                let mut text = String::new();
                open(input)?
                    .read_to_string(&mut text)
                    .context("only text can be signed with --clear-sign")?;
                let signer = signer(&key, batch, paths)?;
                let clear_signed = message::sign_text(&signer, &text)?;
                let (checked, _) = message::verify_text(&clear_signed, &[])?;
                let usual = file.map(|file| with_extension(file, "asc"));
                self.write(usual, Access::Default, |output| {
                    Ok(output.write_all(clear_signed.as_bytes())?)
                })?;
                let checked = checked.into_iter().next();
                ('C', checked.context("the signature is empty")?.details)
            }
            _ => {
                let signer = signer(&key, batch, paths)?;
                let details = signer.details();
                let format = message::Options {
                    signer: Some(signer),
                    armor: options.armor,
                    ..message::Options::default()
                };
                self.write(usual("gpg"), Access::Default, |output| {
                    Ok(message::sign_message(&format, open(input)?, output)?)
                })?;
                ('S', details)
            }
        };
        self.status(&format!(
            "BEGIN_SIGNING H{}\n{}",
            details.hash_algorithm,
            created_line(kind, &details)
        ))?;
        let note = match action {
            Action::SignDetached => "Signed for git",
            _ => "Signed for a program",
        };
        crate::activity::record(paths, note, key.info.name());
        Ok(ExitCode::SUCCESS)
    }

    pub fn encrypt(&self, sign: bool) -> Result<ExitCode> {
        let options = self.options;
        if options.recipients.is_empty() {
            return self.leave(MessageError::NoRecipient.into());
        }
        let store = KeyStore::new(self.paths.openpgp());
        let contacts = open_book(self.paths)?;
        let mut recipients = Vec::new();
        for query in &options.recipients {
            let key = match store.find_exact(query) {
                Ok(key) => key,
                // The real one may know all of them.
                Err(error @ StoreError::NotFound(_)) => return self.leave(error.into()),
                Err(error) => return Err(error.into()),
            };
            let name = printable(key.info.name());
            let id = &key.info.fingerprint;
            match trust_for(&contacts, &key, query) {
                "NEVER" => {
                    self.status(&format!("INV_RECP 10 {id}"))?;
                    bail!("you rejected the key {id} of {name}, so nothing is encrypted for it");
                }
                "UNDEFINED" if !options.trust_all => {
                    let reason = match contact_of(&contacts, ContactKind::OpenPgp, id) {
                        Some((contact, Trust::Verified)) => anyhow!(
                            "you verified the key {id} of {contact}, but `{}` is not among their \
                             addresses. The owner of a key chooses the names on it. If it is \
                             right, add it with `keymanager contacts add NAME --address ADDRESS`",
                            printable(query)
                        ),
                        _ => anyhow!(
                            "nobody has confirmed that the key {id} belongs to {name}; compare it \
                             with its owner and use `keymanager contacts trust`, or add \
                             --always-trust"
                        ),
                    };
                    if key.info.version == 4 && has_real("gpg") {
                        // The user may have confirmed it there.
                        return self.leave(reason);
                    }
                    self.status(&format!("INV_RECP 10 {id}"))?;
                    return Err(reason);
                }
                _ => {}
            }
            if let Some(note) = other_revocation(&key.info) {
                tell(&format!("km-gpg: WARNING: {note}"));
            }
            recipients.push(Recipient::new(&store.public_key(id)?)?);
        }
        let signer = if sign {
            let Some(key) = self.signing_key()? else {
                return self.leave(self.no_signing_key());
            };
            Some(signer(&key, options.batch, self.paths)?)
        } else {
            None
        };
        let details = signer.as_ref().map(message::Signer::details);
        let format = message::Options {
            recipients,
            signer,
            armor: options.armor,
            ..message::Options::default()
        };
        let file = input_file(options)?;
        let input = open(file.unwrap_or(Path::new("-")))?;
        let extension = if options.armor { "asc" } else { "gpg" };
        let usual = file.map(|file| with_extension(file, extension));
        self.write(usual, Access::Default, |output| {
            Ok(message::encrypt(&format, input, output)?)
        })?;
        if let Some(details) = details {
            self.status(&created_line('S', &details))?;
        }
        // Both formats notice changes; 9 is AES with 256 bits.
        self.status("BEGIN_ENCRYPTION 2 9\nEND_ENCRYPTION")?;
        Ok(ExitCode::SUCCESS)
    }

    pub fn decrypt(&self) -> Result<ExitCode> {
        let source = Source::new(input_file(self.options)?)?;
        let mut input = source.open()?;
        match detect(input.fill_buf()?) {
            Some(Kind::Message) => {}
            Some(Kind::SignedText) if !self.options.list_only => {
                drop(input);
                return self.signed(&source, true);
            }
            _ => return self.leave_with(&[&source], anyhow!("this is not an encrypted message")),
        }
        let sealed = Sealed::read(input)?;
        if self.options.list_only {
            for (id, _) in sealed.addressees() {
                // The words and the name that programs look for.
                tell(&format!("gpg: public key is {id}"));
            }
            return Ok(ExitCode::SUCCESS);
        }
        if !sealed.is_encrypted() {
            drop(sealed);
            return self.signed(&source, true);
        }
        let keys = KeyStore::new(self.paths.openpgp());
        let mut candidates = keys_for(&sealed, &keys)?;
        candidates.retain(|key| self.can_use(key));
        let [key] = &candidates[..] else {
            let reason = if candidates.is_empty() {
                let ids = sealed.addressees();
                let lines: Vec<_> = ids
                    .iter()
                    .map(|(id, _)| format!("NO_SECKEY {id}"))
                    .collect();
                if !has_real("gpg") {
                    self.status(&(lines.join("\n") + "\nDECRYPTION_FAILED"))?;
                }
                anyhow!("you do not have a key that opens this message")
            } else {
                anyhow!("the message does not say which key opens it; use `keymanager decrypt`")
            };
            return self.leave_with(&[&source], reason);
        };
        for (id, algorithm) in sealed.addressees() {
            self.status(&format!("ENC_TO {id} {algorithm} 0"))?;
        }
        let known = Known::load(self.paths)?;
        let result = opener(key, &sealed, self.options.batch, self.paths).and_then(|opener| {
            self.write_contents(Access::Private, |output| {
                let mut output = output;
                let checked = sealed.open(&[opener], &[], &known.keys, &mut output)?;
                refuse_forged(&checked)?;
                Ok(checked)
            })
        });
        let checked = match result {
            Ok(checked) => checked,
            Err(error) => {
                self.status("BEGIN_DECRYPTION\nDECRYPTION_FAILED\nEND_DECRYPTION")?;
                return Err(error);
            }
        };
        self.status("BEGIN_DECRYPTION\nPLAINTEXT 62 0 ")?;
        let code = known.report(self.options.status, &checked)?;
        self.status("DECRYPTION_OKAY\nGOODMDC\nEND_DECRYPTION")?;
        crate::activity::record(self.paths, "Decrypted for a program", key.info.name());
        Ok(ExitCode::from(code))
    }

    /// Checks a file that has both the data and a signature. `write` says
    /// whether the caller wants the data.
    fn signed(&self, source: &Source<'_>, write: bool) -> Result<ExitCode> {
        let known = Known::load(self.paths)?;
        let mut input = source.open()?;
        let mut contents = Zeroizing::new(Vec::new());
        let checked = match detect(input.fill_buf()?) {
            Some(Kind::SignedText) => {
                let mut text = String::new();
                input.read_to_string(&mut text)?;
                message::verify_text(&text, &known.keys).map(|(checked, text)| {
                    contents.extend_from_slice(text.as_bytes());
                    checked
                })
            }
            _ => match Sealed::read(input) {
                Ok(sealed) if sealed.is_encrypted() => bail!("this message is encrypted"),
                Ok(sealed) => sealed.open(&[], &[], &known.keys, &mut *contents),
                Err(error) => Err(error),
            },
        };
        let checked = match checked {
            Ok(checked) if !all_unknown(&checked) => checked,
            // Perhaps in a form that only gpg reads.
            _ if has_real("gpg") => return self.real(&[source]),
            checked => checked?,
        };
        if checked.is_empty() {
            bail!("there is no signature");
        }
        let code = known.report(self.options.status, &checked)?;
        if write && refuse_forged(&checked).is_ok() {
            self.write_contents(Access::Default, |output| Ok(output.write_all(&contents)?))?;
        }
        Ok(ExitCode::from(code))
    }

    pub fn verify(&self) -> Result<ExitCode> {
        let [signature_file, data_file] = &self.options.files[..] else {
            return self.verify_one();
        };
        let name = |file: &'_ PathBuf| (file != Path::new("-")).then(|| file.clone());
        let (signature, data) = (name(signature_file), name(data_file));
        if signature.is_none() && data.is_none() {
            bail!("only one of the two files can be standard input");
        }
        let signature = Source::new(signature.as_deref())?;
        let data = Source::new(data.as_deref())?;
        let known = Known::load(self.paths)?;
        let open = || -> io::Result<Box<dyn Read + '_>> {
            Ok(match &data {
                Source::File(file) => Box::new(BufReader::new(File::open(file)?)),
                Source::Read { data, .. } => Box::new(&data[..]),
            })
        };
        let checked = match message::verify(&signature.read()?, open, &known.keys) {
            Ok(checked) if !all_unknown(&checked) => checked,
            // Perhaps in a form that only gpg reads.
            _ if has_real("gpg") => return self.real(&[&signature, &data]),
            checked => checked?,
        };
        let code = known.report(self.options.status, &checked)?;
        Ok(ExitCode::from(code))
    }

    /// Checks one file, which must have the data in it.
    fn verify_one(&self) -> Result<ExitCode> {
        let Ok(file) = input_file(self.options) else {
            return self.leave(anyhow!("--verify needs the signature and the signed file"));
        };
        let source = Source::new(file)?;
        let kind = detect(source.open()?.fill_buf()?);
        if let Some(Kind::SignedText | Kind::Message) = kind {
            self.signed(&source, false)
        } else {
            // Next to a file of the same name.
            let reason = anyhow!("--verify needs the signature and the signed file");
            self.leave_with(&[&source], reason)
        }
    }
}

/// Someone may have changed the contents of a message with a wrong signature.
fn refuse_forged(signatures: &[Checked]) -> Result<()> {
    let is_wrong = |checked: &Checked| checked.verdict == Verdict::Invalid;
    if signatures.iter().any(is_wrong) {
        bail!("the signature is WRONG, so the contents are withheld");
    }
    Ok(())
}
