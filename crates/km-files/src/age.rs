//! Encryption in the format of age, <https://c2sp.org/age>.

use crate::error::Error;
use crate::progress::copy;
use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::{DecryptError, Decryptor, EncryptError, Encryptor, pq, scrypt, x25519};
use km_core::algorithm::{Family, Strength};
use secrecy::{ExposeSecret, SecretString};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};

const MAGIC: &[u8] = b"age-encryption.org/";
const ARMOR: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
const FILE: &str = "a file encrypted with age";
/// Enough for thousands of recipients.
const HEADER_LIMIT: usize = 16 * 1024 * 1024;
/// Work for a password, the same as in the Go program: about a second.
const WORK_FACTOR: u8 = 18;
/// The most that a file may demand, also as in the Go program.
const MAX_WORK_FACTOR: u8 = 22;

/// Kinds of age keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// ML-KEM-768 and X25519 combined.
    #[default]
    Hybrid,
    /// X25519 only.
    X25519,
}

impl Algorithm {
    /// Every kind, with the recommended one first.
    pub const ALL: &[Self] = &[Self::Hybrid, Self::X25519];

    /// Stable name for the command line and JSON output.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Hybrid => "mlkem768-x25519",
            Self::X25519 => "x25519",
        }
    }

    /// Name shown to the user.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Hybrid => "ML-KEM-768 + X25519",
            Self::X25519 => "X25519",
        }
    }

    /// Resistance to quantum computers.
    #[must_use]
    pub const fn strength(self) -> Strength {
        match self {
            Self::Hybrid => Strength::Hybrid,
            Self::X25519 => Strength::Classical,
        }
    }

    /// Which kind of classical algorithm this is, if it is one.
    #[must_use]
    pub const fn family(self) -> Option<Family> {
        match self {
            Self::Hybrid => None,
            Self::X25519 => Some(Family::SmallCurve),
        }
    }

    /// The most important part of [`Self::note`], in a few words.
    #[must_use]
    pub const fn brief(self) -> &'static str {
        match self {
            Self::Hybrid => "Needs age 1.3 or newer",
            Self::X25519 => "For older software",
        }
    }

    /// One sentence that helps the user choose.
    #[must_use]
    pub const fn note(self) -> &'static str {
        match self {
            Self::Hybrid => "Needs age 1.3 or compatible software.",
            Self::X25519 => "Not post-quantum. For older software.",
        }
    }

    /// Name of the header entries for this kind of key.
    const fn tag(self) -> &'static str {
        match self {
            Self::Hybrid => "mlkem768x25519",
            Self::X25519 => "X25519",
        }
    }
}

/// The public key of someone who can open a file.
#[derive(Clone)]
#[expect(deprecated, reason = "older software understands nothing else")]
enum PublicKey {
    Hybrid(Box<pq::Recipient>),
    X25519(x25519::Recipient),
}

/// Someone who can open a file.
#[derive(Clone)]
pub struct Recipient(PublicKey);

impl Recipient {
    /// Reads a key such as `age1pq1…` or `age1…`.
    ///
    /// # Errors
    /// Fails when the key is damaged or of a kind that needs a plugin.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let text = text.trim();
        let invalid = |reason| Error::InvalidRecipient {
            // The post-quantum ones have about 2000 characters.
            key: text.chars().take(24).collect(),
            reason,
        };
        if text.starts_with("AGE-SECRET-KEY-") || text.starts_with("age-secret-key-") {
            // Never repeat a private key in a message.
            return Err(Error::Unrecognized("a public key, but a private one"));
        }
        if text.starts_with("age1pq1") {
            let key = text.parse().map_err(invalid)?;
            return Ok(Self(PublicKey::Hybrid(Box::new(key))));
        }
        let Some(rest) = text.strip_prefix("age1") else {
            return Err(invalid("a public key starts with age1"));
        };
        // Neither `1` nor any other separator occurs in the data itself.
        if rest.contains('1') {
            return Err(invalid("keys that need an age plugin are not supported"));
        }
        Ok(Self(PublicKey::X25519(text.parse().map_err(invalid)?)))
    }

    /// Reads all keys of a text with one key per line. Lines that start with
    /// `#` are comments.
    ///
    /// # Errors
    /// Fails when any line is no key.
    pub fn parse_all(text: &str) -> Result<Vec<Self>, Error> {
        key_lines(text).map(Self::parse).collect()
    }

    /// The kind of key.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        match self.0 {
            PublicKey::Hybrid(_) => Algorithm::Hybrid,
            PublicKey::X25519(_) => Algorithm::X25519,
        }
    }

    fn as_dyn(&self) -> &dyn age::Recipient {
        match &self.0 {
            PublicKey::Hybrid(key) => &**key,
            PublicKey::X25519(key) => key,
        }
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            PublicKey::Hybrid(key) => key.fmt(f),
            PublicKey::X25519(key) => key.fmt(f),
        }
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Lines that are neither empty nor comments.
fn key_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

enum PrivateKey {
    Hybrid(Box<pq::Identity>),
    X25519(x25519::Identity),
}

/// A private key, which age calls an identity.
pub struct Identity(PrivateKey);

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({:?})", self.algorithm())
    }
}

impl Identity {
    /// Creates a private key.
    #[expect(deprecated, reason = "older software understands nothing else")]
    #[must_use]
    pub fn generate(algorithm: Algorithm) -> Self {
        Self(match algorithm {
            Algorithm::Hybrid => PrivateKey::Hybrid(Box::new(pq::Identity::generate())),
            Algorithm::X25519 => PrivateKey::X25519(x25519::Identity::generate()),
        })
    }

    /// Reads the only key of a file that is not encrypted.
    ///
    /// # Errors
    /// Fails when there is no key, or more than one.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut lines = key_lines(text);
        let line = lines.next().unwrap_or_default();
        let count = 1 + lines.count();
        let unrecognized = |_| Error::Unrecognized("a private key of age");
        let key = if line.starts_with("AGE-SECRET-KEY-PQ-1") {
            PrivateKey::Hybrid(Box::new(line.parse().map_err(unrecognized)?))
        } else {
            PrivateKey::X25519(line.parse().map_err(unrecognized)?)
        };
        if count > 1 {
            return Err(Error::SeveralKeys(count));
        }
        Ok(Self(key))
    }

    /// The key as text, as `age-keygen` writes it.
    pub(crate) fn to_text(&self) -> SecretString {
        match &self.0 {
            PrivateKey::Hybrid(key) => key.to_string(),
            PrivateKey::X25519(key) => key.to_string(),
        }
    }

    /// The matching public key.
    #[must_use]
    pub fn recipient(&self) -> Recipient {
        Recipient(match &self.0 {
            PrivateKey::Hybrid(key) => PublicKey::Hybrid(Box::new(key.to_public())),
            PrivateKey::X25519(key) => PublicKey::X25519(key.to_public()),
        })
    }

    /// The kind of key.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        match self.0 {
            PrivateKey::Hybrid(_) => Algorithm::Hybrid,
            PrivateKey::X25519(_) => Algorithm::X25519,
        }
    }

    fn as_dyn(&self) -> &dyn age::Identity {
        match &self.0 {
            PrivateKey::Hybrid(key) => &**key,
            PrivateKey::X25519(key) => key,
        }
    }
}

/// Who can open a file. The format allows only one of the two.
#[derive(Debug, Clone)]
pub enum Audience {
    /// The owners of these keys.
    Recipients(Vec<Recipient>),
    /// Everyone who knows this password.
    Password(SecretString),
}

/// Finds the classical keys among post-quantum ones, with which they cannot
/// share a file.
///
/// # Errors
/// Fails when both kinds are present.
pub fn check_mix<'a>(
    recipients: impl IntoIterator<Item = (&'a str, Algorithm)>,
) -> Result<(), Error> {
    let mut classical = Vec::new();
    let mut total = 0;
    for (name, algorithm) in recipients {
        total += 1;
        if algorithm == Algorithm::X25519 {
            classical.push(name.to_owned());
        }
    }
    if classical.is_empty() || classical.len() == total {
        return Ok(());
    }
    Err(Error::MixedRecipients(classical))
}

impl Audience {
    /// Whether a quantum computer could open the file later.
    #[must_use]
    pub fn is_quantum_safe(&self) -> bool {
        match self {
            Self::Recipients(keys) => keys
                .iter()
                .all(|key| key.algorithm().strength().is_quantum_safe()),
            Self::Password(_) => true,
        }
    }

    fn encryptor(&self) -> Result<Encryptor, Error> {
        let result = match self {
            Self::Recipients(keys) => {
                let texts: Vec<_> = keys.iter().map(ToString::to_string).collect();
                let kinds = keys.iter().map(Recipient::algorithm);
                check_mix(texts.iter().map(String::as_str).zip(kinds))?;
                Encryptor::with_recipients(keys.iter().map(Recipient::as_dyn))
            }
            Self::Password(password) if password.expose_secret().is_empty() => {
                return Err(Error::EmptyPassphrase);
            }
            Self::Password(password) => {
                let mut key = scrypt::Recipient::new(password.clone());
                key.set_work_factor(WORK_FACTOR);
                Encryptor::with_recipients(std::iter::once(&key as _))
            }
        };
        result.map_err(|error| match error {
            EncryptError::MissingRecipients => Error::NoRecipient,
            other => Error::Output(io::Error::other(other.to_string())),
        })
    }
}

/// Encrypts what `write` produces. The output must be discarded when this
/// fails.
///
/// # Errors
/// Fails when nobody could open the result, when the recipients cannot be
/// combined, or when `write` or writing the output fails.
pub fn encrypt_with<E: From<Error>>(
    audience: &Audience,
    armor: bool,
    output: impl Write,
    write: impl FnOnce(&mut dyn Write) -> Result<(), E>,
) -> Result<(), E> {
    let format = if armor {
        Format::AsciiArmor
    } else {
        Format::Binary
    };
    let encryptor = audience.encryptor()?;
    let output = ArmoredWriter::wrap_output(output, format).map_err(Error::Output)?;
    let mut writer = encryptor.wrap_output(output).map_err(Error::Output)?;
    write(&mut writer)?;
    let output = writer.finish().map_err(Error::Output)?;
    let mut output = output.finish().map_err(Error::Output)?;
    Ok(output.flush().map_err(Error::Output)?)
}

/// Encrypts data of any size. The output must be discarded when this fails.
///
/// # Errors
/// See [`encrypt_with`].
pub fn encrypt(
    audience: &Audience,
    armor: bool,
    mut input: impl Read,
    output: impl Write,
) -> Result<(), Error> {
    encrypt_with(audience, armor, output, |mut writer| {
        copy(&mut input, &mut writer, Error::Input, Error::Output)
    })
}

/// Whether a file starts like one of age.
#[must_use]
pub fn is_encrypted(start: &[u8]) -> bool {
    start.starts_with(MAGIC) || start.trim_ascii_start().starts_with(ARMOR)
}

/// What opens a file.
#[derive(Debug)]
pub enum Opener {
    /// A private key.
    Identity(Identity),
    /// The password of the file.
    Password(SecretString),
}

impl Opener {
    fn decryptor_key(&self) -> OpenerKey<'_> {
        match self {
            Self::Identity(identity) => OpenerKey::Identity(identity),
            Self::Password(password) => {
                let mut key = scrypt::Identity::new(password.clone());
                key.set_max_work_factor(MAX_WORK_FACTOR);
                OpenerKey::Password(key)
            }
        }
    }
}

enum OpenerKey<'a> {
    Identity(&'a Identity),
    Password(scrypt::Identity),
}

impl OpenerKey<'_> {
    fn as_dyn(&self) -> &dyn age::Identity {
        match self {
            Self::Identity(identity) => identity.as_dyn(),
            Self::Password(key) => key,
        }
    }
}

/// An encrypted file whose beginning was read.
pub struct Sealed<R> {
    /// Everything up to the encrypted contents.
    header: Vec<u8>,
    rest: ArmoredReader<BufReader<BufReader<R>>>,
}

/// Tells a changed file from one that cannot be read.
fn damaged(error: io::Error) -> Error {
    // Changed contents are reported by age with these kinds or without any.
    match error.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => Error::Damaged,
        _ => Error::Input(error),
    }
}

fn decrypt_error(error: DecryptError, with_password: bool) -> Error {
    match error {
        DecryptError::NoMatchingKeys => Error::NoMatchingKey,
        DecryptError::DecryptionFailed | DecryptError::KeyDecryptionFailed if with_password => {
            Error::WrongPassphrase
        }
        DecryptError::ExcessiveWork { .. } => Error::ExcessiveWork,
        DecryptError::Io(error) => damaged(error),
        DecryptError::UnknownFormat => Error::Unrecognized("a version of age that is known here"),
        _ => Error::Damaged,
    }
}

/// Skips empty lines above armor, which the library does not expect.
fn skip_whitespace(input: &mut impl BufRead) -> Result<(), Error> {
    let mut skipped = false;
    loop {
        let start = input.fill_buf().map_err(Error::Input)?;
        let size = start.iter().take_while(|b| b.is_ascii_whitespace()).count();
        match start.get(size) {
            Some(b'-') => {}
            // Binary files start at once.
            Some(_) if skipped || size > 0 => return Err(Error::Unrecognized(FILE)),
            None if size > 0 => {
                skipped = true;
                input.consume(size);
                continue;
            }
            _ => {}
        }
        input.consume(size);
        return Ok(());
    }
}

impl<R: Read> Sealed<R> {
    /// Reads the beginning of a file, with or without armor.
    ///
    /// # Errors
    /// Fails when the file was not made by age, or is damaged.
    pub fn read(input: R) -> Result<Self, Error> {
        let mut input = BufReader::new(input);
        skip_whitespace(&mut input)?;
        let mut rest = ArmoredReader::new(input);
        let mut header = Vec::new();
        loop {
            let start = header.len();
            let limit = (HEADER_LIMIT - start) as u64;
            let mut line = (&mut rest).take(limit);
            line.read_until(b'\n', &mut header).map_err(|error| {
                if start == 0 && error.kind() == io::ErrorKind::UnexpectedEof {
                    // Shorter than any file of age.
                    return Error::Unrecognized(FILE);
                }
                damaged(error)
            })?;
            if !header.starts_with(MAGIC) {
                return Err(Error::Unrecognized(FILE));
            }
            let line = &header[start..];
            if !line.ends_with(b"\n") {
                return Err(Error::Damaged);
            }
            if line.starts_with(b"---") {
                break;
            }
        }
        let mut nonce = [0; 16];
        rest.read_exact(&mut nonce).map_err(damaged)?;
        header.extend_from_slice(&nonce);
        let sealed = Self { header, rest };
        sealed.decryptor()?;
        Ok(sealed)
    }

    /// Reads only the header, again and again if necessary.
    fn decryptor(&self) -> Result<Decryptor<&[u8]>, Error> {
        Decryptor::new_buffered(&self.header[..]).map_err(|error| decrypt_error(error, false))
    }

    /// Whether the file is protected by a password instead of keys.
    pub fn needs_password(&self) -> bool {
        self.decryptor().is_ok_and(|header| header.is_scrypt())
    }

    /// Whether a key of this kind may open the file. The file does not say
    /// which key it is.
    pub fn accepts(&self, algorithm: Algorithm) -> bool {
        self.decryptor()
            .is_ok_and(|header| header.has_recipient_stanza_tag(algorithm.tag()) == Some(true))
    }

    /// Whether this key opens the file.
    ///
    /// # Errors
    /// Fails when the file is damaged.
    pub fn opens_with(&self, identity: &Identity) -> Result<bool, Error> {
        match self
            .decryptor()?
            .decrypt(std::iter::once(identity.as_dyn()))
        {
            Ok(_) => Ok(true),
            Err(DecryptError::NoMatchingKeys) => Ok(false),
            Err(error) => Err(decrypt_error(error, false)),
        }
    }

    /// Returns the contents. They are genuine only if they can be read to the
    /// end without an error.
    ///
    /// # Errors
    /// Fails when `opener` does not open the file, or the file is damaged.
    pub fn contents(self, opener: &Opener) -> Result<impl Read, Error> {
        let with_password = matches!(opener, Opener::Password(_));
        if with_password != self.needs_password() {
            return Err(if with_password {
                Error::NoMatchingKey
            } else {
                Error::PassphraseNeeded
            });
        }
        let input = io::Cursor::new(self.header).chain(self.rest);
        Decryptor::new_buffered(input)
            .and_then(|sealed| sealed.decrypt(std::iter::once(opener.decryptor_key().as_dyn())))
            .map_err(|error| decrypt_error(error, with_password))
    }

    /// Decrypts the file. The output must be discarded when this fails.
    ///
    /// # Errors
    /// Fails when `opener` does not open the file, or any part of the file was
    /// changed or is missing.
    pub fn open(self, opener: &Opener, output: &mut impl Write) -> Result<(), Error> {
        let mut contents = self.contents(opener)?;
        copy(&mut contents, output, damaged, Error::Output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed(audience: &Audience, armor: bool, data: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        encrypt(audience, armor, data, &mut output).unwrap();
        output
    }

    fn open(file: &[u8], opener: &Opener) -> Result<Vec<u8>, Error> {
        let mut output = Vec::new();
        Sealed::read(file)?.open(opener, &mut output)?;
        Ok(output)
    }

    #[test]
    fn default_key_is_quantum_safe() {
        let identity = Identity::generate(Algorithm::default());
        assert!(identity.algorithm().strength().is_quantum_safe());
        assert!(identity.recipient().to_string().starts_with("age1pq1"));
    }

    #[test]
    fn every_recipient_and_nobody_else_opens_the_file() {
        // Around the size of a chunk, where mistakes would show.
        for size in [0, 1, 65_535, 65_536, 65_537, 200_000] {
            let data = vec![7; size];
            for &algorithm in Algorithm::ALL {
                let keys = [(); 3].map(|()| Identity::generate(algorithm));
                let [a, b, other] = keys;
                let audience = Audience::Recipients(vec![a.recipient(), b.recipient()]);
                let file = sealed(&audience, size % 2 == 0, &data);
                assert!(!Sealed::read(&file[..]).unwrap().opens_with(&other).unwrap());
                for key in [a, b] {
                    assert_eq!(open(&file, &Opener::Identity(key)).unwrap(), data);
                }
                let error = open(&file, &Opener::Identity(other)).unwrap_err();
                assert!(matches!(error, Error::NoMatchingKey), "{error}");
            }
        }
    }

    #[test]
    fn post_quantum_and_classical_recipients_are_not_mixed() {
        let keys = Algorithm::ALL.iter().map(|a| Identity::generate(*a));
        let keys: Vec<_> = keys.map(|key| key.recipient()).collect();
        let classical = keys[1].to_string();
        let error = encrypt(&Audience::Recipients(keys), false, &b""[..], io::sink());
        let error = error.unwrap_err().to_string();
        assert!(error.contains("weakest"), "{error}");
        assert!(error.contains(&classical), "{error}");
    }

    #[test]
    fn password_opens_the_file() {
        let password = |text| SecretString::from(text);
        let file = sealed(&Audience::Password(password("right")), true, b"hello");
        assert!(Sealed::read(&file[..]).unwrap().needs_password());
        let opened = open(&file, &Opener::Password(password("right")));
        assert_eq!(opened.unwrap(), b"hello");
        let error = open(&file, &Opener::Password(password("wrong"))).unwrap_err();
        assert!(error.is_passphrase(), "{error}");
        let key = Opener::Identity(Identity::generate(Algorithm::Hybrid));
        assert!(open(&file, &key).is_err());
        let empty = Audience::Password(password(""));
        assert!(encrypt(&empty, false, &b""[..], io::sink()).is_err());
    }

    #[test]
    fn nobody_is_no_audience() {
        let nobody = Audience::Recipients(Vec::new());
        let error = encrypt(&nobody, false, &b""[..], io::sink()).unwrap_err();
        assert!(matches!(error, Error::NoRecipient), "{error}");
    }

    #[test]
    fn change_anywhere_is_noticed() {
        let data: Vec<u8> = (0..=u8::MAX).cycle().take(200_000).collect();
        for &algorithm in Algorithm::ALL {
            let key = Identity::generate(algorithm);
            let audience = Audience::Recipients(vec![key.recipient()]);
            let file = sealed(&audience, false, &data);
            let opener = Opener::Identity(key);
            assert_eq!(open(&file, &opener).unwrap(), data);
            let header = file.windows(4).position(|w| w == b"\n---").unwrap();
            let places = [
                0,
                25,
                40,
                header - 3,
                header + 10,
                header + 55,
                header + 80,
                file.len() / 2,
                file.len() - 1,
            ];
            for place in places {
                let mut changed = file.clone();
                changed[place] ^= 1;
                assert!(open(&changed, &opener).is_err(), "byte {place}");
            }
            for size in [
                0,
                10,
                header,
                header + 60,
                header + 70,
                70_000,
                file.len() - 1,
            ] {
                assert!(open(&file[..size], &opener).is_err(), "{size} bytes");
            }
            let longer = [&file[..], b"x"].concat();
            assert!(open(&longer, &opener).is_err());
        }
    }

    #[test]
    fn unusable_keys_are_explained() {
        let error = |text: &str| Recipient::parse(text).unwrap_err().to_string();
        assert!(error("age1yubikey1qwerty").contains("plugin"));
        assert!(error("ssh-ed25519 AAAA").contains("age1"));
        let identity = Identity::generate(Algorithm::Hybrid);
        let private = identity.to_text();
        assert!(!error(private.expose_secret()).contains("SECRET"));
        let mut key = identity.recipient().to_string();
        key.pop();
        assert!(Recipient::parse(&key).is_err());
        assert!(Recipient::parse(&key.to_uppercase()).is_err());
    }
}
