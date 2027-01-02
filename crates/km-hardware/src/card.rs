//! OpenPGP smart cards, which many security keys contain too.
//!
//! A card blocks itself after a few wrong PINs. So every attempt first looks how
//! many are left, and the last one needs explicit agreement.

use card_backend_pcsc::PcscBackend;
use km_pgp::SecretPacket;
use km_pgp::card::{CardId, card_name};
use km_pgp::store::{KeyEntry, KeyStore, StoreError};
use openpgp_card::Card;
use openpgp_card::ocard::algorithm::{AlgoSimple, AlgorithmAttributes, Curve};
use openpgp_card::ocard::data::TouchPolicy;
use openpgp_card::ocard::{KeyType, StatusBytes};
use openpgp_card::state::{Open, Transaction};
use openpgp_card_rpgp::{
    UploadableKey, bind_into_certificate, public_key_material_and_fp_to_key, public_to_fingerprint,
};
use pgp::composed::{ArmorOptions, SignedPublicKey};
use pgp::types::KeyDetails;
use secrecy::{ExposeSecret, SecretString};
use std::fmt;

pub use card_backend::{CardBackend, CardCaps, CardTransaction, PinType, SmartcardError};

/// A connection to a card.
pub type Backend = Box<dyn CardBackend + Send + Sync>;

/// Work with a card failed.
#[derive(Debug, thiserror::Error)]
pub enum CardError {
    /// The system service for smart cards does not answer.
    #[error("the smart card service is not running ({0}); {SERVICE_HELP}")]
    NoService(String),
    /// Nothing to put a card into.
    #[error("there is no smart card reader or security key")]
    NoReader,
    /// No card, or only cards for other purposes.
    #[error(
        "there is no OpenPGP card here; if one is plugged in, another program may be using it, \
         such as the scdaemon of GnuPG (`gpgconf --kill scdaemon` stops it)"
    )]
    NoCard,
    /// The wanted card is not plugged in.
    #[error("the card {0} is not plugged in, or another program is using it")]
    NotFound(String),
    /// Choosing one could change the wrong card.
    #[error("several cards are plugged in; choose one of these: {}", .0.join(", "))]
    Several(Vec<String>),
    /// The PIN was wrong. The number of remaining attempts is given.
    #[error("the {kind} is wrong; {}", tries(*.left))]
    WrongPin {
        /// Which PIN.
        kind: PinKind,
        /// How many attempts are left.
        left: u8,
    },
    /// Another wrong PIN would block the card.
    #[error("only one try is left for the {0}; a wrong one blocks it")]
    LastTry(PinKind),
    /// Too many wrong PINs.
    #[error("the {0} is blocked after too many wrong tries; {help}", help = .0.unblock_help())]
    Blocked(PinKind),
    /// Sending it would only waste an attempt.
    #[error("the {kind} has {min} to {max} characters")]
    PinLength {
        /// Which PIN.
        kind: PinKind,
        /// Shortest allowed length.
        min: usize,
        /// Longest allowed length.
        max: usize,
    },
    /// A key would be lost.
    #[error("the card already has a {0} key, which would be lost")]
    SlotTaken(Slot),
    /// The place on the card is empty or has another key.
    #[error("the card does not hold this key")]
    WrongKey,
    /// The OpenPGP card specification 3.4.1 has only the older format with classical algorithms.
    #[error(
        "smart cards can only hold keys in the older OpenPGP format with classical algorithms, \
         and this is a newer one"
    )]
    TooModern,
    /// The name does not fit on the card.
    #[error("the name on a card has at most 39 characters without accents")]
    InvalidName,
    /// The user did not name the card that is plugged in.
    #[error("the serial number is not the one of this card, which is {0}")]
    WrongSerial(String),
    /// The card would be blocked instead of reset.
    #[error("this card cannot be reset")]
    CannotReset,
    /// The card does not offer this.
    #[error("the card does not support this: {0}")]
    Unsupported(String),
    /// Nobody touched the key, or the PIN was forgotten in between.
    #[error("the card did not do it, because it was not touched in time or needs the PIN again")]
    NotAllowed,
    /// The card reported something else.
    #[error("the card reported an error: {0}")]
    Card(String),
    /// The stored keys could not be read or changed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The card has a new key, whose public half would be lost.
    #[error(
        "{source}. The card has a new key, but its public half could not be stored here. Save the \
         text below in a file, import it with `keymanager pgp import`, and then use `keymanager \
         hardware pgp link`:\n\n{public}"
    )]
    NotStored {
        /// What went wrong.
        source: Box<CardError>,
        /// The public half as text.
        public: String,
    },
    /// The passphrase does not open the key that should go to the card.
    #[error(transparent)]
    Key(#[from] km_pgp::key::KeyError),
}

#[cfg(target_os = "linux")]
const SERVICE_HELP: &str = "install and start pcscd, for example with \
     `sudo systemctl enable --now pcscd.socket`, or `services.pcscd.enable = true` on NixOS";
#[cfg(not(target_os = "linux"))]
const SERVICE_HELP: &str = "plug the card in again, or restart the computer";

/// Says how many attempts are left.
#[must_use]
pub fn tries(left: u8) -> String {
    match left {
        0 => "no tries are left".to_owned(),
        1 => "1 try is left".to_owned(),
        left => format!("{left} tries are left"),
    }
}

impl From<openpgp_card::Error> for CardError {
    fn from(error: openpgp_card::Error) -> Self {
        use openpgp_card::Error as E;
        match error {
            E::CardStatus(
                StatusBytes::SecurityStatusNotSatisfied
                | StatusBytes::ConditionOfUseNotSatisfied
                | StatusBytes::SecurityRelatedIssues,
            ) => Self::NotAllowed,
            E::UnsupportedAlgo(text) | E::UnsupportedFeature(text) => Self::Unsupported(text),
            E::Smartcard(error) => error.into(),
            error => Self::Card(error.to_string()),
        }
    }
}

impl From<SmartcardError> for CardError {
    fn from(error: SmartcardError) -> Self {
        match error {
            SmartcardError::ContextError(text) => Self::NoService(text),
            SmartcardError::ReaderError(_) | SmartcardError::NoReaderFoundError => Self::NoReader,
            error => Self::Card(error.to_string()),
        }
    }
}

impl From<openpgp_card_rpgp::Error> for CardError {
    fn from(error: openpgp_card_rpgp::Error) -> Self {
        match error {
            openpgp_card_rpgp::Error::Ocard(error) => error.into(),
            error => Self::Card(error.to_string()),
        }
    }
}

/// Where cards come from.
pub trait CardSource: Send + Sync {
    /// Connects to every card that is plugged in.
    ///
    /// # Errors
    /// Fails when the system cannot look for cards.
    fn connect(&self) -> Result<Vec<Backend>, CardError>;
}

/// The cards in the readers of this computer.
#[derive(Debug, Clone, Copy, Default)]
pub struct Readers;

impl CardSource for Readers {
    fn connect(&self) -> Result<Vec<Backend>, CardError> {
        let cards = PcscBackend::card_backends(None)?;
        Ok(cards.filter_map(Result::ok).collect())
    }
}

/// A PIN of a card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinKind {
    /// For everyday use.
    User,
    /// For changes to the card.
    Admin,
}

impl fmt::Display for PinKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::User => "PIN",
            Self::Admin => "admin PIN",
        })
    }
}

impl PinKind {
    /// Shorter ones are never right.
    const fn min_length(self) -> usize {
        match self {
            Self::User => 6,
            Self::Admin => 8,
        }
    }

    const fn unblock_help(self) -> &'static str {
        match self {
            Self::User => "set a new one with the admin PIN",
            Self::Admin => "only a factory reset helps, which deletes the keys on the card",
        }
    }
}

/// A PIN as the user typed it. It is never stored.
#[derive(Debug, Clone)]
pub struct Pin {
    /// The digits or letters.
    pub text: SecretString,
    /// The user agreed to use the last try.
    pub last_try: bool,
}

impl Pin {
    /// A PIN that must not use up the last try.
    #[must_use]
    pub const fn new(text: SecretString) -> Self {
        let last_try = false;
        Self { text, last_try }
    }
}

/// A place for a key on a card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// Signs data.
    Signing,
    /// Opens encrypted messages.
    Decryption,
    /// Logs in, for example with SSH.
    Authentication,
}

impl Slot {
    /// All places.
    pub const ALL: [Self; 3] = [Self::Signing, Self::Decryption, Self::Authentication];

    pub(crate) const fn key_type(self) -> KeyType {
        match self {
            Self::Signing => KeyType::Signing,
            Self::Decryption => KeyType::Decryption,
            Self::Authentication => KeyType::Authentication,
        }
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Signing => "signing",
            Self::Decryption => "decryption",
            Self::Authentication => "authentication",
        })
    }
}

/// When the card wants to be touched before it uses a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Touch {
    /// Never.
    Off,
    /// Every time.
    On,
    /// Every time, and only a factory reset or a new key can change that.
    Fixed,
    /// Again after 15 seconds.
    Cached,
    /// Again after 15 seconds, and only a factory reset can change that.
    CachedFixed,
}

impl Touch {
    /// All settings.
    pub const ALL: [Self; 5] = [
        Self::Off,
        Self::On,
        Self::Cached,
        Self::Fixed,
        Self::CachedFixed,
    ];

    /// Short name for the command line.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Fixed => "fixed",
            Self::Cached => "cached",
            Self::CachedFixed => "cached-fixed",
        }
    }

    /// Whether the setting cannot be changed back.
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(self, Self::Fixed | Self::CachedFixed)
    }

    const fn from_card(policy: TouchPolicy) -> Option<Self> {
        match policy {
            TouchPolicy::Off => Some(Self::Off),
            TouchPolicy::On => Some(Self::On),
            TouchPolicy::Fixed => Some(Self::Fixed),
            TouchPolicy::Cached => Some(Self::Cached),
            TouchPolicy::CachedFixed => Some(Self::CachedFixed),
            TouchPolicy::Unknown(_) => None,
        }
    }

    const fn to_card(self) -> TouchPolicy {
        match self {
            Self::Off => TouchPolicy::Off,
            Self::On => TouchPolicy::On,
            Self::Fixed => TouchPolicy::Fixed,
            Self::Cached => TouchPolicy::Cached,
            Self::CachedFixed => TouchPolicy::CachedFixed,
        }
    }
}

impl fmt::Display for Touch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Off => "no touch needed",
            Self::On => "touch needed every time",
            Self::Fixed => "touch needed every time, permanently",
            Self::Cached => "touch needed every 15 seconds",
            Self::CachedFixed => "touch needed every 15 seconds, permanently",
        })
    }
}

/// Algorithms for keys that a card makes. All are classical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CardAlgorithm {
    /// Ed25519 and X25519.
    #[default]
    Curve25519,
    /// NIST P-256.
    P256,
    /// NIST P-384.
    P384,
    /// RSA with 2048 bits, for old cards.
    Rsa2048,
    /// RSA with 4096 bits. The card needs minutes to find such a key.
    Rsa4096,
}

impl CardAlgorithm {
    /// All algorithms.
    pub const ALL: [Self; 5] = [
        Self::Curve25519,
        Self::P256,
        Self::P384,
        Self::Rsa2048,
        Self::Rsa4096,
    ];

    /// Short name for the command line.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Curve25519 => "curve25519",
            Self::P256 => "p256",
            Self::P384 => "p384",
            Self::Rsa2048 => "rsa2048",
            Self::Rsa4096 => "rsa4096",
        }
    }

    const fn to_card(self) -> AlgoSimple {
        match self {
            Self::Curve25519 => AlgoSimple::Curve25519,
            Self::P256 => AlgoSimple::NIST256,
            Self::P384 => AlgoSimple::NIST384,
            Self::Rsa2048 => AlgoSimple::RSA2k,
            Self::Rsa4096 => AlgoSimple::RSA4k,
        }
    }
}

impl fmt::Display for CardAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Curve25519 => "Curve25519",
            Self::P256 => "NIST P-256",
            Self::P384 => "NIST P-384",
            Self::Rsa2048 => "RSA 2048",
            Self::Rsa4096 => "RSA 4096",
        })
    }
}

/// A key on a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotInfo {
    /// Where it is.
    pub slot: Slot,
    /// Fingerprint, or `None` for an empty place.
    pub fingerprint: Option<String>,
    /// Name of the algorithm.
    pub algorithm: String,
    /// Creation time in seconds since 1970.
    pub created: Option<u64>,
    /// Touch setting, or `None` if the card has no such setting.
    pub touch: Option<Touch>,
}

/// What a card says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardInfo {
    /// Number that identifies the card everywhere.
    pub id: CardId,
    /// Name of the manufacturer.
    pub manufacturer: String,
    /// Version of the card standard.
    pub version: String,
    /// Name of the owner, which may be empty.
    pub holder: String,
    /// Address of the public key, which may be empty.
    pub url: String,
    /// The three places for keys.
    pub slots: Vec<SlotInfo>,
    /// Remaining tries for the PIN.
    pub user_tries: u8,
    /// Remaining tries for the admin PIN.
    pub admin_tries: u8,
    /// Signatures made with the present key.
    pub signatures: Option<u32>,
}

impl CardInfo {
    /// Manufacturer and serial number, such as `0006:12345678`.
    #[must_use]
    pub fn name(&self) -> String {
        card_name(&self.id)
    }

    /// Remaining tries for a PIN.
    #[must_use]
    pub const fn tries(&self, kind: PinKind) -> u8 {
        match kind {
            PinKind::User => self.user_tries,
            PinKind::Admin => self.admin_tries,
        }
    }

    /// The key in a place.
    #[must_use]
    pub fn slot(&self, slot: Slot) -> Option<&SlotInfo> {
        self.slots.iter().find(|info| info.slot == slot)
    }

    /// Fingerprints of the keys on the card.
    pub fn fingerprints(&self) -> impl Iterator<Item = &String> {
        self.slots
            .iter()
            .filter_map(|slot| slot.fingerprint.as_ref())
    }
}

/// What a new key on a card should be like.
#[derive(Debug, Clone)]
pub struct NewCardKey {
    /// Name on the key, usually `Name <address>`.
    pub user_id: String,
    /// The algorithm.
    pub algorithm: CardAlgorithm,
    /// Delete the keys that are on the card now.
    pub replace: bool,
}

/// A card that is ready for use.
pub struct OpenCard {
    pub(crate) card: Card<Open>,
    name: String,
}

impl fmt::Debug for OpenCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OpenCard").field(&self.name).finish()
    }
}

/// Text from a card, which can hold anything.
fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// Whether the card can be deleted and used again. A card that cannot would be
/// useless after the attempt.
fn can_reset(backend: &mut Backend) -> Result<bool, SmartcardError> {
    let mut transaction = backend.transaction(None)?;
    transaction.select(&[0xD2, 0x76, 0x00, 0x01, 0x24, 0x01])?;
    // The "historical bytes" end with the state of the card and `90 00`.
    let reply = transaction.transmit(&[0x00, 0xCA, 0x5F, 0x52, 0x00], 256)?;
    let bytes = reply.strip_suffix(&[0x90, 0x00]).unwrap_or_default();
    let state = bytes.len().checked_sub(3).and_then(|at| bytes.get(at));
    Ok(matches!(state, Some(3 | 5)))
}

fn card_id(tx: &Card<Transaction<'_>>) -> Result<CardId, CardError> {
    let aid = tx.application_identifier()?;
    let [version, subversion] = aid.version().to_be_bytes();
    let [maker, model] = aid.manufacturer().to_be_bytes();
    let [a, b, c, d] = aid.serial().to_be_bytes();
    Ok([
        0xD2,
        0x76,
        0x00,
        0x01,
        0x24,
        aid.application(),
        version,
        subversion,
        maker,
        model,
        a,
        b,
        c,
        d,
        0,
        0,
    ])
}

fn tries_left(tx: &mut Card<Transaction<'_>>, kind: PinKind) -> Result<u8, CardError> {
    tx.invalidate_cache()?;
    let status = tx.pw_status_bytes()?;
    Ok(match kind {
        PinKind::User => status.err_count_pw1(),
        PinKind::Admin => status.err_count_pw3(),
    })
}

fn check_length(
    tx: &mut Card<Transaction<'_>>,
    kind: PinKind,
    pin: &SecretString,
) -> Result<(), CardError> {
    let status = tx.pw_status_bytes()?;
    let max = usize::from(match kind {
        PinKind::User => status.pw1_max_len(),
        PinKind::Admin => status.pw3_max_len(),
    });
    let min = kind.min_length();
    if (min..=max).contains(&pin.expose_secret().len()) {
        Ok(())
    } else {
        Err(CardError::PinLength { kind, min, max })
    }
}

/// Hands a PIN to the card, unless that could block it by surprise.
fn try_pin(
    tx: &mut Card<Transaction<'_>>,
    kind: PinKind,
    pin: &Pin,
    attempt: impl FnOnce(&mut Card<Transaction<'_>>, SecretString) -> Result<(), openpgp_card::Error>,
) -> Result<(), CardError> {
    check_length(tx, kind, &pin.text)?;
    match tries_left(tx, kind)? {
        0 => return Err(CardError::Blocked(kind)),
        1 if !pin.last_try => return Err(CardError::LastTry(kind)),
        _ => {}
    }
    let Err(error) = attempt(tx, pin.text.clone()) else {
        return Ok(());
    };
    // Cards describe a wrong PIN in different ways.
    if !matches!(
        error,
        openpgp_card::Error::CardStatus(
            StatusBytes::SecurityStatusNotSatisfied
                | StatusBytes::AuthenticationMethodBlocked
                | StatusBytes::PasswordNotChecked(_)
        )
    ) {
        return Err(error.into());
    }
    match tries_left(tx, kind)? {
        0 => Err(CardError::Blocked(kind)),
        left => Err(CardError::WrongPin { kind, left }),
    }
}

fn algorithm_name(algorithm: &AlgorithmAttributes) -> String {
    match algorithm {
        AlgorithmAttributes::Rsa(rsa) => format!("RSA {}", rsa.len_n()),
        AlgorithmAttributes::Ecc(ecc) => match ecc.curve() {
            Curve::Ed25519 => "Ed25519".to_owned(),
            Curve::Curve25519 => "X25519".to_owned(),
            Curve::NistP256r1 => "NIST P-256".to_owned(),
            Curve::NistP384r1 => "NIST P-384".to_owned(),
            Curve::NistP521r1 => "NIST P-521".to_owned(),
            other => format!("{other:?}"),
        },
        AlgorithmAttributes::Unknown(_) => "unknown algorithm".to_owned(),
    }
}

fn read_slot(tx: &mut Card<Transaction<'_>>, slot: Slot) -> Result<SlotInfo, CardError> {
    let key = slot.key_type();
    let fingerprint = tx.fingerprint(key)?;
    let time = tx.key_generation_time(key)?;
    // Cards without a button have no such setting.
    let touch = tx.user_interaction_flag(key).ok().flatten();
    Ok(SlotInfo {
        slot,
        fingerprint: fingerprint.map(|id| id.to_hex().to_uppercase()),
        algorithm: algorithm_name(&tx.algorithm_attributes(key)?),
        created: time.map(|time| time.get().into()),
        touch: touch.and_then(|flag| Touch::from_card(flag.touch_policy())),
    })
}

/// The cards that are plugged in.
#[derive(Debug, Default)]
pub struct Cards {
    /// Those that answered.
    pub readable: Vec<CardInfo>,
    /// Names of the others, and what is wrong.
    pub unreadable: Vec<(String, CardError)>,
}

/// Lists the cards that are plugged in.
///
/// # Errors
/// Fails when the system cannot look for cards, or none can be read.
pub fn list(source: &dyn CardSource) -> Result<Cards, CardError> {
    let mut cards = Cards::default();
    for mut card in open_all(source)? {
        match card.info() {
            Ok(info) => cards.readable.push(info),
            Err(error) => cards.unreadable.push((card.name, error)),
        }
    }
    if cards.readable.is_empty()
        && let Some((_, error)) = cards.unreadable.pop()
    {
        return Err(error);
    }
    Ok(cards)
}

fn open_all(source: &dyn CardSource) -> Result<Vec<OpenCard>, CardError> {
    // Cards for other purposes, such as banking, refuse the OpenPGP application.
    let cards: Vec<_> = source
        .connect()?
        .into_iter()
        .filter_map(|backend| OpenCard::new(backend).ok())
        .collect();
    if cards.is_empty() {
        return Err(CardError::NoCard);
    }
    Ok(cards)
}

impl OpenCard {
    fn new(backend: Backend) -> Result<Self, CardError> {
        let mut card = Card::<Open>::new(backend)?;
        let name = card_name(&card_id(&card.transaction()?)?);
        Ok(Self { card, name })
    }

    /// Opens the card with this name, or the only one there is.
    ///
    /// # Errors
    /// Fails when the choice is not clear or the card is missing.
    pub fn open(source: &dyn CardSource, name: Option<&str>) -> Result<Self, CardError> {
        let mut cards = open_all(source)?;
        if let Some(name) = name {
            let wanted = |card: &OpenCard| is_named(&card.name, name);
            let position = cards.iter().position(wanted);
            let position = position.ok_or_else(|| CardError::NotFound(name.to_owned()))?;
            return Ok(cards.swap_remove(position));
        }
        if cards.len() > 1 {
            let names = cards.into_iter().map(|card| card.name).collect();
            return Err(CardError::Several(names));
        }
        cards.pop().ok_or(CardError::NoCard)
    }

    /// Manufacturer and serial number.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Reads everything the card tells without a PIN.
    ///
    /// # Errors
    /// Fails when the card does not answer.
    pub fn info(&mut self) -> Result<CardInfo, CardError> {
        let mut tx = self.card.transaction()?;
        let status = tx.pw_status_bytes()?;
        let slots = Slot::ALL.map(|slot| read_slot(&mut tx, slot));
        let version = tx.application_identifier()?.version();
        Ok(CardInfo {
            id: card_id(&tx)?,
            manufacturer: tx.application_identifier()?.manufacturer_name().to_owned(),
            version: format!("{}.{}", version >> 8, version & 0xFF),
            holder: clean(&tx.cardholder_name().unwrap_or_default()),
            url: clean(&tx.url().unwrap_or_default()),
            slots: slots.into_iter().collect::<Result<_, _>>()?,
            user_tries: status.err_count_pw1(),
            admin_tries: status.err_count_pw3(),
            signatures: tx.digital_signature_count().ok(),
        })
    }

    /// Checks the PIN for one signature.
    pub(crate) fn unlock_signing(&mut self, pin: &Pin) -> Result<(), CardError> {
        let mut tx = self.card.transaction()?;
        try_pin(&mut tx, PinKind::User, pin, |tx, pin| {
            tx.verify_user_signing_pin(pin)
        })
    }

    /// Checks the PIN for decryption and for logging in.
    pub(crate) fn unlock_others(&mut self, pin: &Pin) -> Result<(), CardError> {
        let mut tx = self.card.transaction()?;
        try_pin(&mut tx, PinKind::User, pin, |tx, pin| {
            tx.verify_user_pin(pin)
        })
    }

    fn admin(&mut self, pin: &Pin) -> Result<Card<Transaction<'_>>, CardError> {
        let mut tx = self.card.transaction()?;
        try_pin(&mut tx, PinKind::Admin, pin, |tx, pin| {
            tx.verify_admin_pin(pin)
        })?;
        Ok(tx)
    }

    /// Writes the name of the owner on the card.
    ///
    /// # Errors
    /// Fails when the name does not fit or the admin PIN is wrong.
    pub fn set_holder(&mut self, admin: &Pin, name: &str) -> Result<(), CardError> {
        let printable = name.bytes().all(|b| (b' '..=b'~').contains(&b));
        if !printable || name.len() >= 40 {
            return Err(CardError::InvalidName);
        }
        let mut tx = self.admin(admin)?;
        Ok(tx.as_admin_card(None)?.set_cardholder_name(name)?)
    }

    /// Sets when the card wants to be touched.
    ///
    /// # Errors
    /// Fails when the card has no such setting or the admin PIN is wrong.
    pub fn set_touch(&mut self, admin: &Pin, slot: Slot, touch: Touch) -> Result<(), CardError> {
        let mut tx = self.admin(admin)?;
        let mut card = tx.as_admin_card(None)?;
        Ok(card.set_touch_policy(slot.key_type(), touch.to_card())?)
    }

    /// Changes a PIN.
    ///
    /// # Errors
    /// Fails when the old one is wrong or the new one is too short.
    pub fn change_pin(
        &mut self,
        kind: PinKind,
        old: &Pin,
        new: &SecretString,
    ) -> Result<(), CardError> {
        let mut tx = self.card.transaction()?;
        check_length(&mut tx, kind, new)?;
        try_pin(&mut tx, kind, old, |tx, old| match kind {
            PinKind::User => tx.change_user_pin(old, new.clone()),
            PinKind::Admin => tx.change_admin_pin(old, new.clone()),
        })
    }

    /// Sets a new user PIN, also when it is blocked.
    ///
    /// # Errors
    /// Fails when the admin PIN is wrong or the new one is too short.
    pub fn unblock(&mut self, admin: &Pin, new: &SecretString) -> Result<(), CardError> {
        check_length(&mut self.card.transaction()?, PinKind::User, new)?;
        let mut tx = self.admin(admin)?;
        Ok(tx.as_admin_card(None)?.reset_user_pin(new.clone())?)
    }

    /// Stores a key on the card.
    ///
    /// # Errors
    /// Fails when the place is taken, a passphrase or PIN is wrong, or the card
    /// does not know the algorithm.
    pub fn upload(
        &mut self,
        admin: &Pin,
        slot: Slot,
        key: SecretPacket,
        passphrase: Option<&SecretString>,
        replace: bool,
    ) -> Result<(), CardError> {
        let (version, id) = match &key {
            SecretPacket::Primary(key) => (key.version(), key.fingerprint()),
            SecretPacket::Subkey(key) => (key.version(), key.fingerprint()),
        };
        if version != pgp::types::KeyVersion::V4 {
            return Err(CardError::TooModern);
        }
        let mut key = match key {
            SecretPacket::Primary(key) => UploadableKey::from(key),
            SecretPacket::Subkey(key) => UploadableKey::from(key),
        };
        if key.is_locked() {
            use km_pgp::key::KeyError;
            let passphrase = passphrase.ok_or(KeyError::PassphraseNeeded)?;
            key.try_unlock(passphrase.expose_secret())
                .map_err(|_| KeyError::WrongPassphrase)?;
        }
        let present = self.fingerprint(slot)?;
        if present.is_some() && !replace {
            return Err(CardError::SlotTaken(slot));
        }
        let mut tx = self.admin(admin)?;
        let mut card = tx.as_admin_card(None)?;
        card.import_key(&key, slot.key_type())?;
        drop(tx);
        // The secret will be deleted here, so make sure that it arrived.
        if self.fingerprint(slot)? != Some(format!("{id:X}")) {
            return Err(CardError::WrongKey);
        }
        self.read_public(slot).map(drop)
    }

    /// Fingerprint of the key in a place.
    ///
    /// # Errors
    /// Fails when the card does not answer.
    pub fn fingerprint(&mut self, slot: Slot) -> Result<Option<String>, CardError> {
        let mut tx = self.card.transaction()?;
        Ok(tx
            .fingerprint(slot.key_type())?
            .map(|id| id.to_hex().to_uppercase()))
    }

    /// Reads a public key and checks that it belongs to the fingerprint.
    fn read_public(&mut self, slot: Slot) -> Result<pgp::packet::PublicKey, CardError> {
        let mut tx = self.card.transaction()?;
        let key = slot.key_type();
        let id = tx.fingerprint(key)?.ok_or(CardError::WrongKey)?;
        let time = tx.key_generation_time(key)?.ok_or(CardError::WrongKey)?;
        let material = tx.public_key_material(key)?;
        Ok(public_key_material_and_fp_to_key(
            &material, key, &time, &id,
        )?)
    }

    /// Lets the card make three new keys that never leave it, and joins them to
    /// an OpenPGP key.
    ///
    /// # Errors
    /// Fails when there are keys already, a PIN is wrong, or the card does not
    /// know the algorithm.
    pub fn generate(
        &mut self,
        admin: &Pin,
        user: &Pin,
        new: &NewCardKey,
        touch_now: &(dyn Fn() + Send + Sync),
    ) -> Result<SignedPublicKey, CardError> {
        km_pgp::key::check_user_id(&new.user_id)?;
        for slot in Slot::ALL {
            if !new.replace && self.fingerprint(slot)?.is_some() {
                return Err(CardError::SlotTaken(slot));
            }
        }
        // Both PINs must be right before anything is deleted.
        self.unlock_signing(user)?;
        let mut tx = self.admin(admin)?;
        for slot in Slot::ALL {
            let mut card = tx.as_admin_card(None)?;
            card.set_algorithm(slot.key_type(), new.algorithm.to_card())?;
            card.generate_key(public_to_fingerprint, slot.key_type())?;
        }
        drop(tx);
        let [signing, decryption, authentication] = Slot::ALL.map(|slot| self.read_public(slot));
        let mut tx = self.card.transaction()?;
        Ok(bind_into_certificate(
            &mut tx,
            signing?,
            Some(decryption?),
            Some(authentication?),
            std::slice::from_ref(&new.user_id),
            Some(user.text.clone()),
            &|| {},
            touch_now,
        )?)
    }

    /// Deletes all keys and settings on the card and sets the PINs back to
    /// `123456` and `12345678`.
    ///
    /// # Errors
    /// Fails when `serial` is not the name of this card, or it cannot be reset.
    pub fn factory_reset(self, serial: &str) -> Result<(), CardError> {
        if !is_named(&self.name, serial) {
            return Err(CardError::WrongSerial(self.name));
        }
        let mut backend = self.card.into_backend();
        if !can_reset(&mut backend)? {
            return Err(CardError::CannotReset);
        }
        let mut card = Card::<Open>::new(backend)?;
        card.transaction()?.factory_reset()?;
        // The card does not say whether it worked.
        let name = self.name;
        let mut card = Self { card, name };
        if card.info()?.fingerprints().next().is_some() {
            return Err(CardError::CannotReset);
        }
        Ok(())
    }
}

/// Accepts the full name of a card and the serial number alone.
fn is_named(card: &str, name: &str) -> bool {
    let name = name.trim();
    let serial = card.split_once(':').map(|(_, serial)| serial);
    card.eq_ignore_ascii_case(name) || serial.is_some_and(|s| s.eq_ignore_ascii_case(name))
}

/// Finds the stored keys whose secret is on the card, and remembers that.
///
/// A key counts as the user's own if the card has its primary key or a signing
/// subkey. An encryption subkey proves nothing, because anyone can add the
/// public one of somebody else to a key.
///
/// # Errors
/// Fails when the stored keys cannot be read or changed.
pub fn link(card: &CardInfo, store: &KeyStore) -> Result<Vec<KeyEntry>, StoreError> {
    let on_card: Vec<String> = card.fingerprints().cloned().collect();
    let mut linked = Vec::new();
    for key in store.list()?.keys {
        let subkeys = key.info.subkeys.iter().map(|subkey| &subkey.fingerprint);
        let mut parts = subkeys.chain([&key.info.fingerprint]);
        if parts.any(|part| on_card.contains(part)) {
            linked.push(store.link_card(&key.info.fingerprint, &card.id, &on_card)?);
        }
    }
    Ok(linked)
}

/// Explains how to keep a key that a card has just made, although its public
/// half could not be stored. Nothing else can make that half again.
#[must_use]
pub fn not_stored(key: &SignedPublicKey, error: CardError) -> CardError {
    match key.to_armored_string(ArmorOptions::default()) {
        Ok(public) => CardError::NotStored {
            source: Box::new(error),
            public,
        },
        Err(_) => error,
    }
}

/// Stores the public half of a key that a card has just made.
///
/// # Errors
/// Fails when the key cannot be stored.
pub fn store_generated(
    card: &CardInfo,
    key: &SignedPublicKey,
    store: &KeyStore,
) -> Result<KeyEntry, CardError> {
    let text = key
        .to_armored_string(ArmorOptions::default())
        .map_err(StoreError::from)?;
    store.import(text.as_bytes())?;
    let parts: Vec<String> = card.fingerprints().cloned().collect();
    let fingerprint = format!("{:X}", key.fingerprint());
    Ok(store.link_card(&fingerprint, &card.id, &parts)?)
}
