//! `keymanager hardware`: smart cards and security keys.

use super::passphrase::{self, Source};
use super::pgp::current_passphrase;
use super::{Context, Exit};
use crate::cards::{self, Movable, NOT_QUANTUM_SAFE, OnCard};
use crate::messages::printable;
use crate::{activity, dates};
use anyhow::{Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use km_hardware::card::{
    CardAlgorithm, CardError, CardInfo, NewCardKey, OpenCard, Pin, PinKind, Slot, Touch, link,
    list, store_generated, tries,
};
use km_hardware::card_key::TouchNow;
use km_hardware::fido::{FidoAlgorithm, NewFidoKey, Prompts};
use km_pgp::store::{KeyEntry, KeyStore};
use km_ssh::store::KeyStore as SshKeyStore;
use secrecy::SecretString;
use serde::Serialize;
use std::fmt::Write as _;
use std::io::{IsTerminal, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List the OpenPGP cards that are plugged in
    List,
    /// Show the keys and settings of an OpenPGP card
    Show {
        #[command(flatten)]
        card: CardChoice,
    },
    /// SSH keys on FIDO2 security keys
    #[command(subcommand)]
    Fido(Fido),
    /// OpenPGP keys on smart cards
    #[command(subcommand)]
    Pgp(Pgp),
}

#[derive(Debug, Args)]
pub struct CardChoice {
    /// Name of the card, as shown by `hardware list`; needed only for several
    #[arg(long, value_name = "NAME")]
    card: Option<String>,
}

/// How the files of security keys are protected.
#[derive(Debug, Args)]
pub struct Protection {
    #[command(flatten)]
    source: Source,
    /// Store the files without a passphrase; they are useless without the
    /// security key
    #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
    no_passphrase: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FidoKind {
    #[value(name = "ed25519-sk")]
    Ed25519,
    #[value(name = "ecdsa-sk")]
    Ecdsa,
}

#[derive(Debug, Subcommand)]
pub enum Fido {
    /// Create an SSH key that works only with your security key
    Create {
        /// Name of the key file
        name: String,
        /// Older security keys know only ecdsa-sk
        #[arg(long, value_enum, default_value_t = FidoKind::Ed25519)]
        algorithm: FidoKind,
        /// Comment stored with the key
        #[arg(long, default_value = "")]
        comment: String,
        /// Also store the key on the device, to load it on other computers
        #[arg(long)]
        resident: bool,
        /// Ask for the PIN of the device at each use
        #[arg(long)]
        verify_required: bool,
        /// Sign without a touch. Servers refuse such keys unless told otherwise
        #[arg(long)]
        no_touch_required: bool,
        /// What the key is for; starts with `ssh:`
        #[arg(long)]
        application: Option<String>,
        /// Tells several keys on one device apart
        #[arg(long)]
        user: Option<String>,
        #[command(flatten)]
        protection: Protection,
    },
    /// Copy the keys that are stored on a security key into ~/.ssh
    Load {
        #[command(flatten)]
        protection: Protection,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SlotChoice {
    Signing,
    Decryption,
    Authentication,
}

impl From<SlotChoice> for Slot {
    fn from(slot: SlotChoice) -> Self {
        match slot {
            SlotChoice::Signing => Self::Signing,
            SlotChoice::Decryption => Self::Decryption,
            SlotChoice::Authentication => Self::Authentication,
        }
    }
}

fn parse_touch(text: &str) -> Result<Touch, String> {
    let found = Touch::ALL.into_iter().find(|touch| touch.id() == text);
    found.ok_or_else(|| format!("choose one of {}", Touch::ALL.map(Touch::id).join(", ")))
}

fn parse_algorithm(text: &str) -> Result<CardAlgorithm, String> {
    let found = CardAlgorithm::ALL.into_iter().find(|a| a.id() == text);
    let ids = CardAlgorithm::ALL.map(CardAlgorithm::id);
    found.ok_or_else(|| format!("choose one of {}", ids.join(", ")))
}

/// Changes to a card need its admin PIN.
#[derive(Debug, Args)]
pub struct AdminPin {
    /// Read the admin PIN from the first line of a file
    #[arg(long, value_name = "FILE")]
    admin_pin_file: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum Pgp {
    /// Use the card for the stored public keys that it belongs to
    Link {
        #[command(flatten)]
        card: CardChoice,
    },
    /// Move the secret parts of a stored key to the card
    Move {
        /// Fingerprint, key ID or a part of the name
        key: String,
        /// Move only the part for this purpose
        #[arg(long, value_enum)]
        slot: Option<SlotChoice>,
        /// Leave the secret on this computer too
        #[arg(long)]
        keep: bool,
        /// Overwrite the keys on the card
        #[arg(long)]
        replace: bool,
        #[command(flatten)]
        card: CardChoice,
        #[command(flatten)]
        admin: AdminPin,
        /// Passphrase of the stored key
        #[command(flatten)]
        source: Source,
    },
    /// Create a new key on the card, which never leaves it
    Generate {
        /// Name and email address, such as `Alice <alice@example.org>`
        name: String,
        /// One of curve25519, p256, p384, rsa2048, rsa4096
        #[arg(long, value_parser = parse_algorithm, default_value = "curve25519")]
        algorithm: CardAlgorithm,
        /// Overwrite the keys on the card
        #[arg(long)]
        replace: bool,
        #[command(flatten)]
        card: CardChoice,
        #[command(flatten)]
        admin: AdminPin,
        /// Read the PIN from the first line of a file
        #[arg(long, value_name = "FILE")]
        pin_file: Option<PathBuf>,
    },
    /// Change the PIN
    Pin {
        /// Change the admin PIN instead
        #[arg(long, conflicts_with = "unblock")]
        admin: bool,
        /// Set a new PIN with the admin PIN, after too many wrong tries
        #[arg(long)]
        unblock: bool,
        /// Read the current PIN from the first line of a file; with --admin or
        /// --unblock, the admin PIN
        #[arg(long, value_name = "FILE")]
        pin_file: Option<PathBuf>,
        /// Read the new PIN from the first line of a file
        #[arg(long, value_name = "FILE")]
        new_pin_file: Option<PathBuf>,
        #[command(flatten)]
        card: CardChoice,
    },
    /// Write the name of the owner on the card
    SetName {
        name: String,
        #[command(flatten)]
        card: CardChoice,
        #[command(flatten)]
        admin: AdminPin,
    },
    /// Choose whether a key on the card needs a touch
    Touch {
        #[arg(value_enum)]
        slot: SlotChoice,
        /// One of off, on, cached, fixed, cached-fixed
        #[arg(value_parser = parse_touch)]
        touch: Touch,
        #[command(flatten)]
        card: CardChoice,
        #[command(flatten)]
        admin: AdminPin,
    },
    /// Delete everything on the card and set the default PINs
    Reset {
        /// Serial number of the card, as shown by `hardware list`
        #[arg(long)]
        serial: String,
    },
}

#[derive(Serialize)]
struct SlotRow {
    slot: String,
    fingerprint: Option<String>,
    algorithm: String,
    created: Option<u64>,
    touch: Option<&'static str>,
    stored_key: Option<String>,
}

#[derive(Serialize)]
struct CardRow {
    name: String,
    manufacturer: String,
    version: String,
    holder: String,
    url: String,
    pin_tries: u8,
    admin_pin_tries: u8,
    signatures: Option<u32>,
    keys: Vec<SlotRow>,
}

impl CardRow {
    fn new(card: &CardInfo, stored: &[KeyEntry]) -> Self {
        let keys = card.slots.iter().map(|slot| SlotRow {
            slot: slot.slot.to_string(),
            fingerprint: slot.fingerprint.clone(),
            algorithm: slot.algorithm.clone(),
            created: slot.created,
            touch: slot.touch.map(Touch::id),
            stored_key: slot
                .fingerprint
                .as_deref()
                .and_then(|part| cards::owner(stored, part))
                .map(|key| key.info.fingerprint.clone()),
        });
        Self {
            name: card.name(),
            manufacturer: card.manufacturer.clone(),
            version: card.version.clone(),
            holder: card.holder.clone(),
            url: card.url.clone(),
            pin_tries: card.user_tries,
            admin_pin_tries: card.admin_tries,
            signatures: card.signatures,
            keys: keys.collect(),
        }
    }
}

fn line(card: &CardInfo) -> String {
    let keys = card.slots.iter().filter(|slot| slot.fingerprint.is_some());
    format!(
        "{} {:<20} {} of 3 keys  {}\n",
        card.name(),
        printable(&card.manufacturer),
        keys.count(),
        printable(&card.holder)
    )
}

fn details(card: &CardInfo, stored: &[KeyEntry]) -> String {
    let mut text = String::new();
    // Writing to a string cannot fail.
    let _ = writeln!(text, "Card         {}", card.name());
    let _ = writeln!(text, "Made by      {}", printable(&card.manufacturer));
    let _ = writeln!(text, "Version      {}", card.version);
    let _ = writeln!(text, "Holder       {}", printable(&card.holder));
    if !card.url.is_empty() {
        let _ = writeln!(text, "Key address  {}", printable(&card.url));
    }
    let _ = writeln!(text, "PIN          {}", tries(card.user_tries));
    let _ = writeln!(text, "Admin PIN    {}", tries(card.admin_tries));
    if let Some(count) = card.signatures {
        let _ = writeln!(text, "Signatures   {count}");
    }
    for slot in &card.slots {
        let title = slot.slot.to_string();
        let Some(part) = &slot.fingerprint else {
            let _ = writeln!(text, "{title:<15}empty");
            continue;
        };
        let created = slot.created.map(dates::format).unwrap_or_default();
        let _ = writeln!(text, "{title:<15}{part}");
        let _ = writeln!(text, "               {}, created {created}", slot.algorithm);
        if let Some(touch) = slot.touch {
            let _ = writeln!(text, "               {touch}");
        }
        let owner = cards::owner(stored, part).map(|key| printable(key.info.name()));
        let owner = owner.unwrap_or_else(|| "no stored public key".to_owned());
        let _ = writeln!(text, "               belongs to: {owner}");
    }
    text
}

fn open(choice: &CardChoice) -> Result<(OpenCard, CardInfo)> {
    let mut card = OpenCard::open(&*cards::source()?, choice.card.as_deref())?;
    let info = card.info()?;
    Ok((card, info))
}

/// Tells that a touch is needed.
pub fn touch_now() -> TouchNow {
    Arc::new(|| eprintln!("Touch the card now if it blinks."))
}

/// Nobody can agree to this in advance, so `--yes` does not count.
fn agree_to_last_try(kind: PinKind, cx: &Context) -> Result<()> {
    if cx.batch || !std::io::stdin().is_terminal() {
        return Err(CardError::LastTry(kind).into());
    }
    eprint!(
        "This is the last try. If the {kind} is wrong, it is blocked. Type `last try` to go on: "
    );
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim() == "last try" {
        Ok(())
    } else {
        Err(CardError::LastTry(kind).into())
    }
}

/// Obtains a PIN after telling how many tries are left.
fn read_pin(
    info: &CardInfo,
    kind: PinKind,
    cx: &Context,
    read: impl FnOnce(&str) -> Result<secrecy::SecretString>,
) -> Result<Pin> {
    let left = info.tries(kind);
    if left == 0 {
        return Err(CardError::Blocked(kind).into());
    }
    cx.message(&format!("Card {}, {kind}: {}.", info.name(), tries(left)));
    if left == 1 {
        agree_to_last_try(kind, cx)?;
    }
    let title = match kind {
        PinKind::User => "PIN: ",
        PinKind::Admin => "Admin PIN: ",
    };
    let mut pin = Pin::new(read(title)?);
    pin.last_try = left == 1;
    Ok(pin)
}

fn pin(info: &CardInfo, kind: PinKind, file: Option<&Path>, cx: &Context) -> Result<Pin> {
    read_pin(info, kind, cx, |title| match file {
        Some(file) => passphrase::read_file(file),
        None => passphrase::ask_pin(title, cx.batch),
    })
}

/// Obtains the PIN of the card that holds a part of a key through `read`, which
/// gets the text of the question.
pub fn pin_for(
    place: &OnCard,
    cx: &Context,
    read: impl FnOnce(&str) -> Result<SecretString>,
) -> Result<Pin> {
    let (_, info) = open(&CardChoice {
        card: Some(place.card.clone()),
    })?;
    read_pin(&info, PinKind::User, cx, read)
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    match command {
        Command::List => list_cards(cx)?,
        Command::Show { card } => {
            let (_, info) = open(card)?;
            show(&info, cx)?;
        }
        Command::Fido(command) => fido(command, cx)?,
        Command::Pgp(command) => pgp(command, cx)?,
    }
    Ok(Exit::Success)
}

fn show(info: &CardInfo, cx: &Context) -> Result<()> {
    let stored = KeyStore::new(cx.paths.openpgp()).list()?.keys;
    cx.out
        .print(CardRow::new(info, &stored), &details(info, &stored))
}

fn list_cards(cx: &Context) -> Result<()> {
    let found = match list(&*cards::source()?) {
        Err(error @ (CardError::NoReader | CardError::NoCard)) => {
            cx.message(&error.to_string());
            Vec::new()
        }
        found => found?,
    };
    let stored = KeyStore::new(cx.paths.openpgp()).list()?.keys;
    let rows: Vec<_> = found.iter().map(|c| CardRow::new(c, &stored)).collect();
    cx.out
        .print(rows, &found.iter().map(line).collect::<String>())?;
    cx.message("SSH keys on security keys are listed by `keymanager ssh list`.");
    Ok(())
}

impl Protection {
    fn passphrase(&self, cx: &Context) -> Result<Option<secrecy::SecretString>> {
        if self.no_passphrase {
            return Ok(None);
        }
        self.source.new_one(cx.batch).map(Some)
    }
}

fn fido(command: &Fido, cx: &Context) -> Result<()> {
    let store = SshKeyStore::new(cx.paths.ssh());
    let program = cards::security_keys(Prompts::Terminal)?;
    match command {
        Fido::Create {
            name,
            algorithm,
            comment,
            resident,
            verify_required,
            no_touch_required,
            application,
            user,
            protection,
        } => {
            // Before the user types or touches anything.
            store.check_new(name)?;
            let new = NewFidoKey {
                name: name.clone(),
                comment: comment.clone(),
                algorithm: match algorithm {
                    FidoKind::Ed25519 => FidoAlgorithm::Ed25519,
                    FidoKind::Ecdsa => FidoAlgorithm::Ecdsa,
                },
                application: application.clone(),
                user: user.clone(),
                resident: *resident,
                verify_required: *verify_required,
                touch_required: !no_touch_required,
            };
            new.check()?;
            cx.message(NOT_QUANTUM_SAFE);
            if *no_touch_required {
                cx.message(
                    "warning: without a touch, any program on this computer can use the key while \
                     it is plugged in, and most servers refuse it.",
                );
            }
            let passphrase = protection.passphrase(cx)?;
            cx.message("Touch the security key when it blinks.");
            let key = program.create(&store, &new, passphrase.as_ref())?;
            activity::record(&cx.paths, "Created an SSH key on a security key", name);
            super::ssh::print_key(&key, &cx.out)
        }
        Fido::Load { protection } => {
            let passphrase = protection.passphrase(cx)?;
            cx.message("Enter the PIN of the security key, and touch it when it blinks.");
            let loaded = program.load(&store, passphrase.as_ref())?;
            for key in loaded.iter().filter(|key| !key.new) {
                cx.message(&format!("{} is there already.", printable(&key.key.name)));
            }
            for key in loaded.iter().filter(|key| key.new) {
                let action = "Loaded an SSH key from a security key";
                activity::record(&cx.paths, action, &key.key.name);
            }
            let keys: Vec<_> = loaded.into_iter().map(|loaded| loaded.key).collect();
            // The device is here, and its PIN was right.
            for key in &keys {
                crate::own::claim_ssh(&cx.paths, &key.fingerprint)?;
            }
            super::ssh::print_keys(&keys, &cx.out)
        }
    }
}

fn pgp(command: &Pgp, cx: &Context) -> Result<()> {
    let admin = |info: &CardInfo, admin: &AdminPin| {
        pin(info, PinKind::Admin, admin.admin_pin_file.as_deref(), cx)
    };
    match command {
        Pgp::Link { card } => link_card(card, cx),
        Pgp::Move { .. } => move_key(command, cx),
        Pgp::Generate { .. } => generate(command, cx),
        Pgp::Pin { .. } => change_pin(command, cx),
        Pgp::SetName {
            name,
            card,
            admin: file,
        } => {
            let (mut card, info) = open(card)?;
            card.set_holder(&admin(&info, file)?, name)?;
            activity::record(&cx.paths, "Set the name on a card", &info.name());
            cx.message("The name is on the card.");
            Ok(())
        }
        Pgp::Touch {
            slot,
            touch,
            card,
            admin: file,
        } => {
            let slot = Slot::from(*slot);
            let (mut card, info) = open(card)?;
            if touch.is_final() {
                cx.confirm(
                    "This cannot be changed again without a new key or a factory reset. Go on?",
                )?;
            }
            card.set_touch(&admin(&info, file)?, slot, *touch)?;
            activity::record(&cx.paths, "Changed the touch policy", &info.name());
            cx.message(&format!("Touch for the {slot} key: {touch}."));
            Ok(())
        }
        Pgp::Reset { serial } => {
            let card = OpenCard::open(&*cards::source()?, Some(serial))?;
            let name = card.name().to_owned();
            cx.confirm(&format!(
                "Delete all keys on the card {name} for good? Messages for them stay unreadable."
            ))?;
            card.factory_reset(serial)?;
            activity::record(&cx.paths, "Reset a card", &name);
            cx.message(
                "The card is empty. The PIN is 123456 and the admin PIN is 12345678; change both.",
            );
            Ok(())
        }
    }
}

fn link_card(card: &CardChoice, cx: &Context) -> Result<()> {
    let (_, info) = open(card)?;
    let linked = link(&info, &KeyStore::new(cx.paths.openpgp()))?;
    if linked.is_empty() {
        bail!(
            "no stored key belongs to this card; import its public key first with `keymanager pgp \
             import`"
        );
    }
    for key in &linked {
        let name = key.info.name();
        activity::record(&cx.paths, "Linked a key to a card", name);
        cx.message(&format!("Linked the key of {}.", printable(name)));
        if !key.own {
            cx.message(&format!(
                "The card holds only an encryption subkey of it, which proves nothing. {}",
                crate::own::PGP_HINT
            ));
        }
    }
    show(&info, cx)
}

fn change_pin(command: &Pgp, cx: &Context) -> Result<()> {
    let Pgp::Pin {
        admin,
        unblock,
        pin_file,
        new_pin_file,
        card,
    } = command
    else {
        return Ok(());
    };
    let (mut card, info) = open(card)?;
    let kind = if *admin {
        PinKind::Admin
    } else {
        PinKind::User
    };
    let current = if *unblock { PinKind::Admin } else { kind };
    let old = pin(&info, current, pin_file.as_deref(), cx)?;
    let new = match new_pin_file {
        Some(file) => passphrase::read_file(file)?,
        None => passphrase::ask_new_pin(cx.batch)?,
    };
    if *unblock {
        card.unblock(&old, &new)?;
    } else {
        card.change_pin(kind, &old, &new)?;
    }
    activity::record(&cx.paths, "Changed a PIN", &info.name());
    cx.message(&format!("The {kind} was changed."));
    Ok(())
}

fn generate(command: &Pgp, cx: &Context) -> Result<()> {
    let Pgp::Generate {
        name,
        algorithm,
        replace,
        card,
        admin,
        pin_file,
    } = command
    else {
        return Ok(());
    };
    cx.message(NOT_QUANTUM_SAFE);
    let (mut card, info) = open(card)?;
    confirm_replacing(&info, &Slot::ALL, *replace, cx)?;
    let user = pin(&info, PinKind::User, pin_file.as_deref(), cx)?;
    let admin = pin(&info, PinKind::Admin, admin.admin_pin_file.as_deref(), cx)?;
    let new = NewCardKey {
        user_id: name.clone(),
        algorithm: *algorithm,
        replace: *replace,
    };
    cx.message("The card makes the keys, which can take a few minutes with RSA.");
    let key = card.generate(&admin, &user, &new, &*touch_now())?;
    let info = card.info()?;
    let key = store_generated(&info, &key, &KeyStore::new(cx.paths.openpgp()))?;
    activity::record(&cx.paths, "Created a key on a card", key.info.name());
    cx.message(
        "This key exists only on the card: nobody can make a copy, and it is lost with the card.",
    );
    super::pgp::print_key(&key, &cx.out)
}

fn confirm_replacing(info: &CardInfo, slots: &[Slot], replace: bool, cx: &Context) -> Result<()> {
    let used = |slot: &&Slot| info.slot(**slot).is_some_and(|s| s.fingerprint.is_some());
    let used: Vec<_> = slots.iter().filter(used).collect();
    let Some(first) = used.first() else {
        return Ok(());
    };
    if !replace {
        return Err(CardError::SlotTaken(**first).into());
    }
    let names: Vec<_> = used.iter().map(ToString::to_string).collect();
    cx.confirm(&format!(
        "Overwrite the keys on the card for {} permanently?",
        names.join(", ")
    ))
}

fn chosen_parts(keys: &KeyStore, key: &KeyEntry, slot: Option<Slot>) -> Result<Vec<Movable>> {
    let mut parts = cards::movable(keys, key)?;
    if let Some(slot) = slot {
        if slot == Slot::Authentication {
            // A signing key may log in too, if it is there twice.
            parts.retain(|part| part.slot == Slot::Signing);
            for part in &mut parts {
                part.slot = slot;
            }
        } else {
            parts.retain(|part| part.slot == slot);
        }
    }
    if parts.is_empty() {
        bail!("this key has no secret part here that could be moved");
    }
    Ok(parts)
}

fn move_key(command: &Pgp, cx: &Context) -> Result<()> {
    let Pgp::Move {
        key,
        slot,
        keep,
        replace,
        card,
        admin,
        source,
    } = command
    else {
        return Ok(());
    };
    let keys = KeyStore::new(cx.paths.openpgp());
    let key = keys.find(key)?;
    let parts = chosen_parts(&keys, &key, slot.map(Slot::from))?;
    let (mut card, info) = open(card)?;
    let slots: Vec<_> = parts.iter().map(|part| part.slot).collect();
    confirm_replacing(&info, &slots, *replace, cx)?;
    // The confirmation must say what will happen.
    let stays = parts.iter().any(|part| cards::stays_here(&info, part));
    if stays {
        cx.message(cards::SIGNING_STAYS);
    } else if !keep {
        if parts.iter().any(|part| part.is_primary) {
            cx.message(cards::PRIMARY_MOVES);
        }
        let name = printable(key.info.name());
        cx.confirm(&format!(
            "Move the secret key of {name} to the card and delete it here? It cannot come back \
             from the card, so make a backup first, for example with `keymanager pgp export \
             --secret`."
        ))?;
    }
    let passphrase = current_passphrase(&key, source, cx)?;
    let admin = pin(&info, PinKind::Admin, admin.admin_pin_file.as_deref(), cx)?;
    let request = cards::Move {
        key: &key,
        parts: &parts,
        passphrase: passphrase.as_ref(),
        keep: *keep || stays,
        replace: *replace,
    };
    let key = cards::move_to_card(&keys, &mut card, &info, &admin, &request)?;
    activity::record(&cx.paths, "Moved a key to a card", key.info.name());
    for slot in slots {
        cx.message(&format!("The card has the {slot} key."));
    }
    super::pgp::print_key(&key, &cx.out)
}
