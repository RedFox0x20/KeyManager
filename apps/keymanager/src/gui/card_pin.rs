//! Fields for the PIN of a smart card.
//!
//! A card is asked only after a click, never while the window is drawn.

use super::widgets::{SecretInput, working};
use super::worker::Task;
use crate::agent_keys::{self, Asking};
use crate::cards::{self, OnCard};
use anyhow::{Result, bail};
use egui::{Context, Ui};
use egui_phosphor::regular as icon;
use km_agent::policy::Purpose;
use km_hardware::card::{CardInfo, OpenCard, Pin, PinKind, tries};
use km_hardware::card_key::TouchNow;
use km_pgp::message::{Opener, Sealed, Signer};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_platform::paths::Paths;
use secrecy::SecretString;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Field for a PIN, with the number of tries that are left.
#[derive(Default)]
pub struct PinField {
    input: SecretInput,
    last_try: bool,
}

impl PinField {
    /// Returns whether the PIN can be used.
    pub fn show(&mut self, ui: &mut Ui, card: &CardInfo, kind: PinKind) -> bool {
        let left = card.tries(kind);
        let label = match kind {
            PinKind::User => "PIN of the card",
            PinKind::Admin => "Admin PIN of the card",
        };
        if left == 0 {
            let text = format!("The {kind} is blocked after too many wrong tries.");
            ui.colored_label(ui.visuals().error_fg_color, text);
            return false;
        }
        self.input.show(ui, label);
        if left > 1 {
            ui.weak(format!("{}.", tries(left)));
            return !self.input.is_empty();
        }
        let text = format!("This is the last try. If the {kind} is wrong, it is blocked.");
        ui.colored_label(ui.visuals().warn_fg_color, text);
        ui.checkbox(&mut self.last_try, "Use the last try");
        self.last_try && !self.input.is_empty()
    }

    pub fn take(&mut self) -> Pin {
        let mut pin = Pin::new(self.input.take());
        pin.last_try = std::mem::take(&mut self.last_try);
        pin
    }
}

/// Shows that the card waits for a touch.
#[derive(Default, Clone)]
pub struct TouchLight(Arc<AtomicBool>);

impl TouchLight {
    /// A signal for the background work that is about to start.
    pub fn signal(&self, ctx: &Context) -> TouchNow {
        self.0.store(false, Ordering::Relaxed);
        let (light, ctx) = (Arc::clone(&self.0), ctx.clone());
        Arc::new(move || {
            light.store(true, Ordering::Relaxed);
            ctx.request_repaint();
        })
    }

    /// Shown next to the spinner while the work runs.
    pub fn show(&self, ui: &mut Ui) {
        if self.0.load(Ordering::Relaxed) {
            let text = format!("{}  Touch the card now if it blinks.", icon::HAND_TAP);
            ui.colored_label(ui.visuals().warn_fg_color, text);
        }
    }
}

/// Finds a card after a click, and then asks for its PIN.
#[derive(Default)]
pub struct CardPin {
    check: Option<(String, Task<Result<CardInfo, String>>)>,
    pin: PinField,
    pub light: TouchLight,
}

fn read(card: &str) -> Result<CardInfo> {
    Ok(OpenCard::open(&*cards::source()?, Some(card))?.info()?)
}

impl CardPin {
    /// Returns whether everything is filled in.
    pub fn show(&mut self, ui: &mut Ui, card: &str) -> bool {
        if self.check.as_ref().is_some_and(|(name, _)| name != card) {
            *self = Self::default();
        }
        ui.label(format!("The secret key is on the card {card}."));
        if let Some((_, task)) = &mut self.check {
            task.poll();
            match task {
                Task::Running(_) => {
                    working(ui, "Looking for the card");
                    return false;
                }
                Task::Done(Ok(info)) => return self.pin.show(ui, info, PinKind::User),
                Task::Done(Err(problem)) => {
                    ui.colored_label(ui.visuals().warn_fg_color, problem.as_str());
                }
                Task::Failed => {
                    ui.label("The card could not be read.");
                }
            }
        }
        let label = format!("{}  Look for the card", icon::USB);
        if ui.button(label).clicked() {
            let name = card.to_owned();
            let task = Task::spawn(ui.ctx(), {
                let name = name.clone();
                move || read(&name).map_err(|error| format!("{error:#}"))
            });
            self.check = Some((name, task));
        }
        false
    }

    /// Hands over the PIN. The tries have to be read again afterwards.
    pub fn take(&mut self, ctx: &Context, place: OnCard) -> CardUse {
        self.check = None;
        CardUse {
            place,
            pin: self.pin.take(),
            touch_now: self.light.signal(ctx),
        }
    }
}

/// Everything needed to use a card once.
pub struct CardUse {
    place: OnCard,
    pin: Pin,
    touch_now: TouchNow,
}

/// How to get at a secret key: with a passphrase, on a card, or through the
/// agent.
#[derive(Default)]
pub struct Unlock {
    pub passphrase: Option<SecretString>,
    pub card: Option<CardUse>,
}

impl Unlock {
    /// The form asks for no passphrase if the agent had the key a moment ago.
    fn check(&self, key: &KeyEntry) -> Result<()> {
        if self.passphrase.is_none() && key.secret != SecretPart::Unencrypted {
            bail!("the agent has forgotten this key; open the page again to unlock it");
        }
        Ok(())
    }

    pub fn signer(self, paths: &Paths, id: &str) -> Result<Signer> {
        let keys = KeyStore::new(paths.openpgp());
        let key = keys.find(id)?;
        if let Some(card) = self.card {
            let signer = cards::signer(&keys, &key, &card.place, &card.pin, card.touch_now)?;
            agent_keys::give_back_pin(paths, &key, &card.place, &card.pin, Purpose::OpenPgp);
            return Ok(signer);
        }
        if self.passphrase.is_none()
            && let Some(signer) = agent_keys::signer(paths, &keys, &key, Asking::Here)?
        {
            return Ok(signer);
        }
        self.check(&key)?;
        let signer = Signer::new(keys.secret_key(id)?, self.passphrase.as_ref())?;
        agent_keys::give_back(paths, &key, self.passphrase.as_ref(), Purpose::OpenPgp);
        Ok(signer)
    }

    pub fn opener(self, paths: &Paths, id: &str, sealed: &Sealed<'_>) -> Result<Opener> {
        let keys = KeyStore::new(paths.openpgp());
        let key = keys.find(id)?;
        if let Some(card) = self.card {
            let opener = cards::opener(&keys, &key, &card.place, &card.pin, card.touch_now)?;
            agent_keys::give_back_pin(paths, &key, &card.place, &card.pin, Purpose::OpenPgpDecrypt);
            return Ok(opener);
        }
        if self.passphrase.is_none()
            && let Some(opener) = agent_keys::opener(paths, &keys, &key, sealed, Asking::Here)?
        {
            return Ok(opener);
        }
        self.check(&key)?;
        let opener = Opener::new(keys.secret_key(id)?, self.passphrase.as_ref())?;
        agent_keys::give_back(
            paths,
            &key,
            self.passphrase.as_ref(),
            Purpose::OpenPgpDecrypt,
        );
        Ok(opener)
    }
}
