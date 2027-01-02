//! Who may use which key, and the question to the user about it.

use crate::away::Watch;
use crate::cards::Cards;
use crate::destination::Bindings;
use crate::devices::Devices;
use crate::keys::{self, Approved, Deadline, Held, LoadError, Secret, Source, State};
use crate::others::Behind;
use crate::policy::{
    Approval, Approver, CannotAsk, KeyKind, Policy, Purpose, Request, is_until_forgotten,
};
use crate::protocol::GnupgStatus;
use crate::server::{ReadFiles, ReadOffers, ReadPreferences};
use km_pgp::store::{KeyEntry, KeyStore};
#[cfg(unix)]
use secrecy::SecretString;
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// Wait before another attempt to find out when the screen is locked.
const RETRY: Duration = Duration::from_secs(5);

/// Wait before a question is taken back once more.
const AGAIN: Duration = Duration::from_millis(250);

/// How long the list of keys on the disk is trusted.
const FRESH: Duration = Duration::from_secs(2);

/// More than it takes to replace a file.
const REPLACING: Duration = Duration::from_millis(100);

/// Whether a file is missing although its folder is there. The folder may be on a
/// disk that is not connected now.
fn is_deleted(file: &Path) -> bool {
    let error = file.symlink_metadata().err();
    error.is_some_and(|error| error.kind() == io::ErrorKind::NotFound)
        && file
            .parent()
            .is_some_and(|folder| folder.read_dir().is_ok())
}

pub struct Shared {
    /// Tells this agent apart from others of ours.
    pub id: u64,
    pub state: Mutex<State>,
    /// The directory with the application's OpenPGP keys.
    pub openpgp: PathBuf,
    pub socket: PathBuf,
    /// Other agents whose keys are offered as well.
    pub others: Mutex<Vec<PathBuf>>,
    pub approver: Arc<dyn Approver>,
    /// Uses security keys and tokens, if OpenSSH is there to help.
    pub devices: Option<Devices>,
    /// Uses OpenPGP cards.
    pub cards: Option<Arc<Cards>>,
    pub preferences: ReadPreferences,
    /// Finds the keys that are offered although they are still locked.
    pub offers: ReadOffers,
    /// Finds the files of SSH keys.
    pub files: ReadFiles,
    /// When the offers were read the last time.
    pub offered: Mutex<Option<Instant>>,
    /// Whether we stand in for the agent of `GnuPG`, and with what success.
    pub gnupg: Mutex<Option<GnupgStatus>>,
    /// The agent of `GnuPG` for SSH programs, if ours has taken its place.
    pub behind: OnceLock<Arc<Behind>>,
    /// Whether the last attempt to find out about the screen lock failed.
    pub misses_lock: AtomicBool,
    /// Held while the user is asked, so that questions come one by one.
    pub asking: tokio::sync::Mutex<()>,
    /// For whom the user is asked now.
    pub asks_for: Mutex<Option<Arc<Caller>>>,
    /// Held while a password for the locked agent is tried.
    pub unlocking: tokio::sync::Mutex<()>,
    pub stop: Notify,
}

/// The program at the other end of a connection.
#[derive(Default)]
pub struct Caller {
    /// Whether it does not wait for an answer any more.
    gone: tokio::sync::watch::Sender<bool>,
}

impl Caller {
    pub fn is_gone(&self) -> bool {
        *self.gone.borrow()
    }

    pub fn leave(&self) {
        self.gone.send_replace(true);
    }

    /// Returns when the program is gone.
    async fn left(&self) {
        // Fails only without a sender, which is here.
        let _ = self.gone.subscribe().wait_for(|gone| *gone).await;
    }

    /// Does `work` for as long as the program waits for the answer.
    pub async fn unless_gone<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            result = work => Some(result),
            () = self.left() => None,
        }
    }
}

/// The right to ask the user, until it goes out of use.
struct Turn<'a> {
    shared: &'a Shared,
    /// Given back after the other steps of the end.
    _asking: tokio::sync::MutexGuard<'a, ()>,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        *self.shared.asks_for() = None;
    }
}

impl Shared {
    fn asks_for(&self) -> MutexGuard<'_, Option<Arc<Caller>>> {
        self.asks_for.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until no other question is open.
    async fn turn(&self, caller: &Arc<Caller>) -> Result<Turn<'_>, String> {
        let asking = self.asking.lock().await;
        *self.asks_for() = Some(Arc::clone(caller));
        let turn = Turn {
            shared: self,
            _asking: asking,
        };
        if caller.is_gone() {
            return Err("the program has ended".to_owned());
        }
        Ok(turn)
    }

    /// Does `work` for a program. When it is `gone`, its questions to the user are
    /// taken back, which ends the work.
    pub async fn ask_for<T>(
        &self,
        caller: &Arc<Caller>,
        work: impl Future<Output = T>,
        gone: impl Future<Output = ()>,
    ) -> T {
        let (mut work, mut gone) = (std::pin::pin!(work), std::pin::pin!(gone));
        tokio::select! {
            result = &mut work => return result,
            () = &mut gone => caller.leave(),
        }
        loop {
            {
                // The lock keeps the turn from going to another program meanwhile.
                let asks_for = self.asks_for();
                if asks_for
                    .as_ref()
                    .is_some_and(|now| Arc::ptr_eq(now, caller))
                {
                    self.approver.withdraw();
                }
            }
            // Repeated, since the question may be about to open.
            tokio::select! {
                result = &mut work => return result,
                () = tokio::time::sleep(AGAIN) => {}
            }
        }
    }

    /// The state without keys whose time is over.
    pub fn state(&self) -> MutexGuard<'_, State> {
        // No operation leaves the state half changed when it panics.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.clean();
        state
    }

    pub fn gnupg(&self) -> MutexGuard<'_, Option<GnupgStatus>> {
        self.gnupg.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Learns about keys that were created or deleted since the last time.
    pub async fn refresh(self: &Arc<Self>) {
        let shared = Arc::clone(self);
        // Reading the files must not hold up other programs. A failure means
        // that the keys stay as they are.
        let _ = tokio::task::spawn_blocking(move || shared.refresh_now()).await;
    }

    fn refresh_now(&self) {
        let mut last = self.offered.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|last| last.elapsed() < FRESH) {
            return;
        }
        let policy = Policy {
            approval: Approval::FIRST,
            lifetime: (self.preferences)().lifetime,
            ..Policy::default()
        };
        let store = KeyStore::new(self.openpgp.clone());
        let offers = (self.offers)().into_iter();
        let has_cards = self.cards.is_some();
        // One damaged key must not keep the others from being used.
        let keys = offers
            .flat_map(|o| Held::offered(o, &store, has_cards, policy.clone()).unwrap_or_default());
        // Without help, a security key could never sign.
        let keys = keys.filter(|key| self.devices.is_some() || !key.needs_security_key());
        let keys = keys.collect();
        self.state().offer(keys);
        // These may have changed as well, even if no keys are offered.
        let added = self.state().added();
        for id in added {
            let entry = store.find(&id).map_err(|error| error.to_string());
            let keys = entry.and_then(|e| Held::openpgp(&e, &store, has_cards, &policy));
            for key in keys.unwrap_or_default() {
                self.state().update(key);
            }
        }
        self.find_files();
        self.drop_deleted(&store);
        *last = Some(Instant::now());
    }

    /// Finds the files of keys that other programs have added, such as `ssh` with
    /// `AddKeysToAgent`. Otherwise nobody would notice when the user deletes them.
    pub fn find_files(&self) {
        if !self.state().keys.iter().any(Held::may_have_a_file) {
            return;
        }
        let files = (self.files)();
        let mut state = self.state();
        for key in state.keys.iter_mut().filter(|key| key.may_have_a_file()) {
            let found = files.iter().find(|(id, _)| *id == key.fingerprint);
            if let Some((_, file)) = found {
                key.file = Some(file.clone());
            }
        }
    }

    /// Lets go of the keys whose files the user has deleted.
    fn drop_deleted(&self, store: &KeyStore) {
        let find = || {
            let mut sources = self.state().sources();
            // Read once for all of them, and only if there are any.
            let stored = std::cell::OnceCell::new();
            let files = std::cell::OnceCell::new();
            // A new key can have the name of the deleted one.
            let is_replaced = |id: &str, file: &Path| {
                let files: &Vec<_> = files.get_or_init(|| (self.files)());
                files.iter().any(|(other, at)| at == file && other != id)
            };
            sources.retain(|(id, source)| match source {
                Source::File(file) => is_deleted(file) || is_replaced(id, file),
                Source::Store | Source::Card(_) => stored
                    .get_or_init(|| self.stored(store))
                    .as_ref()
                    .is_some_and(|stored| !stored.contains(id)),
            });
            sources
        };
        let first = find();
        if first.is_empty() {
            return;
        }
        // Some programs move a file away just before they write the new one.
        std::thread::sleep(REPLACING);
        let second = find();
        let gone = first.iter().filter(|key| second.contains(key));
        for (id, source) in gone {
            self.state().drop_deleted(id, source);
        }
    }

    /// Fingerprints of the OpenPGP keys with a secret part here or on a card.
    /// `None` if that is not certain.
    fn stored(&self, store: &KeyStore) -> Option<HashSet<String>> {
        self.openpgp.read_dir().ok()?;
        let listing = store.list().ok()?;
        // One that cannot be read now may be any of them.
        let is_complete = listing.damaged.is_empty();
        let keys = listing.keys.into_iter().filter(KeyEntry::has_secret);
        is_complete.then(|| keys.map(|key| key.info.fingerprint).collect())
    }

    pub fn others(&self) -> MutexGuard<'_, Vec<PathBuf>> {
        self.others.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forgets the keys each time the user leaves the computer. Never ends.
    pub async fn forget_on_lock(&self, user: u32) {
        loop {
            if (self.preferences)().forget_on_lock {
                let watch = Watch::open(user).await;
                self.misses_lock.store(watch.is_none(), Ordering::Relaxed);
                if let Some(mut watch) = watch {
                    loop {
                        let is_there = watch.left().await.is_some();
                        // It may have been turned off in the meantime.
                        if (self.preferences)().forget_on_lock {
                            self.state().leave();
                            self.leave_devices().await;
                        }
                        // Nobody would notice a lock until the next one is open,
                        // so losing it counts as leaving.
                        if !is_there {
                            break;
                        }
                    }
                }
            }
            tokio::time::sleep(RETRY).await;
        }
    }

    fn uses_tokens(&self) -> bool {
        let state = self.state();
        state.keys.iter().any(|key| key.token_provider().is_some())
    }

    /// Forgets the PINs of tokens when no key on them is in use any more.
    pub async fn close_devices(&self) {
        if let Some(devices) = &self.devices {
            devices.close(|| self.uses_tokens()).await;
        }
    }

    /// The same, but leaves a token that is busy for the next time.
    pub fn close_idle_devices(&self) {
        if let Some(devices) = &self.devices {
            devices.close_idle(|| self.uses_tokens(), || self.drop_tokens());
        }
    }

    /// Lets go of the keys on tokens if the agent of OpenSSH that used them has ended
    /// or was ended. It took their PINs along.
    pub async fn drop_lost_devices(&self) {
        if let Some(devices) = &self.devices {
            devices.if_lost(|| self.drop_tokens()).await;
        }
    }

    fn drop_tokens(&self) {
        let mut state = self.state();
        state.keys.retain(|key| key.token_provider().is_none());
    }

    /// Forgets the PINs of tokens even while one is working. A token that hangs
    /// must not keep the next screen lock from being noticed.
    async fn leave_devices(&self) {
        if let Some(devices) = &self.devices {
            devices.interrupt();
            let _ = tokio::time::timeout(RETRY, self.close_devices()).await;
        }
    }

    /// The key, unless the agent is locked or the key has another purpose.
    /// Also tells whether the user has to be asked.
    pub fn lookup(&self, id: &[u8], purpose: &Purpose, from: &Origin<'_>) -> Result<Found, String> {
        let mut state = self.state();
        if state.locked.is_some() {
            return Err("the agent is locked".to_owned());
        }
        let key = state.find(id).ok_or("the agent does not hold this key")?;
        if !key.policy.permits(purpose) {
            let only = key.policy.only.join(", ");
            return Err(format!("the key may be used only for: {only}"));
        }
        let limits = &key.policy.destinations;
        let host = if limits.is_empty() {
            None
        } else {
            Some(from.bindings.check(limits, from.data)?.to_owned())
        };
        let remembered = key.approved.iter().any(|approved| {
            approved.purpose == *purpose
                && approved.host == host
                && approved.program == from.program
                && (approved.sha1 || !from.sha1)
                && !approved.until.is_over()
        });
        Ok(Found {
            name: key.name.clone(),
            kind: key.kind(),
            fingerprint: key.fingerprint.clone(),
            secret: key.secret.clone(),
            source: key.source.clone(),
            lapsed: key.lapsed,
            host,
            ask: match key.policy.approval {
                // Nothing else limits what the other computer asks for.
                Approval::Always if from.remote => Question::Once,
                Approval::Always => Question::None,
                // Nobody can tell which program on the other computer asks.
                Approval::Remember(_) if from.is_forwarded() => Question::Once,
                Approval::Remember(_) if remembered => Question::None,
                Approval::Ask => Question::Once,
                Approval::Remember(time) => Question::For(time),
            },
        })
    }

    /// Finds a key and asks the user if necessary.
    pub async fn authorize(
        &self,
        id: &[u8],
        purpose: Purpose,
        from: Origin<'_>,
    ) -> Result<Secret, NoKey> {
        let found = self.lookup(id, &purpose, &from)?;
        if let (Some(secret), Question::None) = (found.secret, found.ask) {
            return Ok(secret);
        }
        let _turn = self.turn(from.caller).await?;
        // The answer to the question before may cover this one as well.
        let mut found = self.lookup(id, &purpose, &from)?;
        let request = found.request(&purpose, &from);
        let mut has_typed = false;
        if found.secret.is_none() {
            has_typed = self.unlock(&found, &request).await?;
            // Meanwhile, the agent may have been locked, or the key removed.
            found = self.lookup(id, &purpose, &from)?;
        }
        if found.ask != Question::None {
            let remember = found.ask.time();
            // That question named the program and the purpose too.
            if !(has_typed && remember.is_some_and(is_until_forgotten)) {
                let approver = Arc::clone(&self.approver);
                let ask = move || approve(&*approver, &request);
                let answer = tokio::task::spawn_blocking(ask).await;
                answer.map_err(|_| CannotAsk::Failed)??;
                // Meanwhile, the agent may have been locked, or the time be over.
                found = self.lookup(id, &purpose, &from)?;
            }
            self.remember(id, purpose, found.host, &from, remember);
        }
        found
            .secret
            .ok_or_else(|| "the agent has just forgotten the key".into())
    }

    /// Remembers that a key signed with SHA-1, so that the user learns of it even
    /// if there was no question.
    pub async fn note_sha1(&self, id: &[u8], purpose: Purpose) {
        let name = {
            let mut state = self.state();
            let Some(key) = state.find(id) else { return };
            key.used_sha1 = true;
            key.name.clone()
        };
        let approver = Arc::clone(&self.approver);
        let work = move || approver.signed_with_sha1(&name, &purpose);
        // A failure only means that the log lacks it.
        let _ = tokio::task::spawn_blocking(work).await;
    }

    /// Keeps a yes of the user for this long, if it holds for longer than once.
    fn remember(
        &self,
        id: &[u8],
        purpose: Purpose,
        host: Option<String>,
        from: &Origin<'_>,
        time: Option<Duration>,
    ) {
        if let Some(until) = time.and_then(Deadline::after) {
            let approved = Approved {
                purpose,
                host,
                program: from.program.clone(),
                sha1: from.sha1,
                until,
            };
            self.state().remember(id, approved);
        }
    }

    /// Finds a key for a program that forbids to ask the user, but can send the
    /// passphrase itself. The right one shows that the user agrees, as typing it
    /// does. For a card, `passphrase` never counts, since wrong ones would block
    /// it.
    #[cfg(unix)]
    pub async fn authorize_alone(
        &self,
        id: &[u8],
        purpose: Purpose,
        from: Origin<'_>,
        passphrase: Option<SecretString>,
    ) -> Result<Secret, Denied> {
        let find = || {
            let found = self.lookup(id, &purpose, &from);
            found.map_err(|_| Denied::Refused)
        };
        let found = find()?;
        if let (Some(secret), Question::None) = (&found.secret, found.ask) {
            return Ok(secret.clone());
        }
        let source = found.source.clone().ok_or(Denied::Refused)?;
        if matches!(source, Source::Card(_)) {
            return Err(Denied::Refused);
        }
        // Without a passphrase, nothing shows that the user agrees.
        let may_open_alone = !found.lapsed && found.ask == Question::None;
        let request = found.request(&purpose, &from);
        let (approver, known) = (Arc::clone(&self.approver), source.clone());
        let store = KeyStore::new(self.openpgp.clone());
        let absences = self.state().absences();
        let work = move || {
            let before = absences.load(Ordering::Relaxed);
            let load = |passphrase: Option<&_>| {
                keys::load(&source, &request.fingerprint, &store, None, passphrase)
            };
            // Any passphrase would open a key that has none.
            let first = load(None);
            let is_proof = first.is_err();
            let loaded = match (first, &passphrase) {
                (Ok(_), _) if !may_open_alone => return Err(Denied::Refused),
                (Err(LoadError::Passphrase), Some(passphrase)) => {
                    let loaded = load(Some(passphrase));
                    approver.unlocked(&request, loaded.is_ok());
                    loaded
                }
                (loaded, _) => loaded,
            };
            match loaded {
                Ok(secret) => Ok((secret, before, is_proof)),
                Err(LoadError::Passphrase) => Err(Denied::Passphrase),
                Err(_) => Err(Denied::Refused),
            }
        };
        let loaded = tokio::task::spawn_blocking(work).await;
        let (secret, before, is_proof) = loaded.map_err(|_| Denied::Refused)??;
        {
            let mut state = self.state();
            if state.absences().load(Ordering::Relaxed) != before {
                return Err(Denied::Refused);
            }
            state.restore(&found.fingerprint, &known, &secret);
        }
        // Meanwhile, the agent may have been locked, or the key have new limits.
        let found = find()?;
        if found.ask != Question::None && !is_proof {
            return Err(Denied::Refused);
        }
        let time = found.ask.time();
        // The user agreed without seeing a warning. That is enough for this
        // signature, but not for others with SHA-1 later.
        let from = Origin {
            sha1: false,
            ..from
        };
        self.remember(id, purpose, found.host, &from, time);
        found.secret.ok_or(Denied::Refused)
    }

    /// Reads a forgotten key again, for which the user types the passphrase.
    /// Returns whether that was necessary.
    async fn unlock(&self, found: &Found, request: &Request) -> Result<bool, NoKey> {
        let source = found.source.clone();
        let source = source.ok_or("the agent does not hold this key")?;
        let (approver, mut request) = (Arc::clone(&self.approver), request.clone());
        let store = KeyStore::new(self.openpgp.clone());
        let (cards, known) = (self.cards.clone(), source.clone());
        // Otherwise, the question follows anyway.
        let must_agree = found.lapsed && found.ask == Question::None;
        let absences = self.state().absences();
        let work = move || {
            let id = request.fingerprint.clone();
            let load =
                |answer: Option<&_>| keys::load(&source, &id, &store, cards.as_ref(), answer);
            // From the last answer on, since that needed the user here.
            let mut before = absences.load(Ordering::Relaxed);
            // Without a passphrase, there is nothing to ask.
            let mut loaded = load(None);
            // But a limit would mean nothing if the key returned by itself.
            if loaded.is_ok() && must_agree {
                approve(&*approver, &request)?;
            }
            let has_typed = loaded.is_err();
            for wrong in [false, true, true] {
                request.card = match &loaded {
                    Err(LoadError::Passphrase) => None,
                    Err(LoadError::Pin(card)) => Some(card.clone()),
                    _ => break,
                };
                let answer = approver.passphrase(&request, wrong)?;
                let passphrase = answer.ok_or("the key was not unlocked")?;
                before = absences.load(Ordering::Relaxed);
                loaded = load(Some(&passphrase));
                approver.unlocked(&request, loaded.is_ok());
            }
            loaded
                .map(|secret| (secret, before, has_typed))
                .map_err(|error| NoKey::from(error.to_string()))
        };
        let secret = tokio::task::spawn_blocking(work).await;
        let (secret, before, has_typed) = secret.map_err(|_| "unlocking failed unexpectedly")??;
        let mut state = self.state();
        if state.absences().load(Ordering::Relaxed) != before {
            return Err("the user left while the key was read".into());
        }
        state.restore(&found.fingerprint, &known, &secret);
        Ok(has_typed)
    }
}

/// Asks whether the key may be used.
fn approve(approver: &dyn Approver, request: &Request) -> Result<(), NoKey> {
    if approver.approve(request)? {
        Ok(())
    } else {
        Err("the use of the key was not approved".into())
    }
}

/// Why a program gets no key.
#[derive(Debug)]
pub enum NoKey {
    /// The user knows nothing of the request.
    Unasked(CannotAsk),
    /// The user refused, or there was no reason to ask.
    Refused(String),
}

impl From<CannotAsk> for NoKey {
    fn from(reason: CannotAsk) -> Self {
        Self::Unasked(reason)
    }
}

impl From<String> for NoKey {
    fn from(reason: String) -> Self {
        Self::Refused(reason)
    }
}

impl From<&str> for NoKey {
    fn from(reason: &str) -> Self {
        Self::Refused(reason.to_owned())
    }
}

/// For the message to the user.
impl From<NoKey> for String {
    fn from(reason: NoKey) -> Self {
        let text = match reason {
            NoKey::Refused(text) => return text,
            NoKey::Unasked(CannotAsk::Nowhere) => {
                "the agent has no terminal or display to ask in; let it ask with `keymanager \
                 agent terminal`, or add the key with `keymanager agent add --approval always`"
            }
            NoKey::Unasked(CannotAsk::Failed) => {
                "the agent could not show its question; let it ask in a terminal with \
                 `keymanager agent terminal`"
            }
        };
        text.to_owned()
    }
}

/// Why a program that forbids to ask the user gets no key.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// The passphrase is missing or wrong.
    Passphrase,
    /// No passphrase would help.
    Refused,
}

/// Where a request comes from.
pub struct Origin<'a> {
    pub program: Option<String>,
    pub caller: &'a Arc<Caller>,
    pub bindings: &'a Bindings,
    /// What is to be signed or opened.
    pub data: &'a [u8],
    /// Whether it came through a socket for other computers.
    pub remote: bool,
    /// Whether the signature will use SHA-1.
    pub sha1: bool,
}

impl Origin<'_> {
    fn is_forwarded(&self) -> bool {
        self.remote || self.bindings.is_forwarded()
    }
}

/// Whether to ask the user before a key is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Question {
    None,
    /// The answer holds only this time.
    Once,
    /// The answer holds for a while.
    For(Duration),
}

impl Question {
    /// How long the answer holds, if it does for longer than this time.
    const fn time(self) -> Option<Duration> {
        match self {
            Self::For(time) => Some(time),
            Self::None | Self::Once => None,
        }
    }
}

pub struct Found {
    pub name: String,
    pub kind: KeyKind,
    pub fingerprint: String,
    /// `None` if the passphrase is needed first.
    pub secret: Option<Secret>,
    pub source: Option<Source>,
    /// Whether the agent forgot it.
    pub lapsed: bool,
    /// Name of the host to log in to, if the key is limited to some hosts.
    pub host: Option<String>,
    pub ask: Question,
}

impl Found {
    /// What to ask the user about this key.
    fn request(&self, purpose: &Purpose, from: &Origin<'_>) -> Request {
        let file = match &self.source {
            Some(Source::File(file)) => Some(file.display().to_string()),
            _ => None,
        };
        Request {
            key: self.name.clone(),
            fingerprint: self.fingerprint.clone(),
            purpose: purpose.clone(),
            host: self.host.clone(),
            program: from.program.clone(),
            forwarded: from.is_forwarded(),
            remember: self.ask.time(),
            card: None,
            kind: Some(self.kind),
            file,
            sha1: from.sha1,
        }
    }
}
