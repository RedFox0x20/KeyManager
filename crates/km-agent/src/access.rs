//! Who may use which key, and the question to the user about it.

use crate::away::Watch;
use crate::destination::Bindings;
use crate::keys::{self, Approved, Deadline, LoadError, Secret, Source, State};
use crate::policy::{Approval, Approver, Purpose, Request};
use crate::server::ReadPreferences;
use km_pgp::store::KeyStore;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::Notify;

/// Wait before another attempt to find out when the screen is locked.
const RETRY: Duration = Duration::from_secs(5);

pub struct Shared {
    pub state: Mutex<State>,
    /// The directory with the application's OpenPGP keys.
    pub openpgp: PathBuf,
    pub socket: PathBuf,
    /// Other agents whose keys are offered as well.
    pub others: Mutex<Vec<PathBuf>>,
    pub approver: Arc<dyn Approver>,
    pub preferences: ReadPreferences,
    /// Whether the last attempt to find out about the screen lock failed.
    pub misses_lock: AtomicBool,
    /// Held while the user is asked, so that questions come one by one.
    pub asking: tokio::sync::Mutex<()>,
    pub stop: Notify,
}

impl Shared {
    /// The state without keys whose time is over.
    pub fn state(&self) -> MutexGuard<'_, State> {
        // No operation leaves the state half changed when it panics.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.clean();
        state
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
                    while watch.left().await.is_some() {
                        // It may have been turned off in the meantime.
                        if (self.preferences)().forget_on_lock {
                            self.state().forget(|_| true);
                        }
                    }
                }
            }
            tokio::time::sleep(RETRY).await;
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
                && !approved.until.is_over()
        });
        Ok(Found {
            name: key.name.clone(),
            fingerprint: key.fingerprint.clone(),
            secret: key.secret.clone(),
            source: key.source.clone(),
            host,
            ask: match key.policy.approval {
                Approval::Always => None,
                // Nobody can tell which program on the other computer asks.
                Approval::Remember(_) if from.bindings.is_forwarded() => Some(None),
                Approval::Remember(_) if remembered => None,
                Approval::Ask => Some(None),
                Approval::Remember(time) => Some(Some(time)),
            },
        })
    }

    /// Finds a key and asks the user if necessary.
    pub async fn authorize(
        &self,
        id: &[u8],
        purpose: Purpose,
        from: Origin<'_>,
    ) -> Result<Secret, String> {
        let found = self.lookup(id, &purpose, &from)?;
        if let (Some(secret), None) = (found.secret, found.ask) {
            return Ok(secret);
        }
        let _turn = self.asking.lock().await;
        // The answer to the question before may cover this one as well.
        let mut found = self.lookup(id, &purpose, &from)?;
        let request = Request {
            key: found.name.clone(),
            fingerprint: found.fingerprint.clone(),
            purpose: purpose.clone(),
            host: found.host.clone(),
            program: from.program.clone(),
            forwarded: from.bindings.is_forwarded(),
            remember: found.ask.flatten(),
        };
        if found.secret.is_none() {
            self.unlock(&found, &request).await?;
            // Meanwhile, the agent may have been locked, or the key removed.
            found = self.lookup(id, &purpose, &from)?;
        }
        if let Some(remember) = found.ask {
            let approver = Arc::clone(&self.approver);
            let answer = tokio::task::spawn_blocking(move || approver.approve(&request)).await;
            if !answer.unwrap_or(false) {
                return Err("the use of the key was not approved".to_owned());
            }
            // Meanwhile, the agent may have been locked, or the time be over.
            found = self.lookup(id, &purpose, &from)?;
            if let (Some(until), Some(key)) =
                (remember.and_then(Deadline::after), self.state().find(id))
            {
                key.approved.retain(|approved| !approved.until.is_over());
                key.approved.push(Approved {
                    purpose,
                    host: found.host,
                    program: from.program,
                    until,
                });
            }
        }
        found
            .secret
            .ok_or_else(|| "the agent has just forgotten the key".to_owned())
    }

    /// Reads a forgotten key again, for which the user types the passphrase.
    async fn unlock(&self, found: &Found, request: &Request) -> Result<(), String> {
        let source = found.source.clone();
        let source = source.ok_or("the agent does not hold this key")?;
        let (approver, request) = (Arc::clone(&self.approver), request.clone());
        let store = KeyStore::new(self.openpgp.clone());
        let work = move || {
            let id = &request.fingerprint;
            // Without a passphrase, there is nothing to ask.
            let mut loaded = keys::load(&source, id, &store, None);
            for wrong in [false, true, true] {
                if !matches!(loaded, Err(LoadError::Passphrase)) {
                    break;
                }
                let Some(passphrase) = approver.passphrase(&request, wrong) else {
                    return Err("the key was not unlocked".to_owned());
                };
                loaded = keys::load(&source, id, &store, Some(&passphrase));
            }
            loaded.map_err(|error| error.to_string())
        };
        let secret = tokio::task::spawn_blocking(work).await;
        let secret = secret.map_err(|_| "unlocking failed unexpectedly".to_owned())??;
        self.state().restore(&found.fingerprint, &secret);
        Ok(())
    }
}

/// Where a request comes from.
pub struct Origin<'a> {
    pub program: Option<String>,
    pub bindings: &'a Bindings,
    /// What is to be signed or opened.
    pub data: &'a [u8],
}

pub struct Found {
    pub name: String,
    pub fingerprint: String,
    /// `None` if the passphrase is needed first.
    pub secret: Option<Secret>,
    pub source: Option<Source>,
    /// Name of the host to log in to, if the key is limited to some hosts.
    pub host: Option<String>,
    /// Whether to ask, and how long the answer holds.
    pub ask: Option<Option<Duration>>,
}
