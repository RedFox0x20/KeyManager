//! Keys that are limited to certain hosts, as with `ssh-add -h`.
//!
//! Each `ssh` on the way tells the agent to which host it is connected, and
//! proves it with a signature of that host. A limited key may be used only if
//! every step of the way is allowed. The rules are those of the OpenSSH agent.

use crate::policy::{Destination, HostKey, Login, Stop};
use crate::wire::string;
use signature::Verifier as _;
use ssh_agent_lib::proto::extension::RestrictDestination;
use ssh_key::certificate::CertType;
use ssh_key::public::KeyData;
use ssh_key::{Certificate, PublicKey, Signature};
use std::time::{SystemTime, UNIX_EPOCH};

/// More than a chain of connections ever needs; OpenSSH has the same limit.
pub const MOST_BINDINGS: usize = 16;

/// The key with which a host proved its identity.
#[derive(Debug, Clone)]
struct Host {
    blob: Vec<u8>,
    certificate: Option<Certificate>,
}

impl Host {
    /// Returns the host together with the key that makes its signatures.
    fn read(blob: &[u8]) -> Option<(Self, KeyData)> {
        let certificate = Certificate::from_bytes(blob).ok();
        let key = match &certificate {
            Some(certificate) => certificate.public_key().clone(),
            None => PublicKey::from_bytes(blob).ok()?.key_data().clone(),
        };
        let blob = blob.to_vec();
        Some((Self { blob, certificate }, key))
    }

    fn has_name(certificate: &Certificate, name: &str) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_secs());
        let names = certificate.valid_principals();
        certificate.cert_type() == CertType::Host
            && (certificate.valid_after()..certificate.valid_before()).contains(&now)
            // No host certificate has options that must be understood.
            && certificate.critical_options().is_empty()
            && (names.is_empty() || names.iter().any(|known| matches(known, name)))
    }

    fn is(&self, stop: &Stop) -> bool {
        stop.keys.iter().any(|key| match &self.certificate {
            None => !key.authority && key.blob == self.blob,
            Some(certificate) => {
                let authority = PublicKey::from(certificate.signature_key().clone()).to_bytes();
                key.authority
                    && authority.is_ok_and(|blob| blob == key.blob)
                    && certificate.verify_signature().is_ok()
                    && Self::has_name(certificate, &stop.host)
            }
        })
    }
}

/// One connection of `ssh` on the way from here to the program that asks.
#[derive(Debug, Clone)]
struct Binding {
    host: Host,
    session: Vec<u8>,
    /// Whether it carries requests of other programs. Otherwise it is for one
    /// login.
    forwarding: bool,
}

/// The way from here to the program that asks.
#[derive(Debug, Clone, Default)]
pub struct Bindings {
    way: Vec<Binding>,
    /// Whether a part of the way is unknown.
    broken: bool,
    forwarded: bool,
}

impl Bindings {
    /// Whether requests come from another computer. In doubt, they do.
    pub const fn is_forwarded(&self) -> bool {
        self.forwarded
    }

    /// Reads what follows the name of the extension. Returns whether it is in
    /// order.
    pub fn add(&mut self, details: &[u8]) -> bool {
        let read = Self::read(details);
        // Never goes back, since everything after it comes from there too.
        // What cannot be read is treated with the same caution.
        self.forwarded |= read.as_ref().is_none_or(|(binding, _)| binding.forwarding);
        let added = match read {
            Some((binding, true)) => self.append(binding),
            _ => false,
        };
        self.broken |= !added;
        added
    }

    /// Also returns whether the host really made the signature.
    fn read(mut details: &[u8]) -> Option<(Binding, bool)> {
        let details = &mut details;
        let (host, key) = Host::read(string(details)?)?;
        let session = string(details)?.to_vec();
        let signature = Signature::try_from(string(details)?).ok()?;
        let [forwarding] = **details else {
            return None;
        };
        let is_genuine = key.verify(&session, &signature).is_ok();
        let binding = Binding {
            host,
            session,
            forwarding: forwarding != 0,
        };
        Some((binding, is_genuine))
    }

    fn append(&mut self, new: Binding) -> bool {
        for old in &self.way {
            let same = old.session == new.session && old.host.blob == new.host.blob;
            if same && old.forwarding == new.forwarding {
                return true;
            }
            // Nothing can follow a login, and a session has one host.
            if !old.forwarding || old.session == new.session {
                return false;
            }
        }
        if self.way.len() == MOST_BINDINGS {
            return false;
        }
        self.way.push(new);
        true
    }

    /// Checks each step of the way. Returns the last limit that allowed one.
    fn follow<'a>(&self, limits: &'a [Destination], user: Option<&str>) -> Option<&'a Destination> {
        let (last, before) = self.way.split_last()?;
        if self.broken || before.iter().any(|binding| !binding.forwarding) {
            return None;
        }
        let mut from = None;
        for binding in before {
            step(limits, from, Some(&binding.host), None)?;
            from = Some(&binding.host);
        }
        step(limits, from, Some(&last.host), user)
    }

    /// Whether to tell the program that a key with these limits is here.
    pub fn may_see(&self, limits: &[Destination]) -> bool {
        if limits.is_empty() {
            return true;
        }
        let Some(last) = self.way.last() else {
            // Programs on this computer may see it, but cannot use it.
            return !self.broken;
        };
        self.follow(limits, None).is_some()
            // Hidden on a host from which it leads nowhere.
            && (!last.forwarding || step(limits, Some(&last.host), None, None).is_some())
    }

    /// Checks a request for a signature. Returns the name of the host for which
    /// it is.
    pub fn check<'a>(
        &self,
        limits: &'a [Destination],
        data: &[u8],
    ) -> Result<&'a str, &'static str> {
        const ELSEWHERE: &str = "the key may not be used to log in there";
        let login = Login::read(data).ok_or("the key may be used only to log in to its hosts")?;
        let last = self.way.last().ok_or(ELSEWHERE)?;
        let same_host = match login.host_key {
            Some(key) => key == last.host.blob,
            // Without it, a host on the way could pass the request on.
            None => self.way.len() == 1,
        };
        if last.forwarding || login.session != last.session || !same_host {
            return Err(ELSEWHERE);
        }
        let limit = self.follow(limits, Some(&login.user)).ok_or(ELSEWHERE)?;
        Ok(&limit.to.host)
    }
}

/// Finds a limit that allows the step between two hosts. Without `from`, the
/// step starts on this computer. Without `to`, any host will do.
fn step<'a>(
    limits: &'a [Destination],
    from: Option<&Host>,
    to: Option<&Host>,
    user: Option<&str>,
) -> Option<&'a Destination> {
    limits.iter().find(|limit| {
        let starts = match (from, &limit.from) {
            (None, None) => true,
            (Some(host), Some(stop)) => host.is(stop),
            _ => false,
        };
        starts
            && to.is_none_or(|host| host.is(&limit.to))
            && user.is_none_or(|user| limit.to.user.is_empty() || matches(&limit.to.user, user))
    })
}

/// Compares with a pattern in which `*` stands for any text and `?` for any
/// character.
fn matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    // Which beginnings of the pattern fit the text so far.
    let mut fits = vec![false; pattern.len() + 1];
    fits[0] = true;
    let skip_stars = |fits: &mut [bool]| {
        for (index, &c) in pattern.iter().enumerate() {
            fits[index + 1] |= c == '*' && fits[index];
        }
    };
    skip_stars(&mut fits);
    for letter in text.chars() {
        let mut next = vec![false; fits.len()];
        for (index, &c) in pattern.iter().enumerate() {
            next[index + 1] = fits[index] && (c == '?' || (c != '*' && c == letter));
            next[index] |= c == '*' && fits[index];
        }
        skip_stars(&mut next);
        fits = next;
    }
    fits.last() == Some(&true)
}

/// Translates the limits that a program sent. Returns `None` for limits that
/// make no sense, since the key must not be used without them.
pub fn read_limits(limits: RestrictDestination) -> Option<Vec<Destination>> {
    let limits: Option<Vec<_>> = limits
        .constraints
        .into_iter()
        .map(|limit| {
            let from = read_stop(limit.from)?;
            let to = read_stop(limit.to)?;
            let is_start = from.host.is_empty() && from.keys.is_empty();
            let is_whole = |stop: &Stop| !stop.host.is_empty() && !stop.keys.is_empty();
            if !from.user.is_empty() || !(is_start || is_whole(&from)) || !is_whole(&to) {
                return None;
            }
            let from = (!is_start).then_some(from);
            Some(Destination { from, to })
        })
        .collect();
    limits.filter(|limits| !limits.is_empty())
}

fn read_stop(stop: ssh_agent_lib::proto::extension::HostTuple) -> Option<Stop> {
    let keys = stop.keys.into_iter().map(|key| {
        Some(HostKey {
            blob: PublicKey::from(key.keyblob).to_bytes().ok()?,
            authority: key.is_ca,
        })
    });
    Some(Stop {
        user: stop.username,
        host: stop.hostname,
        keys: keys.collect::<Option<_>>()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use signature::Signer as _;
    use ssh_key::PrivateKey;
    use ssh_key::private::Ed25519Keypair;

    fn encode(parts: &[&[u8]]) -> Vec<u8> {
        let mut data = Vec::new();
        for part in parts {
            data.extend(u32::try_from(part.len()).unwrap().to_be_bytes());
            data.extend(*part);
        }
        data
    }

    fn host(number: u8) -> PrivateKey {
        Ed25519Keypair::from_seed(&[number; 32]).into()
    }

    fn blob(number: u8) -> Vec<u8> {
        host(number).public_key().to_bytes().unwrap()
    }

    /// The message with which `ssh` names the host. Its session has the same
    /// number.
    fn bind(number: u8, forwarding: bool) -> Vec<u8> {
        let session = [number; 32];
        let signature: Signature = host(number).try_sign(&session).unwrap();
        let signature = Vec::<u8>::try_from(signature).unwrap();
        let mut message = encode(&[&blob(number), &session, &signature]);
        message.push(forwarding.into());
        message
    }

    fn login(number: u8, user: &str) -> Vec<u8> {
        [
            encode(&[&[number; 32]]),
            vec![50],
            encode(&[
                user.as_bytes(),
                b"ssh-connection",
                b"publickey-hostbound-v00@openssh.com",
            ]),
            vec![1],
            encode(&[b"ssh-ed25519", b"key", &blob(number)]),
        ]
        .concat()
    }

    fn stop(number: u8, user: &str) -> Stop {
        Stop {
            user: user.to_owned(),
            host: format!("host{number}"),
            keys: vec![HostKey {
                blob: blob(number),
                authority: false,
            }],
        }
    }

    /// From here to the first host, and from there as `me` to the second.
    fn limits() -> [Destination; 2] {
        [
            Destination {
                from: None,
                to: stop(1, ""),
            },
            Destination {
                from: Some(stop(1, "")),
                to: stop(2, "m*"),
            },
        ]
    }

    fn way(steps: &[(u8, bool)]) -> Bindings {
        let mut bindings = Bindings::default();
        for &(number, forwarding) in steps {
            assert!(bindings.add(&bind(number, forwarding)));
        }
        bindings
    }

    #[test]
    fn key_logs_in_only_along_the_allowed_way() {
        for (steps, number, user, allowed) in [
            (&[(1, false)][..], 1, "you", true),
            (&[(1, true), (2, false)], 2, "me", true),
            (&[(1, true), (2, false)], 2, "you", false),
            (&[(2, false)], 2, "me", false),
            (&[(1, true), (3, false)], 3, "me", false),
            // The session is that of another connection.
            (&[(1, false)], 2, "me", false),
            (&[(1, true)], 1, "me", false),
            (&[], 1, "me", false),
        ] {
            let limits = limits();
            let result = way(steps).check(&limits, &login(number, user));
            assert_eq!(result.is_ok(), allowed, "{steps:?} {user}: {result:?}");
        }
    }

    #[test]
    fn key_is_hidden_where_it_cannot_be_used() {
        for (steps, visible) in [
            (&[][..], true),
            (&[(1, false)], true),
            (&[(1, true)], true),
            (&[(1, true), (2, false)], true),
            (&[(1, true), (2, true)], false),
            (&[(3, true)], false),
        ] {
            assert_eq!(way(steps).may_see(&limits()), visible, "{steps:?}");
        }
    }

    #[test]
    fn signature_for_something_else_is_refused() {
        assert!(way(&[(1, false)]).check(&limits(), b"SSHSIG").is_err());
    }

    #[test]
    fn unknown_part_of_the_way_forbids_limited_keys() {
        let mut forged = bind(1, false);
        // Within the session, which no longer fits the signature.
        let session = 4 + blob(1).len() + 4;
        forged[session] ^= 1;
        for wrong in [&forged[..], b"", &bind(1, false)[..40]] {
            let mut bindings = Bindings::default();
            assert!(!bindings.add(wrong));
            assert!(!bindings.may_see(&limits()));
            bindings.add(&bind(1, false));
            assert!(bindings.check(&limits(), &login(1, "me")).is_err());
        }
    }

    #[test]
    fn nothing_follows_a_login() {
        let mut bindings = way(&[(1, false)]);
        assert!(bindings.add(&bind(1, false)), "the same again");
        assert!(!bindings.add(&bind(2, false)));
    }

    #[test]
    fn number_of_bindings_is_limited() {
        let mut bindings = Bindings::default();
        for number in 0..16 {
            assert!(bindings.add(&bind(number, true)), "{number}");
        }
        assert!(!bindings.add(&bind(16, true)));
    }

    #[test]
    fn pattern_fits_the_whole_text() {
        for (pattern, text, fits) in [
            ("me", "me", true),
            ("me", "men", false),
            ("m*", "m", true),
            ("*e", "mee", true),
            ("m?", "me", true),
            ("m?", "m", false),
            ("*a*b", "xaxxb", true),
            ("*a*b", "xb", false),
            ("", "", true),
            ("", "a", false),
        ] {
            assert_eq!(matches(pattern, text), fits, "{pattern} {text}");
        }
    }
}
